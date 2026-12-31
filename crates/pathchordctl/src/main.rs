mod config;
mod health;
mod mcp;
mod pairing;
mod qr;
mod reads;
mod runtime;
mod sync;
mod view;
use clap::{CommandFactory, FromArgMatches};
use health::{CheckArgs, ShowArgs, WaitArgs};
use reads::split_selector;
use sha2::{Digest, Sha256};
use view::display_value;

use pathchord_config::{Role, RoleLayout, SelectedSource};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use clap::{Args, Parser, Subcommand, ValueEnum};
use getrandom::fill;
use pathchord_control::{
    Actor, ErrorCode, GenerationExpectation, LocalProtocolError, RequestEnvelope, ResponseEnvelope,
};
use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(
    name = "pathchordctl",
    version = build_version(),
    about = "PathChord local management client"
)]
struct Cli {
    /// Local Unix socket or Windows Named Pipe. Defaults by operation.
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    /// Replay an uncertain mutation at its original socket with the same arguments.
    #[arg(long, global = true, value_name = "REQUEST_ID:GENERATION", value_parser = parse_retry)]
    retry_request: Option<RetryRequest>,
    /// Requested actor; local control assigns the authenticated OS owner.
    #[arg(long, global = true, default_value = "local-admin")]
    actor: String,
    /// Service role. Defaults to Ingress except for Egress enrollment.
    #[arg(long, global = true, value_enum)]
    role: Option<config::TargetRole>,
    /// Omit column headings from list tables.
    #[arg(long, global = true)]
    no_headers: bool,
    /// Output format. Wide and name apply to lists.
    #[arg(short, long, global = true, value_enum, default_value = "human")]
    output: Output,
    /// Resource file or directory overriding PATHCHORD_CONFIG.
    #[arg(short, long, global = true, conflicts_with = "config_dir")]
    config: Option<PathBuf>,
    /// Resource directory overriding PATHCHORD_CONFIG_DIR.
    #[arg(short = 'C', long, global = true, conflicts_with = "config")]
    config_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Connect an MCP client to an explicitly enabled desktop endpoint.
    McpStdio { endpoint: PathBuf },
    /// Issue a one-hour automation token for an installed MCP service.
    McpGrant {
        /// Private service state directory.
        directory: PathBuf,
        /// Additional scopes. Status read access is always included.
        #[arg(long = "scope")]
        scopes: Vec<String>,
    },
    /// Initialize, validate, or edit local configuration.
    Config(config::ConfigArgs),
    /// List or read a runtime resource. See api-resources for supported types.
    #[command(
        after_help = "Examples:\n  pathchordctl get status\n  pathchordctl get paths -o wide\n  pathchordctl get enrollment office"
    )]
    Get(ReadArgs),
    /// Expand status or a named runtime resource.
    #[command(
        after_help = "Examples:\n  pathchordctl describe status\n  pathchordctl describe path SESSION_ID:PATH_ID"
    )]
    Describe(ReadSelector),
    /// Show service health and connectivity (alias for get status).
    Status {
        /// Refresh the snapshot every second.
        #[arg(short, long)]
        watch: bool,
    },
    /// Show recent Path failures and counters (alias for get diagnostics).
    Diagnostics,
    /// Check whether the service is running.
    IsActive(CheckArgs),
    /// Check the control service and required listeners.
    IsReady(CheckArgs),
    /// Check for a live Session with a ready or active Path.
    IsConnected(CheckArgs),
    /// Print stable status properties for scripts.
    Show(ShowArgs),
    /// Wait for a service condition until a deadline.
    Wait(WaitArgs),
    /// Discover resource types, aliases, roles and supported operations offline.
    ApiResources,
    /// Inspect a configuration schema offline.
    Explain {
        /// Kind or dotted field path, for example egress.spec.
        field: String,
    },
    /// Generate a static shell completion script offline.
    Completion {
        /// Target shell.
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Print the local client version.
    Version,
    /// Export retained runtime diagnostics to a bounded JSON file.
    ExportDiagnostics(ExportDiagnosticsArgs),
    /// Manage the Windows system-proxy switch.
    #[command(subcommand)]
    SystemProxy(SystemProxyCommand),
    /// Manage configuration synchronization, review and local signing.
    #[command(subcommand)]
    Sync(sync::Command),
    /// Manage Egress authorization records.
    Enroll(EnrollmentArgs),
    /// Create a public Ingress pairing request.
    #[command(subcommand)]
    Identity(pairing::Identity),
    /// Generate a private TLS identity and print its ML-DSA-65 public-key fingerprint.
    Keygen(KeygenArgs),
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Output {
    Human,
    Json,
    Yaml,
    Wide,
    Name,
}

#[derive(Debug, Args, Default, Clone)]
struct ReadSelector {
    /// Resource type or TYPE/NAME. Use SESSION_ID:ID for Paths and Streams.
    resource: String,
    /// Case-sensitive resource name.
    name: Option<String>,
}

#[derive(Debug, Args, Default, Clone)]
struct ReadArgs {
    #[command(flatten)]
    selector: ReadSelector,
    /// Refresh a get snapshot once per second.
    #[arg(short, long)]
    watch: bool,
    /// Runtime list page size (1 through 1000, default 100).
    #[arg(long)]
    page_size: Option<u64>,
    /// Opaque token from the preceding runtime page.
    #[arg(long)]
    page_token: Option<String>,
}

#[derive(Debug, Subcommand)]
enum SystemProxyCommand {
    /// Route system traffic through a listener.
    Enable(SystemProxyEnableArgs),
    /// Restore previous system proxy settings.
    Disable,
}

#[derive(Debug, Args)]
struct SystemProxyEnableArgs {
    /// Configured listener identifier.
    #[arg(long)]
    listener_id: String,
}

#[derive(Debug, Args)]
struct EnrollmentArgs {
    #[command(subcommand)]
    command: EnrollmentCommand,
}

#[derive(Debug, Subcommand)]
enum EnrollmentCommand {
    /// List Egress authorizations (alias for get enrollments).
    List,
    /// Read an Egress authorization by Ingress ID.
    Get(EnrollmentGetArgs),
    /// Authorize a verified Ingress fingerprint.
    Add(EnrollmentAddArgs),
    /// Export the selected Egress connection card as a file or printable QR.
    Export(pairing::Export),
    /// Show a private, single-use invitation QR on an interactive terminal.
    Invite(pairing::Invite),
    /// Withdraw a staged fingerprint and disconnect its Sessions.
    CancelKey(EnrollmentMutationArgs),
    /// Stage a replacement fingerprint.
    StageKey(EnrollmentStageKeyArgs),
    /// Confirm and activate a staged fingerprint.
    PromoteKey(EnrollmentMutationArgs),
    /// Enable an existing authorization.
    Enable(EnrollmentMutationArgs),
    /// Suspend an authorization.
    Disable(EnrollmentMutationArgs),
    /// Revoke an authorization with confirmation.
    Revoke(EnrollmentMutationArgs),
    /// Permanently revoke one exact primary or staged fingerprint.
    RevokeKey(EnrollmentKeyArgs),
    /// Remove one source grant without declaring key compromise.
    RemoveSource {
        #[command(flatten)]
        key: EnrollmentKeyArgs,
        /// Exact Namespace UUID or Local.
        #[arg(long)]
        source: String,
    },
    /// Delete a record with confirmation.
    Delete(EnrollmentMutationArgs),
}

#[derive(Debug, Args)]
struct EnrollmentGetArgs {
    /// Exact Ingress identifier.
    #[arg(long)]
    ingress_id: String,
}

#[derive(Debug, Args)]
struct EnrollmentAddArgs {
    /// Exact Ingress identifier.
    #[arg(long, required_unless_present = "request_file")]
    ingress_id: Option<String>,
    /// Review a public device request interactively before enrollment.
    #[arg(long, conflicts_with_all=["ingress_id","public_key"])]
    request_file: Option<PathBuf>,
    /// Expected Egress identifier. Defaults to the selected service.
    #[arg(long)]
    egress_id: Option<String>,
    /// Unpadded base64url ML-DSA-65 fingerprint printed by Ingress keygen.
    #[arg(
        long,
        allow_hyphen_values = true,
        required_unless_present = "request_file"
    )]
    public_key: Option<String>,
    /// Authorization generation. Defaults to the current generation.
    #[arg(long)]
    expected_generation: Option<u64>,
    /// Repeat to attach administrator labels.
    #[arg(long = "label", value_name = "KEY=VALUE")]
    labels: Vec<String>,
}

#[derive(Debug, Args)]
struct EnrollmentStageKeyArgs {
    /// Exact Ingress identifier.
    #[arg(long)]
    ingress_id: String,
    /// Expected Egress identifier. Defaults to the selected service.
    #[arg(long)]
    egress_id: Option<String>,
    /// Unpadded base64url ML-DSA-65 fingerprint printed by Ingress keygen.
    #[arg(long, allow_hyphen_values = true)]
    public_key: String,
    /// Authorization generation. Defaults to the current generation.
    #[arg(long)]
    expected_generation: Option<u64>,
}

#[derive(Debug, Args)]
struct EnrollmentMutationArgs {
    /// Confirm key changes, revocation or deletion without prompting.
    #[arg(long)]
    yes: bool,
    /// Exact Ingress identifier.
    #[arg(long)]
    ingress_id: String,
    /// Authorization generation. Defaults to the current generation.
    #[arg(long)]
    expected_generation: Option<u64>,
}

#[derive(Debug, Args)]
struct EnrollmentKeyArgs {
    #[command(flatten)]
    mutation: EnrollmentMutationArgs,
    /// Exact unpadded base64url fingerprint.
    #[arg(long, visible_alias = "fingerprint", allow_hyphen_values = true)]
    public_key: String,
}

#[derive(Debug, Args)]
struct ExportDiagnosticsArgs {
    /// Create a new bounded JSON snapshot at this path.
    #[arg(long)]
    file: PathBuf,
}

#[derive(Debug, Args)]
struct KeygenArgs {
    /// Create a private identity at a new file path.
    #[arg(long)]
    identity_file: PathBuf,
}

#[allow(dead_code)]
#[derive(Debug, Error)]
enum CliError {
    #[error("local control protocol failed: {0}")]
    LocalProtocol(#[from] LocalProtocolError),
    #[error("local control transport is unsupported on {platform}")]
    UnsupportedTransport { platform: &'static str },
    #[error("local control request failed: {code:?}: {message}")]
    Remote { code: ErrorCode, message: String },
    #[error("request ID generation failed: {0}")]
    RequestId(String),
    #[error("invalid administrator label `{label}`; expected KEY=VALUE with a non-empty key")]
    InvalidLabel { label: String },
    #[error("JSON output failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("identity file I/O failed: {0}")]
    IdentityIo(#[from] std::io::Error),
    #[error("TLS identity generation failed: {0}")]
    Identity(#[from] rcgen::Error),
    #[error("required metadata is missing from the service status")]
    MissingMetadata,
    #[error("confirmation declined; use --yes for unattended key changes, revocation or deletion")]
    Confirmation,
    #[error("could not discover a local {role} endpoint: {details}")]
    Discovery { role: &'static str, details: String },
    #[error(
        "mutation outcome is uncertain at {socket}: {message}. Inspect the resource or repeat the same command at this socket with --retry-request {request_id}:{generation}{rotation}"
    )]
    Uncertain {
        socket: PathBuf,
        request_id: String,
        generation: u64,
        rotation: String,
        message: String,
    },
    #[error("local control request timed out")]
    Timeout,
    #[error("{0}")]
    Config(String),
    #[error("YAML output failed: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("local control service returned a malformed response")]
    InvalidResponse,
    #[error("configuration generation is missing from the service status")]
    MissingGeneration,
}

fn build_version() -> &'static str {
    option_env!("PATHCHORD_BUILD_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let (cli, legacy) = reads::parse(std::env::args_os());
    let mut failure = 1;
    let result = if matches!(
        cli.command,
        Command::IsActive(_)
            | Command::IsReady(_)
            | Command::IsConnected(_)
            | Command::Wait(_)
            | Command::Show(_)
    ) {
        if cli.no_headers || cli.output.list_only() || cli.retry_request.is_some() {
            failure = 2;
            Err(CliError::Config(
                "unsupported health option, see --help".into(),
            ))
        } else {
            failure = 3;
            health::run(cli).await
        }
    } else if let Command::Config(mut args) = cli.command {
        args.role = cli.role;
        if args.is_diff() {
            failure = 2;
        }
        if cli.retry_request.is_some() {
            Err(CliError::Config(
                "--retry-request requires a management mutation".into(),
            ))
        } else {
            config::run(
                args,
                cli.output,
                cli.config.as_deref(),
                cli.config_dir.as_deref(),
                cli.socket.as_deref(),
                cli.no_headers,
            )
            .await
            .map(|changed| ExitCode::from(u8::from(changed)))
            .map_err(|e| {
                CliError::Config(format!(
                    "{e}. Check pathchordctl config paths and config validate"
                ))
            })
        }
    } else {
        run(cli, legacy).await.map(|_| ExitCode::SUCCESS)
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("pathchordctl: {}", view::safe(&error.to_string(), 4096));
            ExitCode::from(failure)
        }
    }
}

impl Output {
    fn list_only(self) -> bool {
        matches!(self, Self::Wide | Self::Name)
    }
}

async fn run(cli: Cli, legacy: bool) -> Result<(), CliError> {
    let Cli {
        socket,
        retry_request,
        actor,
        output,
        config,
        config_dir,
        role,
        no_headers,
        command,
    } = cli;
    let selected = role.map(Role::from);
    let is_mutation = match &command {
        Command::SystemProxy(_) => true,
        Command::Sync(cmd) => cmd.mutation(),
        Command::Enroll(args) => !matches!(
            args.command,
            EnrollmentCommand::List
                | EnrollmentCommand::Get(_)
                | EnrollmentCommand::Invite(_)
                | EnrollmentCommand::Export(_)
        ),
        _ => false,
    };
    // Check after clap has propagated global options across subcommands.
    if retry_request.is_some() && socket.is_none() {
        return Err(CliError::Config("--retry-request requires --socket".into()));
    }
    if retry_request.is_some() && !is_mutation {
        return Err(CliError::Config(
            "--retry-request requires a management mutation".into(),
        ));
    }
    let replay_revocation = retry_request.as_ref().and_then(|r| r.revocation.as_ref());
    if replay_revocation.is_some()
        && !matches!(
            &command,
            Command::Enroll(EnrollmentArgs {
                command: EnrollmentCommand::Revoke(_)
            })
        )
    {
        return Err(CliError::Config(
            "device revocation receipt requires enroll revoke".into(),
        ));
    }
    let replay_review = retry_request.as_ref().and_then(|r| r.review.as_ref());
    if replay_review.is_some()
        && !matches!(
            &command,
            Command::Enroll(EnrollmentArgs {
                command: EnrollmentCommand::PromoteKey(_) | EnrollmentCommand::CancelKey(_)
            })
        )
    {
        return Err(CliError::Config(
            "rotation receipt requires promote-key or cancel-key".into(),
        ));
    }
    let alias = |resource: &str, name: Option<String>, watch| ReadArgs {
        selector: ReadSelector {
            resource: resource.into(),
            name,
        },
        watch,
        ..Default::default()
    };
    let read = match &command {
        Command::Get(args) => Some((args.clone(), false)),
        Command::Describe(selector) => Some((
            ReadArgs {
                selector: selector.clone(),
                ..Default::default()
            },
            true,
        )),
        Command::Status { watch } => Some((alias("status", None, *watch), false)),
        Command::Diagnostics => Some((alias("diagnostics", None, false), false)),
        Command::Enroll(EnrollmentArgs {
            command: EnrollmentCommand::List,
        }) => Some((alias("enrollments", None, false), false)),
        Command::Enroll(EnrollmentArgs {
            command: EnrollmentCommand::Get(a),
        }) => Some((
            alias("enrollment", Some(a.ingress_id.clone()), false),
            false,
        )),
        _ => None,
    };
    let target = reads::Target {
        socket,
        actor,
        selected,
        config,
        config_dir,
    };
    if let Some((args, detailed)) = read {
        return reads::run(target, args, detailed, output, no_headers).await;
    }
    if output.list_only() || no_headers {
        return Err(CliError::Config(
            "table options require a resource list".into(),
        ));
    }
    match command {
        Command::Sync(cmd) => return sync::run(cmd, target, output, retry_request).await,
        Command::McpGrant { directory, scopes } => return mcp::grant(&directory, scopes),
        Command::McpStdio { endpoint } => return mcp::run(&endpoint).await,
        Command::Identity(args) => return args.run(output),
        Command::Keygen(args) => return run_keygen(args, output),
        Command::Completion { shell } => {
            use clap_complete::Generator;
            let mut command = Cli::command().bin_name("pathchordctl");
            command.build();
            if !matches!(output, Output::Human) {
                let mut script = Vec::new();
                shell
                    .try_generate(&command, &mut script)
                    .map_err(|e| CliError::Config(e.to_string()))?;
                let script =
                    String::from_utf8(script).map_err(|e| CliError::Config(e.to_string()))?;
                return reads::document(
                    &serde_json::json!({"shell":shell.to_string(),"script":script}),
                    output,
                );
            }
            return shell
                .try_generate(&command, &mut std::io::stdout().lock())
                .or_else(output_error);
        }
        Command::Version => {
            let version = build_version();
            if !matches!(output, Output::Human) {
                return reads::document(&serde_json::json!({"version":version}), output);
            }
            println!("pathchordctl {version}");
            return Ok(());
        }
        Command::ApiResources => return reads::catalog(selected, output),
        Command::Explain { field } => {
            return config::explain(&field, selected.unwrap_or(Role::Ingress), output)
                .map_err(|e| CliError::Config(e.to_string()));
        }
        _ => {}
    }
    if matches!(
        command,
        Command::Enroll(EnrollmentArgs {
            command: EnrollmentCommand::Invite(_)
        })
    ) && (!std::io::stdout().is_terminal() || !matches!(output, Output::Human))
    {
        return Err(CliError::Config(
            "invitation QR requires an interactive terminal and human output".into(),
        ));
    }
    let required = match command {
        Command::Enroll(_) => Some(Role::Egress),
        Command::SystemProxy(_) => Some(Role::Ingress),
        _ => None,
    };
    let (socket, status) = target.resolve(required).await?;
    let actor = target.actor;
    if let Some(status) = &status
        && !status.ok
    {
        return print_response(status, output, false);
    }
    let response = match command {
        Command::ExportDiagnostics(args) => {
            let response = call_local(
                &socket,
                request(
                    "diagnostics.get",
                    actor,
                    serde_json::json!({"export": true}),
                    vec!["metrics:read"],
                ),
            )
            .await?;
            if !response.ok {
                return print_response(&response, output, false);
            }
            let envelope = serde_json::json!({
                "format_version": 1,
                "collected_at_unix_ms": now_unix_ms(),
                "response": response,
            });
            write_json_file(&args.file, &envelope).map_err(|e| {
                CliError::Config(format!(
                    "cannot create {}: {e}. Select a new --file path",
                    args.file.display()
                ))
            })?;
            if legacy || matches!(output, Output::Human) {
                println!("{}", args.file.display());
            } else {
                reads::document(&serde_json::json!({"path":args.file}), output)?;
            }
            return Ok(());
        }
        Command::SystemProxy(command) => {
            let status = get_status(&socket, &actor, status).await?;
            if !status.ok {
                return print_response(&status, output, false);
            }
            let generation = field(&status, "configuration_generation")
                .and_then(Value::as_u64)
                .ok_or(CliError::MissingGeneration)?;
            use pathchord_control::management::{Change, Target};
            let change = match &command {
                SystemProxyCommand::Enable(args) => Change::EnableProxy(&args.listener_id),
                SystemProxyCommand::Disable => Change::DisableProxy,
            };
            let request = change
                .request(Target::DirectCli, &actor, request_id()?, generation)
                .map_err(|_| CliError::InvalidResponse)?;
            mutate(&socket, request, retry_request).await?
        }
        Command::Enroll(args) => {
            let mut command = args.command;
            if let EnrollmentCommand::Invite(invite) = command {
                let status = get_status(&socket, &actor, status).await?;
                if !status.ok {
                    return print_response(&status, output, false);
                }
                return invite.run(&socket, actor, &status).await;
            }
            if let EnrollmentCommand::Export(export) = command {
                let status = get_status(&socket, &actor, status).await?;
                if !status.ok {
                    return print_response(&status, output, false);
                }
                return export.run(&status, output);
            }
            if matches!(
                command,
                EnrollmentCommand::RevokeKey(_) | EnrollmentCommand::RemoveSource { .. }
            ) {
                return pairing::targeted(&socket, actor, command, retry_request, output).await;
            }
            let needed = match &command {
                EnrollmentCommand::Add(args) => {
                    args.egress_id.is_none() || args.expected_generation.is_none()
                }
                EnrollmentCommand::StageKey(args) => {
                    args.egress_id.is_none() || args.expected_generation.is_none()
                }
                EnrollmentCommand::CancelKey(args) | EnrollmentCommand::PromoteKey(args) => {
                    args.expected_generation.is_none()
                }
                EnrollmentCommand::Enable(args)
                | EnrollmentCommand::Disable(args)
                | EnrollmentCommand::Revoke(args)
                | EnrollmentCommand::Delete(args) => args.expected_generation.is_none(),
                EnrollmentCommand::RevokeKey(_) | EnrollmentCommand::RemoveSource { .. } => {
                    unreachable!()
                }
                EnrollmentCommand::List
                | EnrollmentCommand::Get(_)
                | EnrollmentCommand::Invite(_)
                | EnrollmentCommand::Export(_) => false,
            };
            if needed {
                let status = get_status(&socket, &actor, status).await?;
                if !status.ok {
                    return print_response(&status, output, false);
                }
                let generation = field(&status, "authorization_generation").and_then(Value::as_u64);
                match &mut command {
                    EnrollmentCommand::Add(args) => {
                        args.expected_generation = args.expected_generation.or(generation);
                        if args.egress_id.is_none() {
                            args.egress_id = field(&status, "egress_id")
                                .and_then(Value::as_str)
                                .map(str::to_owned);
                        }
                        if args.egress_id.is_none() {
                            return Err(CliError::MissingMetadata);
                        }
                    }
                    EnrollmentCommand::StageKey(args) => {
                        args.expected_generation = args.expected_generation.or(generation);
                        args.egress_id = args.egress_id.clone().or_else(|| {
                            field(&status, "egress_id")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                        });
                    }
                    EnrollmentCommand::CancelKey(args) | EnrollmentCommand::PromoteKey(args) => {
                        args.expected_generation = args.expected_generation.or(generation);
                    }
                    EnrollmentCommand::Enable(args)
                    | EnrollmentCommand::Disable(args)
                    | EnrollmentCommand::Revoke(args)
                    | EnrollmentCommand::Delete(args) => {
                        args.expected_generation = args.expected_generation.or(generation);
                    }
                    _ => {}
                }
            }
            let mut reviewed = None;
            let mut revoked = None;
            match &mut command {
                EnrollmentCommand::Add(args) => {
                    if let Some(path) = args.request_file.take() {
                        pairing::review_request(args, &path)?;
                    }
                }
                EnrollmentCommand::PromoteKey(args) if !args.yes || replay_review.is_some() => {
                    reviewed = Some(
                        pairing::review_rotation(&socket, &actor, args, true, replay_review)
                            .await?,
                    );
                }
                EnrollmentCommand::CancelKey(args) => {
                    reviewed = Some(
                        pairing::review_rotation(&socket, &actor, args, false, replay_review)
                            .await?,
                    );
                }
                EnrollmentCommand::Revoke(args) => {
                    if let Some(keys) = replay_revocation {
                        if !args.yes {
                            for key in keys {
                                eprintln!("Originally reviewed fingerprint {key}");
                            }
                        }
                        revoked = Some(serde_json::json!(keys));
                    } else if !args.yes && retry_request.is_none() {
                        revoked = Some(pairing::review_device(&socket, &actor, args).await?);
                    }
                    confirm("Revoke", args)?;
                }
                EnrollmentCommand::Delete(args) => confirm("Delete", args)?,
                _ => {}
            }
            let mut request = run_enrollment_request(actor, command)?;
            if let Some(keys) = revoked {
                request.body["reviewed_public_keys"] = keys;
            }
            if let Some((key, ack)) = reviewed {
                request.body["staged_public_key"] = key;
                if request.operation == "authorizations.promote_key" {
                    request.body["offline_acknowledged"] = Value::Bool(ack);
                }
            }
            if request.expected_generation.is_some() {
                mutate(&socket, request, retry_request).await?
            } else {
                call_local(&socket, request).await?
            }
        }
        _ => unreachable!("normalized command"),
    };
    print_response(&response, output, false)
}

fn confirm(action: &str, args: &EnrollmentMutationArgs) -> Result<(), CliError> {
    if args.yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(CliError::Confirmation);
    }
    eprint!("{action} authorization for {:?}? [y/N] ", args.ingress_id);
    std::io::stderr().flush()?;
    if confirmed()? {
        Ok(())
    } else {
        Err(CliError::Confirmation)
    }
}

fn confirmed() -> Result<bool, CliError> {
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

async fn get_status(
    socket: &Path,
    actor: &str,
    status: Option<ResponseEnvelope>,
) -> Result<ResponseEnvelope, CliError> {
    match status {
        Some(status) => Ok(status),
        None => call_local(socket, status_request(actor)).await,
    }
}

fn field<'a>(status: &'a ResponseEnvelope, name: &str) -> Option<&'a Value> {
    status.result.as_ref()?.get(name)
}

async fn discover(
    role: Role,
    actor: &str,
    config: Option<&Path>,
    config_dir: Option<&Path>,
) -> Result<(PathBuf, ResponseEnvelope), CliError> {
    let mut failures = Vec::new();
    let mut candidates = Vec::new();
    if let Ok(layout) = RoleLayout::current(role) {
        match configured_socket(role, &layout, config, config_dir).await {
            Ok(Some(socket)) => candidates.push(socket),
            Ok(None) => {}
            Err(error) => failures.push(format!("configuration: {error}")),
        }
        for path in layout.socket_candidates {
            if !candidates.contains(&path) {
                candidates.push(path);
            }
        }
    }
    let mut first_rejection = None;
    for socket in candidates {
        match call_endpoint(&socket, status_request(actor), Some(role)).await {
            Ok(status) if !status.ok => {
                let reason = status.error.as_ref().map(|error| error.code);
                failures.push(format!(
                    "{}: status probe rejected ({reason:?})",
                    socket.display()
                ));
                first_rejection.get_or_insert((socket, status));
            }
            Ok(status) if (field(&status, "egress_id").is_some()) == (role == Role::Egress) => {
                return Ok((socket, status));
            }
            Ok(_) => failures.push(format!("{}: unexpected service role", socket.display())),
            Err(error) => failures.push(error.to_string()),
        }
    }
    let error = CliError::Discovery {
        role: role.name(),
        details: failures.join("; "),
    };
    if let Some(rejection) = first_rejection {
        // Preserve the service envelope for JSON/YAML output after every probe failed.
        eprintln!("pathchordctl: {error}");
        return Ok(rejection);
    }
    Err(error)
}

async fn configured_socket(
    role: Role,
    layout: &RoleLayout,
    config: Option<&Path>,
    config_dir: Option<&Path>,
) -> Result<Option<PathBuf>, Box<dyn std::error::Error>> {
    let selected = SelectedSource::resolve(layout, config, config_dir)?;
    if selected.origin == pathchord_config::SourceOrigin::AccountDefault
        && !selected.path.try_exists()?
    {
        return Ok(None);
    }
    let source = selected.bind().await?;
    let loaded = source.load().await?;
    let documents = loaded.documents.iter().map(String::as_str);
    let socket = match role {
        Role::Egress => {
            pathchord_config::parse_egress_service_documents(documents)?
                .spec
                .control_socket
        }
        Role::Ingress => pathchord_policy::KubeConfig::from_documents(documents)?
            .into_policy_config()?
            .ingress_service
            .and_then(|spec| spec.control_socket),
    };
    Ok(socket.map(|path| source.base_directory().join(path)))
}

#[derive(Clone, Debug)]
struct RetryRequest {
    review: Option<(String, bool)>,
    revocation: Option<Vec<String>>,
    request_id: String,
    generation: u64,
}

fn parse_retry(input: &str) -> Result<RetryRequest, String> {
    let (id, generation) = input
        .split_once(':')
        .ok_or("expected REQUEST_ID:GENERATION")?;
    if id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(
            "expected the 32-digit hexadecimal request ID from the original command".into(),
        );
    }
    let mut revocation = None;
    let generation = if let Some((n, keys)) = generation.split_once(":revoke:") {
        let values: Vec<_> = keys.split(',').map(str::to_owned).collect();
        if !(1..=2).contains(&values.len())
            || values
                .iter()
                .any(|key| URL_SAFE_NO_PAD.decode(key).map(|v| v.len()).ok() != Some(32))
        {
            return Err("invalid revocation receipt".into());
        }
        revocation = Some(values);
        n
    } else {
        generation
    };
    let (generation, review) = if let Some((generation, review)) = generation.split_once(':') {
        let (key, ack) = review.split_once(':').ok_or("missing rotation review")?;
        if URL_SAFE_NO_PAD.decode(key).map(|v| v.len()).ok() != Some(32) {
            return Err("invalid reviewed fingerprint".into());
        }
        let acknowledged = ack
            .parse::<bool>()
            .map_err(|_| "invalid rotation acknowledgment")?;
        (generation, Some((key.to_owned(), acknowledged)))
    } else {
        (generation, None)
    };
    Ok(RetryRequest {
        review,
        revocation,
        request_id: id.to_owned(),
        generation: generation.parse().map_err(|_| "invalid generation")?,
    })
}

async fn mutate(
    socket: &Path,
    mut request: RequestEnvelope,
    retry: Option<RetryRequest>,
) -> Result<ResponseEnvelope, CliError> {
    let expected = request
        .expected_generation
        .as_mut()
        .ok_or(CliError::MissingGeneration)?;
    if let Some(retry) = retry {
        expected.value = retry.generation;
        request.request_id = retry.request_id;
    } else if request.request_id == "request-id-generation-failed" {
        return Err(CliError::RequestId(
            "no unique mutation ID available".into(),
        ));
    }
    let mut rotation = request
        .body
        .get("staged_public_key")
        .and_then(Value::as_str)
        .map(|key| format!(":{key}:{}", request.body["offline_acknowledged"] == true))
        .unwrap_or_default();
    if request.operation == "authorizations.revoke"
        && let Some(keys) = request.body["reviewed_public_keys"].as_array()
    {
        let text = keys
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(",");
        rotation = format!(":revoke:{text}");
    }
    let generation = expected.value;
    let request_id = request.request_id.clone();
    call_local(socket, request)
        .await
        .map_err(|error| CliError::Uncertain {
            socket: socket.to_owned(),
            request_id,
            generation,
            rotation,
            message: error.to_string(),
        })
}

fn status_request(actor: impl Into<String>) -> RequestEnvelope {
    pathchord_control::management::status(
        actor,
        request_id().unwrap_or_else(|_| "request-id-generation-failed".into()),
    )
}

fn run_enrollment_request(
    actor: String,
    command: EnrollmentCommand,
) -> Result<RequestEnvelope, CliError> {
    Ok(match command {
        EnrollmentCommand::RevokeKey(_) | EnrollmentCommand::RemoveSource { .. } => unreachable!(),
        EnrollmentCommand::Invite(_) | EnrollmentCommand::Export(_) => {
            unreachable!("export handled locally")
        }
        EnrollmentCommand::CancelKey(args) => {
            authorization_mutation("authorizations.cancel_key", actor, args)?
        }
        EnrollmentCommand::List => request(
            "authorizations.list",
            actor,
            serde_json::json!({}),
            vec!["status:read"],
        ),
        EnrollmentCommand::Get(args) => request(
            "authorizations.get",
            actor,
            serde_json::json!({"ingress_id": args.ingress_id}),
            vec!["status:read"],
        ),
        EnrollmentCommand::Add(args) => request_with_generation(
            "authorizations.enroll",
            actor,
            serde_json::json!({
                "ingress_id": args.ingress_id,
                "egress_id": args.egress_id,
                "public_key": args.public_key,
                "administrator_labels": parse_labels(args.labels)?,
            }),
            vec!["authorization:write"],
            args.expected_generation.ok_or(CliError::MissingMetadata)?,
        ),
        EnrollmentCommand::StageKey(args) => request_with_generation(
            "authorizations.stage_key",
            actor,
            serde_json::json!({
                "ingress_id": args.ingress_id,
                "egress_id": args.egress_id.ok_or(CliError::MissingMetadata)?,
                "public_key": args.public_key,
            }),
            vec!["authorization:write"],
            args.expected_generation.ok_or(CliError::MissingMetadata)?,
        ),
        EnrollmentCommand::PromoteKey(args) => {
            authorization_mutation("authorizations.promote_key", actor, args)?
        }
        EnrollmentCommand::Enable(args) => {
            authorization_mutation("authorizations.enable", actor, args)?
        }
        EnrollmentCommand::Disable(args) => {
            authorization_mutation("authorizations.disable", actor, args)?
        }
        EnrollmentCommand::Revoke(args) => {
            authorization_mutation("authorizations.revoke", actor, args)?
        }
        EnrollmentCommand::Delete(args) => {
            authorization_mutation("authorizations.delete", actor, args)?
        }
    })
}

fn authorization_mutation(
    operation: &str,
    actor: String,
    args: EnrollmentMutationArgs,
) -> Result<RequestEnvelope, CliError> {
    Ok(request_with_generation(
        operation,
        actor,
        serde_json::json!({"ingress_id": args.ingress_id}),
        vec!["authorization:write"],
        args.expected_generation.ok_or(CliError::MissingMetadata)?,
    ))
}

fn request(
    operation: &str,
    actor: impl Into<String>,
    body: Value,
    capabilities: Vec<&str>,
) -> RequestEnvelope {
    RequestEnvelope {
        api_version: pathchord_control::LOCAL_API_VERSION.to_owned(),
        operation: operation.to_owned(),
        request_id: request_id().unwrap_or_else(|_| "request-id-generation-failed".to_owned()),
        actor: Actor {
            id: actor.into(),
            capabilities: capabilities.into_iter().map(str::to_owned).collect(),
        },
        expected_generation: None,
        body,
    }
}

fn request_with_generation(
    operation: &str,
    actor: impl Into<String>,
    body: Value,
    capabilities: Vec<&str>,
    generation: u64,
) -> RequestEnvelope {
    let mut request = request(operation, actor, body, capabilities);
    request.expected_generation = Some(GenerationExpectation {
        scope: "authorization".to_owned(),
        value: generation,
    });
    request
}

fn parse_labels(
    labels: Vec<String>,
) -> Result<std::collections::BTreeMap<String, String>, CliError> {
    let mut parsed = std::collections::BTreeMap::new();
    for label in labels {
        let (key, value) = label
            .split_once('=')
            .ok_or_else(|| CliError::InvalidLabel {
                label: label.clone(),
            })?;
        if key.is_empty() || parsed.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(CliError::InvalidLabel { label });
        }
    }
    Ok(parsed)
}

fn request_id() -> Result<String, CliError> {
    let mut bytes = [0_u8; 16];
    fill(&mut bytes).map_err(|error| CliError::RequestId(error.to_string()))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn now_unix_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis())
}

fn write_json_file(path: &Path, value: &Value) -> std::io::Result<()> {
    let contents = serde_json::to_vec_pretty(value)?;
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(&contents)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn output_error(error: std::io::Error) -> Result<(), CliError> {
    if error.kind() == std::io::ErrorKind::BrokenPipe {
        Ok(())
    } else {
        Err(CliError::Config(format!("stdout: {error}")))
    }
}

fn print_response(
    response: &ResponseEnvelope,
    output: Output,
    detailed: bool,
) -> Result<(), CliError> {
    match output {
        Output::Json => writeln!(
            std::io::stdout().lock(),
            "{}",
            serde_json::to_string_pretty(response)?
        )
        .or_else(output_error)?,
        Output::Yaml => write!(
            std::io::stdout().lock(),
            "{}",
            serde_yaml::to_string(response)?
        )
        .or_else(output_error)?,
        Output::Human if response.ok => {
            if let Some(result) = &response.result {
                print!("{}", view::human(result, detailed));
            } else {
                println!("OK");
            }
        }
        Output::Human | Output::Wide | Output::Name => {}
    }
    if !response.ok {
        let error = response.error.as_ref().ok_or(CliError::InvalidResponse)?;
        let mut message = error.message.clone();
        match error
            .details
            .as_ref()
            .and_then(|d| d.get("reason"))
            .and_then(Value::as_str)
        {
            Some("already_enrolled") => {
                message.push_str(". Already enrolled. Inspect the existing record")
            }
            Some("identity_conflict") => message.push_str(
                ". ID belongs to another fingerprint. Verify the device or use key rotation",
            ),
            Some("revoked") => message.push_str(". Revocation is permanent for this record"),
            Some("staged_key_mismatch") => {
                message.push_str(". Staged fingerprint changed. Review it again")
            }
            Some("offline_acknowledgment_required") => message.push_str(
                ". Verify the replacement Session or explicitly acknowledge offline rotation",
            ),
            _ => {}
        }
        message.push_str(match error.code {
            ErrorCode::NotFound => ". List available resources with get before retrying",
            ErrorCode::CapabilityDenied => ". Check service access and the account permissions",
            ErrorCode::UnsupportedOperation => ". Check the daemon version and selected role",
            ErrorCode::GenerationConflict => ". Read the resource again before retrying",
            _ => "",
        });
        if error.code == ErrorCode::GenerationConflict {
            use std::fmt::Write as _;
            let _ = write!(
                message,
                " (current generation {})",
                response.observed_generation.value
            );
        }
        return Err(CliError::Remote {
            code: error.code,
            message,
        });
    }
    Ok(())
}

fn run_keygen(args: KeygenArgs, output: Output) -> Result<(), CliError> {
    let key = write_identity(&args.identity_file)?;
    let document = serde_json::json!({"public_key": key});
    match output {
        Output::Human | Output::Name | Output::Wide => println!("{key}"),
        Output::Json => println!("{}", serde_json::to_string_pretty(&document)?),
        Output::Yaml => print!("{}", serde_yaml::to_string(&document)?),
    }
    Ok(())
}

fn write_identity(path: &Path) -> Result<String, CliError> {
    let key = Zeroizing::new(rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?);
    let certificate = rcgen::CertificateParams::new(Vec::new())?.self_signed(&*key)?;
    let fingerprint = Sha256::digest(key.public_key_raw());
    let private_pem = Zeroizing::new(key.serialize_pem());
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(pathchord_config::IDENTITY_FILE_HEADER)?;
    file.write_all(certificate.pem().as_bytes())?;
    file.write_all(private_pem.as_bytes())?;
    file.sync_all()?;
    Ok(URL_SAFE_NO_PAD.encode(fingerprint))
}

async fn call_local(socket: &Path, request: RequestEnvelope) -> Result<ResponseEnvelope, CliError> {
    call_endpoint(socket, request, None).await
}

async fn call_endpoint(
    socket: &Path,
    request: RequestEnvelope,
    role: Option<Role>,
) -> Result<ResponseEnvelope, CliError> {
    #[cfg(any(unix, windows))]
    {
        pathchord_control::client::call_endpoint(socket,request).await.map_err(|e| {
            CliError::Config(format!(
                "{}: {e}. Check service state, endpoint permissions and pathchordctl config paths{}",
                socket.display(), role.map_or_else(String::new, |r|format!(" --role {}", r.name()))
            ))
        })
    }
    #[cfg(not(any(unix, windows)))]
    Err(CliError::UnsupportedTransport {
        platform: std::env::consts::OS,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use pathchord_control::{read_object, write_object};

    #[cfg(unix)]
    #[tokio::test]
    async fn uncertain_mutation_replays_original_request_and_generation() {
        let socket = std::env::temp_dir().join(format!("pc-retry-{}.sock", request_id().unwrap()));
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let first: RequestEnvelope = read_object(&mut stream).await.unwrap();
            drop(stream);
            let (mut stream, _) = listener.accept().await.unwrap();
            let replay: RequestEnvelope = read_object(&mut stream).await.unwrap();
            assert_eq!(first, replay);
            let response = ResponseEnvelope::success(
                replay.request_id,
                replay.expected_generation.unwrap(),
                serde_json::json!({}),
            );
            write_object(&mut stream, &response).await.unwrap();
        });
        let original = request_with_generation(
            "authorizations.enable",
            "operator",
            serde_json::json!({"ingress_id":"entry"}),
            vec!["authorization:write"],
            5,
        );
        let CliError::Uncertain {
            request_id,
            generation,
            ..
        } = mutate(&socket, original.clone(), None).await.unwrap_err()
        else {
            panic!("expected uncertain outcome");
        };
        let retry = parse_retry(&format!("{request_id}:{generation}")).unwrap();
        let mut next = original;
        next.request_id = super::request_id().unwrap();
        next.expected_generation.as_mut().unwrap().value = 6;
        assert!(mutate(&socket, next, Some(retry)).await.unwrap().ok);
        task.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }

    #[test]
    fn administrator_labels_require_unique_key_value_pairs() {
        assert_eq!(
            parse_labels(vec!["admin.region=jp".into()]).unwrap()["admin.region"],
            "jp"
        );
        for labels in [
            vec!["missing-separator"],
            vec!["=value"],
            vec!["a=1", "a=2"],
        ] {
            assert!(matches!(
                parse_labels(labels.into_iter().map(str::to_owned).collect()),
                Err(CliError::InvalidLabel { .. })
            ));
        }
    }

    #[test]
    fn status_and_system_proxy_requests_use_registered_capabilities() {
        let status = status_request("operator");
        assert_eq!(status.operation, "status.get");
        assert_eq!(status.actor.capabilities, ["status:read"]);
        use pathchord_control::management::{Change, Target};
        let enable = Change::EnableProxy("local-http")
            .request(Target::DirectCli, "operator", "1".into(), 1)
            .unwrap();
        assert_eq!(enable.operation, "system_proxy.enable");
        assert_eq!(enable.body["listener_id"], "local-http");
        assert_eq!(enable.actor.capabilities, ["system_proxy:write"]);
        let disable = Change::DisableProxy
            .request(Target::DirectCli, "operator", "2".into(), 1)
            .unwrap();
        assert_eq!(disable.operation, "system_proxy.disable");
        assert_eq!(disable.actor.capabilities, ["system_proxy:write"]);
    }

    #[test]
    fn parses_diagnostic_export_file_independently_of_output_format() {
        let parse = |args: &[&str]| {
            let (cli, legacy) = reads::parse(
                ["pathchordctl"]
                    .into_iter()
                    .chain(args.iter().copied())
                    .map(Into::into),
            );
            assert!(legacy);
            let Command::ExportDiagnostics(export) = cli.command else {
                panic!("expected export-diagnostics");
            };
            assert_eq!(export.file, Path::new("diagnostics.json"));
            cli.output
        };
        assert!(matches!(
            parse(&["export-diagnostics", "--output", "diagnostics.json"]),
            Output::Human
        ));
        for args in [
            [
                "--output",
                "json",
                "export-diagnostics",
                "--output",
                "diagnostics.json",
            ],
            [
                "export-diagnostics",
                "-o",
                "json",
                "--output",
                "diagnostics.json",
            ],
        ] {
            assert!(matches!(parse(&args), Output::Json));
        }
    }
}

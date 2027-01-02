//! Trusted command-line boundary for role-local synchronization. Only public
//! approvals cross the control socket. Secret inputs are file-only.
use super::{
    CliError, Output, RetryRequest, call_local, mutate, print_response, qr, reads, request,
    write_json_file,
};
use clap::{Args, Subcommand};
use pathchord_control::{
    GenerationExpectation, MAX_ENVELOPE_BYTES, ResponseEnvelope, SyncOperation as Op,
};
use pathchord_sync_protocol::jcs::parse_strict;
use serde_json::{Value, json};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

mod invitation;
mod signing;

type Result<T> = std::result::Result<T, CliError>;
fn invalid(reason: &str) -> CliError {
    CliError::Config(format!("sync: {reason}"))
}

pub(super) fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
        })
}

#[derive(Debug, Args, Default)]
pub(super) struct Input {
    /// Sync Namespace UUID, independent of the YAML namespace.
    #[arg(long)]
    source: Option<String>,
    /// Private JSON object with operation-specific fields. Use - for stdin.
    #[arg(long, short = 'f', value_name = "PRIVATE_JSON")]
    file: Option<PathBuf>,
    /// Current local sync generation. Omit to read the current generation.
    #[arg(long)]
    expected_generation: Option<u64>,
    /// Reviewed preview handle returned by sync preview.
    #[arg(long)]
    preview_id: Option<String>,
    /// Offline Commit ID, independent of the assigned publication Revision.
    #[arg(long)]
    commit_id: Option<String>,
}

#[derive(Debug, Args)]
pub(super) struct Preview {
    #[command(flatten)]
    input: Input,
    /// Mutation to review, for example detach or initialize-signing.
    #[arg(long,value_parser=parse_action)]
    operation: Op,
}

fn parse_action(raw: &str) -> std::result::Result<Op, String> {
    let action = raw.strip_prefix("sync.").unwrap_or(raw).replace('-', "_");
    Op::parse(&format!("sync.{action}"))
        .filter(|op| op.is_mutation())
        .ok_or_else(|| "expected a sync mutation".into())
}

#[derive(Debug, Args)]
pub(super) struct Export {
    #[command(flatten)]
    input: Input,
    /// New private output file. Never print exported configuration.
    #[arg(long)]
    out: PathBuf,
}

/// Keep names and capability checks tied to the shared operation registry.
#[derive(Debug, Subcommand)]
pub(super) enum Command {
    /// Inspect source status and pending work.
    Status(Input),
    /// Compare redacted changes.
    Diff(Input),
    /// Read permitted history and verification evidence.
    History(Input),
    /// Prepare an actor-bound review without applying it.
    Preview(Preview),
    /// Stage remote changes without activation.
    Fetch(Input),
    /// Fetch and reconcile eligible changes.
    Pull(Input),
    /// Capture an immutable unsigned edit in the selected local outbox.
    Commit(Input),
    /// Resolve a conflict after reviewing its current base.
    Merge(Input),
    /// Restore history as a new candidate or discard reviewed local edits.
    Restore(Input),
    /// Cancel a submission that has not been sent.
    Cancel(Input),
    /// Send reviewed queued work to an approved destination.
    Push(Input),
    /// Export selected resources to a private local file.
    Export(Export),
    /// Transfer a resource to local ownership without granting identity trust.
    Localize(Input),
    /// Explicitly rebind a previously unlinked resource.
    Link(Input),
    /// Configure a local source and its transport.
    Configure(invitation::Configure),
    /// Issue a short-lived invitation as a private file or interactive QR.
    Invite(invitation::Invite),
    /// Review a sync invitation and request a device Token.
    Join(invitation::Join),
    /// Disconnect a source with independent configuration and grant choices.
    Detach(Input),
    /// Review a change of Sync Server.
    Migrate(Input),
    /// Review source recovery evidence and Epoch changes.
    Recover {
        #[command(flatten)]
        input: Input,
        /// Without --preview-id, show the reviewed evidence before execution.
        #[arg(long,value_parser=["inspect","resume","defer","confirm"],requires="source",conflicts_with="file")]
        action: Option<String>,
        #[arg(long, requires = "action")]
        page: Option<u32>,
    },
    /// Configure role-local trust and confirm fingerprints.
    Trust(Input),
    /// Review exact changes or device grants.
    Review(Input),
    /// Sign a reviewed Commit using a local OpenSSH key or Agent.
    Sign(signing::Approve),
    /// Establish an Owner without endorsing unsigned history.
    InitializeSigning(signing::Approve),
    /// Generate a local management signing key.
    Keygen(signing::Generate),
    /// Import a local management key and show its public identity.
    KeyInfo(signing::KeyInfo),
}

impl Command {
    pub(super) fn mutation(&self) -> bool {
        !matches!(
            self,
            Self::Recover {
                action: Some(_),
                input: Input {
                    preview_id: None,
                    ..
                },
                ..
            } | Self::Status(_)
                | Self::History(_)
                | Self::Diff(_)
                | Self::Preview(_)
                | Self::Keygen(_)
                | Self::KeyInfo(_)
        )
    }
}

fn private_read(path: &Path) -> Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    let max = MAX_ENVELOPE_BYTES as u64 + 1;
    if path == Path::new("-") {
        std::io::stdin().lock().take(max).read_to_string(&mut text)
    } else {
        if !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
            return Err(invalid("input must be a regular private file"));
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
        }
        let input = options
            .open(path)
            .map_err(|_| invalid("cannot open private input"))?;
        let metadata = input
            .metadata()
            .map_err(|_| invalid("cannot inspect private input"))?;
        if !metadata.is_file() {
            return Err(invalid("input must be a regular private file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(invalid("private input must deny group and other access"));
            }
        }
        input.take(max).read_to_string(&mut text)
    }
    .map_err(|_| invalid("cannot read private input as UTF-8"))?;
    if text.len() > MAX_ENVELOPE_BYTES {
        return Err(invalid("input exceeds local control limit"));
    }
    Ok(text)
}
fn object(path: &Path) -> Result<Value> {
    let v = parse_strict(&private_read(path)?)
        .map_err(|_| invalid("expected strict JSON with unique keys"))?;
    if !v.is_object() {
        return Err(invalid("expected a JSON object"));
    }
    Ok(v)
}

fn insert(body: &mut Value, name: &str, value: Value) -> Result<()> {
    if body.get(name).is_some() {
        return Err(invalid("a field was supplied twice"));
    }
    body[name] = value;
    Ok(())
}

impl Input {
    fn body(&self) -> Result<Value> {
        let mut body = self
            .file
            .as_deref()
            .map(object)
            .transpose()?
            .unwrap_or_else(|| json!({}));
        for (field, data) in [
            ("source", &self.source),
            ("commit_id", &self.commit_id),
            ("preview_id", &self.preview_id),
        ] {
            if let Some(value) = data {
                insert(&mut body, field, json!(value))?;
            }
            if body
                .get(field)
                .is_some_and(|v| !v.as_str().is_some_and(uuid))
            {
                return Err(invalid("expected a lowercase UUID"));
            }
        }
        if contains_private_key(&body) {
            return Err(invalid("private signing keys must stay on the client"));
        }
        Ok(body)
    }
}
fn contains_private_key(value: &Value) -> bool {
    match value {
        Value::String(s) => s.contains("PRIVATE KEY-----"),
        Value::Object(o) => o.iter().any(|(k, v)| {
            matches!(
                normalize(k).as_str(),
                "privatekey" | "keypath" | "agent" | "sshauthsock" | "passphrase"
            ) || contains_private_key(v)
        }),
        Value::Array(a) => a.iter().any(contains_private_key),
        _ => false,
    }
}

fn normalize(key: &str) -> String {
    key.to_ascii_lowercase().replace(['-', '_', '.'], "")
}

fn redact(value: &mut Value) {
    match value {
        Value::Array(a) => a.iter_mut().for_each(redact),
        Value::Object(o) => {
            for (k, v) in o {
                let name = normalize(k);
                if matches!(
                    name.as_str(),
                    "content"
                        | "body"
                        | "payload"
                        | "yaml"
                        | "document"
                        | "headers"
                        | "url"
                        | "bearer"
                        | "invitation"
                        | "publication"
                        | "raw"
                ) || [
                    "privatekey",
                    "secret",
                    "password",
                    "passphrase",
                    "credential",
                    "token",
                    "authorizationheader",
                ]
                .iter()
                .any(|s| name.contains(s))
                {
                    *v = json!("[redacted]");
                } else {
                    redact(v)
                }
            }
        }
        Value::String(s)
            if s.contains("PRIVATE KEY-----") || s.to_ascii_lowercase().contains("bearer ") =>
        {
            *s = "[redacted]".into()
        }
        _ => (),
    }
}
fn response(mut result: ResponseEnvelope, output: Output) -> Result<()> {
    if let Some(err) = &mut result.error {
        err.message = "sync request rejected".into();
        err.details = None;
    }
    let partial = result.result.as_ref().is_some_and(|v| {
        v["partial"] == true
            || v["exit_code"].as_i64().is_some_and(|code| code != 0)
            || ["destinations", "targets", "results"].iter().any(|field| {
                v[field].as_array().is_some_and(|rows| {
                    rows.iter().any(|r| {
                        r["ok"] == false
                            || ["status", "outcome"].iter().any(|k| {
                                matches!(
                                    r[k].as_str(),
                                    Some(
                                        "refused"
                                            | "unconfirmed"
                                            | "blocked"
                                            | "failed"
                                            | "receipt_only"
                                            | "unknown"
                                    )
                                )
                            })
                    })
                })
            })
    });
    if let Some(value) = result.result.as_mut() {
        redact(value)
    }
    if matches!(output, Output::Human) && result.ok {
        let mut stdout = std::io::stdout().lock();
        writeln!(
            stdout,
            "Sync generation {}",
            result.observed_generation.value
        )
        .or_else(crate::output_error)?;
        if let Some(detail) = result.result {
            for line in serde_json::to_string_pretty(&detail)?.lines() {
                writeln!(stdout, "{}", crate::view::safe(line, 4096))
                    .or_else(crate::output_error)?;
            }
        }
    } else {
        print_response(&result, output, false)?;
    }
    if partial {
        return Err(invalid(
            "some destinations were refused or remain unconfirmed. Inspect sync status before retrying",
        ));
    }
    Ok(())
}

fn envelope(
    op: Op,
    actor: &str,
    body: Value,
    generation: Option<u64>,
) -> pathchord_control::RequestEnvelope {
    let mut caps = op.capabilities().to_vec();
    if op == Op::Preview
        && let Some(target) = body["operation"].as_str().and_then(Op::parse)
    {
        caps.extend_from_slice(target.capabilities());
        if target == Op::Review && body["body"].get("group_id").is_some() {
            caps.push("config:apply");
        }
    }
    if op == Op::Review && body.get("group_id").is_some() {
        caps.push("config:apply");
    }
    if op == Op::Review
        && (body.get("credentials").is_some() || body.get("accept_sensitive").is_some())
        || op == Op::Preview
            && (body["body"].get("credentials").is_some()
                || body["body"].get("accept_sensitive").is_some())
    {
        caps.push("sync:write");
    }
    let mut req = request(op.as_str(), actor, body, caps);
    req.expected_generation = generation.map(|value| GenerationExpectation {
        scope: "sync".into(),
        value,
    });
    req
}

async fn query(socket: &Path, actor: &str, op: Op, body: Value) -> Result<ResponseEnvelope> {
    let reply = call_local(socket, envelope(op, actor, body, None))
        .await
        .map_err(|_| invalid("local sync request failed"))?;
    if reply.ok && reply.observed_generation.scope != "sync" {
        return Err(CliError::InvalidResponse);
    }
    Ok(reply)
}

enum Destination {
    Console,
    Export(PathBuf),
    Invite(invitation::Display),
}

fn prepare_output(path: &Path) -> Result<()> {
    if path == Path::new("-")
        || !std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        return Err(invalid("choose a new private output file"));
    }
    Ok(())
}

fn save(path: &Path, value: &Value) -> Result<()> {
    write_json_file(path, value).map_err(|_| invalid("cannot create private output file"))
}

pub(super) async fn run(
    command: Command,
    target: reads::Target,
    output: Output,
    retry: Option<RetryRequest>,
) -> Result<()> {
    // Preflight invitation type, TTY and private inputs before discovery or
    // any request, including a read-only status probe.
    let mut destination = Destination::Console;
    let mut signing = None;
    let mut preview = None;
    let (op, input, prepared) = match command {
        Command::Keygen(args) => return args.run(output),
        Command::KeyInfo(args) => return args.run(output),
        Command::Configure(args) => {
            let body = args.body()?;
            (Op::Configure, args.input, Some(body))
        }
        Command::Invite(args) => {
            destination = Destination::Invite(args.display.preflight(output)?);
            (Op::Invite, args.input, None)
        }
        Command::Join(args) => {
            let body = args.body()?;
            (Op::Join, args.input, Some(body))
        }
        Command::Preview(args) => {
            preview = Some(args.operation);
            (Op::Preview, args.input, None)
        }
        Command::Export(args) => {
            prepare_output(&args.out)?;
            destination = Destination::Export(args.out);
            (Op::Export, args.input, None)
        }
        Command::Sign(args) => {
            signing = args.signer.plan(retry.is_some())?;
            (Op::Sign, args.input, None)
        }
        Command::InitializeSigning(args) => {
            signing = args.signer.plan(retry.is_some())?;
            (Op::InitializeSigning, args.input, None)
        }
        Command::Status(i) => (Op::Status, i, None),
        Command::Diff(i) => (Op::Diff, i, None),
        Command::History(i) => (Op::History, i, None),
        Command::Fetch(i) => (Op::Fetch, i, None),
        Command::Pull(i) => (Op::Pull, i, None),
        Command::Commit(i) => (Op::Commit, i, None),
        Command::Merge(i) => (Op::Merge, i, None),
        Command::Restore(i) => (Op::Restore, i, None),
        Command::Cancel(i) => (Op::Cancel, i, None),
        Command::Push(i) => (Op::Push, i, None),
        Command::Localize(i) => (Op::Localize, i, None),
        Command::Link(i) => (Op::Link, i, None),
        Command::Detach(i) => (Op::Detach, i, None),
        Command::Migrate(i) => (Op::Migrate, i, None),
        Command::Recover {
            input,
            action,
            page,
        } => {
            let mut body = input.body()?;
            let mut op = Op::Recover;
            if let Some(action) = action {
                if matches!(action.as_str(), "inspect" | "resume") && input.preview_id.is_some() {
                    return Err(invalid("inspection is read-only"));
                }
                body["action"] = json!(action);
                if let Some(page) = page {
                    body["page"] = json!(page)
                }
                if input.preview_id.is_none() {
                    preview = Some(Op::Recover);
                    op = Op::Preview;
                }
            }
            (op, input, Some(body))
        }
        Command::Trust(i) => (Op::Trust, i, None),
        Command::Review(i) => (Op::Review, i, None),
    };
    let mut body = match prepared {
        Some(v) => v,
        None => input.body()?,
    };
    if let Some(operation) = preview {
        if body.get("preview_id").is_some() {
            return Err(invalid("preview requires unreviewed choices"));
        }
        body = json!({"operation":operation.as_str(),"body":body});
    }
    if !op.is_mutation() && (input.expected_generation.is_some() || input.preview_id.is_some()) {
        return Err(invalid(
            "generation and preview handles apply only to mutations",
        ));
    }
    if let (Some(retry), Some(expected)) = (&retry, input.expected_generation)
        && retry.generation != expected
    {
        return Err(invalid("retry generation mismatch"));
    }
    let (socket, status) = target.resolve(None).await?;
    if let Some(status) = status
        && !status.ok
    {
        return response(status, output);
    }
    let actor = &target.actor;
    if !op.is_mutation() {
        return response(query(&socket, actor, op, body).await?, output);
    }
    let mut generation = retry
        .as_ref()
        .map(|r| r.generation)
        .or(input.expected_generation);
    if let Some(signer) = signing {
        let preview = signer
            .prepare(&socket, actor, op, &mut body, generation)
            .await?;
        generation = Some(preview);
    }
    let generation = if let Some(expected) = generation {
        expected
    } else {
        let status = query(&socket, actor, Op::Status, json!({})).await?;
        if !status.ok {
            return response(status, output);
        }
        status.observed_generation.value
    };
    let mut reply = mutate(&socket, envelope(op, actor, body, Some(generation)), retry)
        .await
        .map_err(|mut e| {
            if let CliError::Uncertain {
                message, rotation, ..
            } = &mut e
            {
                *message = "sync transport failed".into();
                rotation.clear();
            }
            e
        })?;
    if !reply.ok {
        return response(reply, output);
    }
    if reply.observed_generation.scope != "sync" {
        return Err(CliError::InvalidResponse);
    }
    if reply
        .result
        .as_ref()
        .is_some_and(|value| value["one_time_output"] == true)
    {
        return Err(invalid(
            "operation previously completed. Its private output cannot be replayed",
        ));
    }
    match destination {
        Destination::Console => (),
        Destination::Invite(display) => {
            let invitation = reply
                .result
                .as_mut()
                .and_then(|r| r.get_mut("invitation"))
                .ok_or(CliError::InvalidResponse)?
                .take();
            if display.emit(invitation)? {
                return Ok(());
            }
            reply.result = Some(json!({"saved":true}));
        }
        Destination::Export(path) => {
            let result = reply.result.as_ref().ok_or(CliError::InvalidResponse)?;
            let yaml = result["yaml"].as_str().ok_or(CliError::InvalidResponse)?;
            {
                let mut options = std::fs::OpenOptions::new();
                options.create_new(true).write(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                let mut file = options.open(path)?;
                std::io::Write::write_all(&mut file, yaml.as_bytes())?;
                file.sync_all()?;
            }
            reply.result = Some(json!({"saved":true}));
        }
    }
    response(reply, output)
}

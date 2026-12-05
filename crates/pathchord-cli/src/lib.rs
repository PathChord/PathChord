//! Local management client for the PathChord control plane.

use pathchord_control::{service_shutdown_signal, wait_for_shutdown};
pub use pathchord_ingressd::IngressArgs;
use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::{ArgAction, Args, Parser, Subcommand};
use getrandom::fill;
use pathchord_core::{PathReady, ProtocolLimits};
#[cfg(test)]
use pathchord_egress::TargetRequest;
use pathchord_egress::{
    AuthorizationControlDispatcher, AuthorizationStore, EgressNode, EgressNodeConfig,
    TcpTargetConnector,
};
use pathchord_ingress::{
    Actor, DEFAULT_MAX_CONCURRENT_CONTROL_REQUESTS, ErrorCode, LOCAL_API_VERSION,
    LocalControlServer, LocalProtocolError, RequestEnvelope, ResponseEnvelope, RuntimeError,
    WebBearerToken, WebGateway, WebGatewayConfig,
};
#[cfg(test)]
use pathchord_ingress::{
    BoxedLocalConnection, FlowBridgeError, IngressTargetDialer, ListenerDescriptor, ListenerKind,
    ListenerRuntime, TargetAddress, TargetHost,
};
#[cfg(any(unix, windows, test))]
use pathchord_ingress::{read_object, write_object};
use pathchord_noise::{StaticKeypair, generate_static_keypair};
#[cfg(test)]
use pathchord_policy::{FallbackAction, PolicyConfig};

mod configuration;
mod egress_configuration;

use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroizing;

/// Default local control endpoint.
#[cfg(not(windows))]
pub const DEFAULT_SOCKET_PATH: &str = "/run/pathchord/ingress.sock";

#[cfg(windows)]
pub const DEFAULT_SOCKET_PATH: &str = r"\\.\pipe\pathchord-ingress";

#[cfg(not(windows))]
pub const DEFAULT_EGRESS_SOCKET_PATH: &str = "/run/pathchord/egress.sock";

#[cfg(windows)]
pub const DEFAULT_EGRESS_SOCKET_PATH: &str = r"\\.\pipe\pathchord-egress";

const IDENTITY_FILE_HEADER: &[u8] = b"PATHCHORD-IDENTITY-V1\n";
const DEFAULT_EGRESS_BIND: &str = "0.0.0.0:7443";
const DEFAULT_MAX_CONCURRENT_PATHS: usize = 256;

#[derive(Debug, Parser)]
#[command(name = "pathchord", version, about = "PathChord management client")]
pub struct Cli {
    /// Local Unix socket or platform control endpoint.
    #[arg(long, global = true)]
    pub socket: Option<PathBuf>,
    /// Requested actor; local control assigns the authenticated OS owner instead.
    #[arg(long, global = true, default_value = "local-admin")]
    pub actor: String,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Command {
    /// Run the Ingress service.
    Ingress(IngressArgs),
    /// Run the Egress service.
    Egress(EgressArgs),
    /// Query local runtime status.
    Status,
    /// Manage the Windows system-proxy control-plane switch.
    #[command(subcommand)]
    SystemProxy(SystemProxyCommand),
    /// Manage explicit endpoint enrollment.
    Enroll(EnrollmentArgs),
    /// Generate a local static identity file and print its public key.
    Keygen(KeygenArgs),
}

#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct EgressArgs {
    /// Resource file or directory; overrides environment and account defaults.
    #[arg(short = 'c', long, conflicts_with = "config_dir")]
    pub config: Option<PathBuf>,
    /// Configuration directory; overrides environment and account defaults.
    #[arg(short = 'C', long, conflicts_with = "config")]
    pub config_dir: Option<PathBuf>,
    /// Public Path listener address; may be repeated.
    #[arg(long = "bind", action = ArgAction::Append)]
    pub binds: Vec<SocketAddr>,
    /// Canonical Egress identity bound into the Noise prologue.
    #[arg(long)]
    pub egress_id: Option<String>,
    /// Versioned private identity file.
    #[arg(long)]
    pub identity: Option<PathBuf>,
    /// Egress-owned SQLite authorization database.
    #[arg(long)]
    pub authorization_db: Option<PathBuf>,
    /// Local authorization control socket or Named Pipe.
    #[arg(long)]
    pub control_socket: Option<PathBuf>,
    #[arg(long)]
    pub max_wire_bandwidth_bps: Option<u64>,
    #[arg(long)]
    pub max_inbound_target_connections: Option<usize>,
    #[arg(long)]
    pub quota_remaining: Option<u64>,
    #[arg(long)]
    pub traffic_multiplier_basis_points: Option<u32>,
    /// Optional authorization Web Gateway bind.
    #[arg(long)]
    pub web_bind: Option<SocketAddr>,
    #[arg(long)]
    pub web_token_file: Option<PathBuf>,
    #[arg(long = "web-origin")]
    pub web_origins: Vec<String>,
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub web_protected_transport: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct KeygenArgs {
    /// New private identity file. Existing files are never overwritten.
    #[arg(long)]
    pub output: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct EnrollmentArgs {
    #[command(subcommand)]
    pub command: EnrollmentCommand,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum EnrollmentCommand {
    /// List Egress authorization records.
    List,
    /// Get one Egress authorization record.
    Get(EnrollmentGetArgs),
    /// Enroll and enable one Ingress public key.
    Add(EnrollmentAddArgs),
    /// Permit new Paths for an existing record.
    Enable(EnrollmentMutationArgs),
    /// Disable an existing record and clean up its live resources.
    Disable(EnrollmentMutationArgs),
    /// Permanently revoke an existing record.
    Revoke(EnrollmentMutationArgs),
    /// Delete an existing record after live-resource cleanup.
    Delete(EnrollmentMutationArgs),
}

#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct EnrollmentGetArgs {
    #[arg(long)]
    pub ingress_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct EnrollmentAddArgs {
    #[arg(long)]
    pub ingress_id: String,
    #[arg(long)]
    pub egress_id: String,
    /// Unpadded base64url Curve25519 public key.
    #[arg(long, allow_hyphen_values = true)]
    pub public_key: String,
    #[arg(long)]
    pub expected_generation: u64,
    /// Administrator label in KEY=VALUE form. May be repeated.
    #[arg(long = "label", value_name = "KEY=VALUE")]
    pub labels: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct EnrollmentMutationArgs {
    #[arg(long)]
    pub ingress_id: String,
    #[arg(long)]
    pub expected_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum SystemProxyCommand {
    /// Enable system proxy using an existing HTTP or SOCKS listener.
    Enable(SystemProxyEnableArgs),
    /// Restore the previous system-proxy state.
    Disable,
}

#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct SystemProxyEnableArgs {
    /// Listener ID to use as the system-proxy endpoint.
    #[arg(long)]
    pub listener_id: String,
}

impl Command {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Ingress(_) => "ingress",
            Self::Egress(_) => "egress",
            Self::Status => "status",
            Self::SystemProxy(SystemProxyCommand::Enable(_)) => "system-proxy enable",
            Self::SystemProxy(SystemProxyCommand::Disable) => "system-proxy disable",
            Self::Enroll(_) => "enroll",
            Self::Keygen(_) => "keygen",
        }
    }
}

#[derive(Debug, Error)]
pub enum CliError {
    #[error("configuration source selection failed: {0}")]
    SharedConfiguration(#[from] pathchord_config::ConfigurationError),
    #[error("configuration source selection failed: {0}")]
    ConfigurationSource(#[from] configuration::ConfigurationError),
    #[error("configuration source {path} could not be loaded: {source}")]
    ConfigurationLoad {
        path: PathBuf,
        source: pathchord_ingress::ReloadError,
    },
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
    #[error("cannot read configuration {path}: {source}")]
    ConfigRead {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("Egress configuration is invalid: {0}")]
    EgressConfiguration(&'static str),
    #[error("Egress configuration source is invalid: {0}")]
    EgressConfigurationSource(String),
    #[error("configuration validation failed: {0}")]
    Config(#[from] pathchord_policy::ConfigError),
    #[error("local control server failed: {0}")]
    LocalServer(#[from] pathchord_ingress::LocalServerError),
    #[error("listener runtime failed: {0}")]
    Runtime(#[from] RuntimeError),
    #[error("runtime observation update failed: {0}")]
    Observation(String),
    #[error("listener {listener_id} of kind {kind} is not supported by the current runtime")]
    UnsupportedListenerKind { listener_id: String, kind: String },
    #[error("listener {listener_id} has invalid bind address {bind}")]
    InvalidListenerBind { listener_id: String, bind: String },
    #[error("an identity file is required when Egress topology is configured")]
    MissingIdentity,
    #[error("identity file is invalid")]
    InvalidIdentity,
    #[error("identity file permissions must deny group and other access")]
    InsecureIdentityPermissions,
    #[error("Web bearer token file is invalid")]
    InvalidWebToken,
    #[error("Web bearer token file permissions must deny group and other access")]
    InsecureWebTokenPermissions,
    #[error("identity file I/O failed: {0}")]
    IdentityIo(#[from] std::io::Error),
    #[error("diagnostic logging failed: {0}")]
    DiagnosticLogging(std::io::Error),
    #[error("Noise identity operation failed: {0}")]
    Noise(#[from] pathchord_noise::NoiseError),
    #[error("Ingress data plane failed: {0}")]
    DataPlane(#[from] pathchord_ingress::DataPlaneError),
    #[error("Egress node failed: {0}")]
    EgressNode(#[from] pathchord_egress::EgressNodeError),
    #[error("Egress authorization store failed: {0}")]
    AuthorizationStore(#[from] pathchord_egress::AuthorizationStoreError),
    #[error("shutdown signal failed: {0}")]
    ShutdownSignal(String),
    #[error("Transit adapter failed: {0}")]
    Transit(#[from] pathchord_transit::TransitError),
    #[error("Transit credential provider failed: {0}")]
    TransitCredential(#[from] pathchord_transit::TransitCredentialError),
    #[error("subscription runtime failed: {0}")]
    Subscription(#[from] pathchord_transit::SubscriptionError),
    #[error("DNS runtime failed: {0}")]
    Dns(#[from] pathchord_ingress::DnsError),
    #[error("DNS adapter failed: {0}")]
    DnsAdapter(#[from] pathchord_ingress::DnsAdapterError),
    #[error("Ingress control service failed: {0}")]
    Control(#[from] pathchord_ingress::ControlError),
    #[error("Ingress control worker stopped: {0}")]
    ControlWorker(#[from] tokio::task::JoinError),
    #[error("Ingress control store failed: {0}")]
    ControlStore(#[from] pathchord_ingress::IngressControlStoreError),
    #[error("configuration hot reload failed: {0}")]
    Reload(#[from] pathchord_ingress::ReloadError),
    #[error("Web Gateway failed: {0}")]
    WebGateway(#[from] pathchord_ingress::WebGatewayError),
    #[error("Ingress platform runtime failed: {0}")]
    PlatformRuntime(#[from] pathchord_ingress::IngressPlatformError),
}

pub fn status_request(actor: impl Into<String>) -> RequestEnvelope {
    request(
        "status.get",
        actor,
        serde_json::json!({}),
        vec!["status:read"],
    )
}

pub fn system_proxy_enable_request(
    actor: impl Into<String>,
    listener_id: impl Into<String>,
) -> RequestEnvelope {
    request(
        "system_proxy.enable",
        actor,
        serde_json::json!({"listener_id": listener_id.into()}),
        vec!["system_proxy:write"],
    )
}

pub fn system_proxy_disable_request(actor: impl Into<String>) -> RequestEnvelope {
    request(
        "system_proxy.disable",
        actor,
        serde_json::json!({}),
        vec!["system_proxy:write"],
    )
}

pub fn authorizations_list_request(actor: impl Into<String>) -> RequestEnvelope {
    request(
        "authorizations.list",
        actor,
        serde_json::json!({}),
        vec!["status:read"],
    )
}

pub fn authorization_get_request(
    actor: impl Into<String>,
    ingress_id: impl Into<String>,
) -> RequestEnvelope {
    request(
        "authorizations.get",
        actor,
        serde_json::json!({"ingress_id": ingress_id.into()}),
        vec!["status:read"],
    )
}

pub fn authorization_enroll_request(
    actor: impl Into<String>,
    ingress_id: impl Into<String>,
    egress_id: impl Into<String>,
    public_key: impl Into<String>,
    expected_generation: u64,
    administrator_labels: BTreeMap<String, String>,
) -> RequestEnvelope {
    request_with_generation(
        "authorizations.enroll",
        actor,
        serde_json::json!({
            "ingress_id": ingress_id.into(),
            "egress_id": egress_id.into(),
            "public_key": public_key.into(),
            "administrator_labels": administrator_labels,
        }),
        vec!["authorization:write"],
        expected_generation,
    )
}

pub fn authorization_enable_request(
    actor: impl Into<String>,
    ingress_id: impl Into<String>,
    expected_generation: u64,
) -> RequestEnvelope {
    authorization_mutation_request(
        "authorizations.enable",
        actor,
        ingress_id,
        expected_generation,
    )
}

pub fn authorization_disable_request(
    actor: impl Into<String>,
    ingress_id: impl Into<String>,
    expected_generation: u64,
) -> RequestEnvelope {
    authorization_mutation_request(
        "authorizations.disable",
        actor,
        ingress_id,
        expected_generation,
    )
}

pub fn authorization_revoke_request(
    actor: impl Into<String>,
    ingress_id: impl Into<String>,
    expected_generation: u64,
) -> RequestEnvelope {
    authorization_mutation_request(
        "authorizations.revoke",
        actor,
        ingress_id,
        expected_generation,
    )
}

pub fn authorization_delete_request(
    actor: impl Into<String>,
    ingress_id: impl Into<String>,
    expected_generation: u64,
) -> RequestEnvelope {
    authorization_mutation_request(
        "authorizations.delete",
        actor,
        ingress_id,
        expected_generation,
    )
}

fn authorization_mutation_request(
    operation: &'static str,
    actor: impl Into<String>,
    ingress_id: impl Into<String>,
    expected_generation: u64,
) -> RequestEnvelope {
    request_with_generation(
        operation,
        actor,
        serde_json::json!({"ingress_id": ingress_id.into()}),
        vec!["authorization:write"],
        expected_generation,
    )
}

fn request(
    operation: &str,
    actor: impl Into<String>,
    body: Value,
    capabilities: Vec<&str>,
) -> RequestEnvelope {
    RequestEnvelope {
        api_version: LOCAL_API_VERSION.to_owned(),
        operation: operation.to_owned(),
        request_id: request_id().unwrap_or_else(|_| "cli-request-id-unavailable".to_owned()),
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
    expected_generation: u64,
) -> RequestEnvelope {
    let mut request = request(operation, actor, body, capabilities);
    request.expected_generation = Some(pathchord_ingress::GenerationExpectation {
        scope: "authorization".to_owned(),
        value: expected_generation,
    });
    request
}

fn parse_labels(labels: Vec<String>) -> Result<BTreeMap<String, String>, CliError> {
    let mut parsed = BTreeMap::new();
    for label in labels {
        let Some((key, value)) = label.split_once('=') else {
            return Err(CliError::InvalidLabel { label });
        };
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

impl From<pathchord_ingressd::ServiceError> for CliError {
    fn from(error: pathchord_ingressd::ServiceError) -> Self {
        use pathchord_ingressd::ServiceError;
        match error {
            ServiceError::SharedConfiguration(value) => Self::SharedConfiguration(value),
            ServiceError::ConfigurationLoad { path, source } => {
                Self::ConfigurationLoad { path, source }
            }
            ServiceError::Config(value) => Self::Config(value),
            ServiceError::LocalServer(value) => Self::LocalServer(value),
            ServiceError::Runtime(value) => Self::Runtime(value),
            ServiceError::Observation(value) => Self::Observation(value),
            ServiceError::InvalidListenerBind { listener_id, bind } => {
                Self::InvalidListenerBind { listener_id, bind }
            }
            ServiceError::MissingIdentity => Self::MissingIdentity,
            ServiceError::InvalidIdentity => Self::InvalidIdentity,
            ServiceError::InsecureIdentityPermissions => Self::InsecureIdentityPermissions,
            ServiceError::InvalidWebToken => Self::InvalidWebToken,
            ServiceError::InsecureWebTokenPermissions => Self::InsecureWebTokenPermissions,
            ServiceError::IdentityIo(value) => Self::IdentityIo(value),
            ServiceError::DiagnosticLogging(value) => Self::DiagnosticLogging(value),
            ServiceError::Noise(value) => Self::Noise(value),
            ServiceError::DataPlane(value) => Self::DataPlane(value),
            ServiceError::ShutdownSignal(value) => Self::ShutdownSignal(value),
            ServiceError::Transit(value) => Self::Transit(value),
            ServiceError::TransitCredential(value) => Self::TransitCredential(value),
            ServiceError::Subscription(value) => Self::Subscription(value),
            ServiceError::Dns(value) => Self::Dns(value),
            ServiceError::DnsAdapter(value) => Self::DnsAdapter(value),
            ServiceError::Control(value) => Self::Control(value),
            ServiceError::ControlWorker(value) => Self::ControlWorker(value),
            ServiceError::ControlStore(value) => Self::ControlStore(value),
            ServiceError::Reload(value) => Self::Reload(value),
            ServiceError::WebGateway(value) => Self::WebGateway(value),
            ServiceError::PlatformRuntime(value) => Self::PlatformRuntime(value),
        }
    }
}

impl CliError {
    pub fn service_failure_reason(&self) -> &'static str {
        match self {
            Self::DiagnosticLogging(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                "invalid_log_level"
            }
            Self::DiagnosticLogging(_) => "log_initialization_failed",
            Self::ConfigurationLoad { .. } | Self::SharedConfiguration(_) | Self::Config(_) => {
                "configuration_failed"
            }
            Self::LocalServer(_) | Self::WebGateway(_) => "management_failed",
            _ => "service_failed",
        }
    }
}

pub async fn run(cli: Cli) -> Result<(), CliError> {
    let Cli {
        socket,
        actor,
        command,
    } = cli;
    let explicit_socket = socket.clone();
    let socket = socket.unwrap_or_else(|| match &command {
        Command::Enroll(_) => {
            configuration::default_control_socket("egress.sock", DEFAULT_EGRESS_SOCKET_PATH)
        }
        _ => configuration::default_control_socket("ingress.sock", DEFAULT_SOCKET_PATH),
    });
    match command {
        Command::Ingress(args) => run_ingress_service(explicit_socket, args).await,
        Command::Egress(mut args) => {
            if args.control_socket.is_none() {
                args.control_socket = explicit_socket;
            }
            run_egress(args).await
        }
        Command::Enroll(args) => run_enrollment(&socket, actor, args.command).await,
        Command::Keygen(args) => run_keygen(args),
        Command::Status => {
            let response = call_local(&socket, status_request(actor)).await?;
            print_response(response)
        }
        Command::SystemProxy(SystemProxyCommand::Enable(args)) => {
            let generation = local_configuration_generation(&socket, &actor).await?;
            let mut request = system_proxy_enable_request(actor, args.listener_id);
            request.expected_generation = Some(pathchord_ingress::GenerationExpectation {
                scope: "configuration".to_owned(),
                value: generation,
            });
            let response = call_local(&socket, request).await?;
            print_response(response)
        }
        Command::SystemProxy(SystemProxyCommand::Disable) => {
            let generation = local_configuration_generation(&socket, &actor).await?;
            let mut request = system_proxy_disable_request(actor);
            request.expected_generation = Some(pathchord_ingress::GenerationExpectation {
                scope: "configuration".to_owned(),
                value: generation,
            });
            let response = call_local(&socket, request).await?;
            print_response(response)
        }
    }
}

pub use pathchord_egress::{DiagnosticLevel, DiagnosticRole, log_service_event};

/// Starts the Ingress service from its dedicated service executable.
pub async fn run_ingress_service(
    socket: Option<PathBuf>,
    args: IngressArgs,
) -> Result<(), CliError> {
    pathchord_ingressd::run_ingress_service(socket, args)
        .await
        .map_err(Into::into)
}

async fn local_configuration_generation(
    socket: &std::path::Path,
    actor: &str,
) -> Result<u64, CliError> {
    let response = call_local(socket, status_request(actor)).await?;
    if let Some(error) = response.error {
        return Err(CliError::Remote {
            code: error.code,
            message: error.message,
        });
    }
    response
        .result
        .and_then(|result| {
            result
                .get("configuration_generation")
                .and_then(Value::as_u64)
        })
        .ok_or_else(|| {
            CliError::Observation("local status lacks configuration generation".to_owned())
        })
}

async fn run_enrollment(
    socket: &std::path::Path,
    actor: String,
    command: EnrollmentCommand,
) -> Result<(), CliError> {
    let request = match command {
        EnrollmentCommand::List => authorizations_list_request(actor),
        EnrollmentCommand::Get(args) => authorization_get_request(actor, args.ingress_id),
        EnrollmentCommand::Add(args) => authorization_enroll_request(
            actor,
            args.ingress_id,
            args.egress_id,
            args.public_key,
            args.expected_generation,
            parse_labels(args.labels)?,
        ),
        EnrollmentCommand::Enable(args) => {
            authorization_enable_request(actor, args.ingress_id, args.expected_generation)
        }
        EnrollmentCommand::Disable(args) => {
            authorization_disable_request(actor, args.ingress_id, args.expected_generation)
        }
        EnrollmentCommand::Revoke(args) => {
            authorization_revoke_request(actor, args.ingress_id, args.expected_generation)
        }
        EnrollmentCommand::Delete(args) => {
            authorization_delete_request(actor, args.ingress_id, args.expected_generation)
        }
    };
    print_response(call_local(socket, request).await?)
}

async fn run_egress(args: EgressArgs) -> Result<(), CliError> {
    pathchord_egress::configure_diagnostic_logging(DiagnosticRole::Egress)
        .map_err(CliError::DiagnosticLogging)?;
    let args = egress_configuration::resolve(args).await?;
    let identity = Arc::new(load_identity(&args.identity)?);
    let authorizations = Arc::new(AuthorizationStore::open(
        &args.authorization_db,
        pathchord_egress::EgressId::new(args.egress_id.clone()),
        *identity.public(),
    )?);
    let node = Arc::new(
        EgressNode::bind(
            EgressNodeConfig {
                binds: args.binds,
                egress_id: args.egress_id,
                identity: pathchord_egress::EgressPathIdentity::Noise(identity),
                authorizations: Arc::clone(&authorizations),
                protocol_limits: ProtocolLimits::default(),
                ready_limits: PathReady {
                    max_frame_payload: ProtocolLimits::HARD_MAX_FRAME_PAYLOAD as u64,
                    max_control_payload: ProtocolLimits::HARD_MAX_CONTROL_PAYLOAD as u64,
                    max_session_buffering: ProtocolLimits::HARD_MAX_SESSION_BUFFERING as u64,
                },
                required_capabilities: 1,
                supported_capabilities: 0b11,
                max_concurrent_paths: args.max_concurrent_paths,
                capacity_bps: args.max_wire_bandwidth_bps,
                max_inbound_target_connections: args.max_inbound_target_connections,
                remote_dns_only: args.remote_dns_only,
                quota_remaining: args.quota_remaining,
                traffic_multiplier_basis_points: args.traffic_multiplier_basis_points,
            },
            TcpTargetConnector::new(),
        )
        .await?,
    );
    let cleanup_node = Arc::clone(&node);
    let status_node = Arc::clone(&node);
    let resources_node = Arc::clone(&node);
    let dispatcher = AuthorizationControlDispatcher::new(authorizations)
        .with_cleanup_hook(move |_| {
            let cleanup_node = Arc::clone(&cleanup_node);
            async move {
                cleanup_node
                    .reconcile_authorizations_until(Duration::from_secs(10))
                    .await
                    .map_err(|error| error.to_string())
            }
        })
        .with_status_hook(move || {
            let status_node = Arc::clone(&status_node);
            async move {
                let snapshot = status_node.snapshot().map_err(|error| error.to_string())?;
                let activity = status_node
                    .authorization_activity()
                    .map_err(|error| error.to_string())?;
                Ok(serde_json::json!({
                    "running": snapshot.running,
                    "local_addr": snapshot.local_addr.to_string(),
                    "accepted_paths": snapshot.accepted_paths,
                    "admitted_paths": snapshot.admitted_paths,
                    "active_paths": snapshot.active_paths,
                    "active_sessions": snapshot.active_sessions,
                    "active_streams": snapshot.active_streams,
                    "active_target_connections": snapshot.active_target_connections,
                    "last_session_end": snapshot.last_session_end,
                    "path_diagnostics": status_node.diagnostic_snapshot().map(|value| value.path_summary()),
                    "target_open": {
                        "attempts": snapshot.target_open_attempts,
                        "successes": snapshot.target_open_successes,
                        "failures": snapshot.target_open_failures,
                        "last": snapshot.last_target_open.as_ref().map(|last| serde_json::json!({
                            "hostname": last.hostname,
                            "port": last.port,
                            "phase": last.phase,
                            "result": last.result,
                            "error_kind": last.error_kind,
                        })),
                    },
                    "authorization_activity": activity,
                    "quota_remaining": snapshot.quota_remaining,
                    "traffic_multiplier_basis_points": snapshot.traffic_multiplier_basis_points,
                }))
            }
        })
        .with_resources_hook(move || {
            let resources_node = Arc::clone(&resources_node);
            async move {
                let (path_metrics, stream_metrics) = resources_node.management_resources().map_err(|error| error.to_string())?;
                Ok(serde_json::json!({"path_metrics": path_metrics, "stream_metrics": stream_metrics}))
            }
        });
    let server = LocalControlServer::bind(args.control_socket, dispatcher)?;
    let web_dispatcher = server.shared_dispatcher();
    let web_gateway = if let Some(bind) = args.web_bind {
        Some(
            WebGateway::bind(
                WebGatewayConfig {
                    bind,
                    authorizations_enabled: true,
                    bearer_token: args
                        .web_token_file
                        .as_deref()
                        .map(load_web_token)
                        .transpose()?,
                    allowed_origins: args.web_origins.into_iter().collect(),
                    protected_transport: args.web_protected_transport,
                    ..WebGatewayConfig::default()
                },
                web_dispatcher,
            )
            .await?,
        )
    } else {
        None
    };
    log_service_event(
        DiagnosticRole::Egress,
        DiagnosticLevel::Info,
        "service_ready",
        None,
    );
    let (shutdown, _) = tokio::sync::watch::channel(false);
    let node_future = node.run_until_shutdown(wait_for_shutdown(shutdown.subscribe()));
    let server_future = server.run_until_shutdown(
        DEFAULT_MAX_CONCURRENT_CONTROL_REQUESTS,
        wait_for_shutdown(shutdown.subscribe()),
    );
    let web_future = async {
        match web_gateway {
            Some(gateway) => gateway
                .run_until_shutdown(wait_for_shutdown(shutdown.subscribe()))
                .await
                .map_err(CliError::from),
            None => {
                wait_for_shutdown(shutdown.subscribe()).await;
                Ok(())
            }
        }
    };
    let combined = async {
        let _ = tokio::try_join!(
            async { node_future.await.map(|_| ()).map_err(CliError::from) },
            async { server_future.await.map_err(CliError::from) },
            web_future,
        )?;
        Ok::<(), CliError>(())
    };
    tokio::pin!(combined);
    let result = tokio::select! {
        result = &mut combined => result,
        signal = service_shutdown_signal() => {
            signal.map_err(|error| CliError::ShutdownSignal(error.to_string()))?;
            let _ = shutdown.send(true);
            combined.await
        }
    };
    let _ = shutdown.send(true);
    result
}

fn run_keygen(args: KeygenArgs) -> Result<(), CliError> {
    let identity = generate_static_keypair()?;
    write_identity(&args.output, &identity)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "public_key": URL_SAFE_NO_PAD.encode(identity.public()),
        }))?
    );
    Ok(())
}

fn load_identity(path: &std::path::Path) -> Result<StaticKeypair, CliError> {
    pathchord_config::read_identity_key(path)
        .map(|key| StaticKeypair::from_private(*key))
        .map_err(|error| match error {
            pathchord_config::PrivateFileError::Invalid
            | pathchord_config::PrivateFileError::TooLarge
            | pathchord_config::PrivateFileError::InvalidUtf8 => CliError::InvalidIdentity,
            pathchord_config::PrivateFileError::InsecurePermissions => {
                CliError::InsecureIdentityPermissions
            }
            pathchord_config::PrivateFileError::Io(err) => CliError::IdentityIo(err),
        })
}

fn write_identity(path: &std::path::Path, identity: &StaticKeypair) -> Result<(), CliError> {
    let encoded_private = Zeroizing::new(URL_SAFE_NO_PAD.encode(identity.private()));
    let mut contents = Zeroizing::new(Vec::with_capacity(
        IDENTITY_FILE_HEADER.len() + encoded_private.len() + 1,
    ));
    contents.extend_from_slice(IDENTITY_FILE_HEADER);
    contents.extend_from_slice(encoded_private.as_bytes());
    contents.push(b'\n');
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(&contents)?;
    file.sync_all()?;
    Ok(())
}

fn load_web_token(path: &std::path::Path) -> Result<WebBearerToken, CliError> {
    pathchord_config::read_web_token(path)
        .map(|token| WebBearerToken::new(token.as_str()))
        .map_err(|error| match error {
            pathchord_config::PrivateFileError::Invalid
            | pathchord_config::PrivateFileError::TooLarge
            | pathchord_config::PrivateFileError::InvalidUtf8 => CliError::InvalidWebToken,
            pathchord_config::PrivateFileError::InsecurePermissions => {
                CliError::InsecureWebTokenPermissions
            }
            pathchord_config::PrivateFileError::Io(err) => CliError::IdentityIo(err),
        })
}

/// Adapts the concrete Egress TCP connector to the transport-neutral local
/// flow bridge used by listener runtimes.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
struct TcpIngressDialer {
    connector: TcpTargetConnector,
    policy: BootstrapPolicy,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootstrapPolicy {
    Direct,
    Reject,
    UnsupportedRules,
}

#[cfg(test)]
impl TcpIngressDialer {
    fn new(config: &PolicyConfig) -> Self {
        let policy = if !config.egress_rules.is_empty()
            || !config.transit_rules.is_empty()
            || !config.proxy_rules.is_empty()
        {
            BootstrapPolicy::UnsupportedRules
        } else if config.fallback == Some(FallbackAction::Direct) {
            BootstrapPolicy::Direct
        } else {
            BootstrapPolicy::Reject
        };
        Self {
            connector: TcpTargetConnector::new(),
            policy,
        }
    }
}

#[cfg(test)]
#[async_trait]
impl IngressTargetDialer for TcpIngressDialer {
    async fn connect(
        &self,
        context: pathchord_ingress::ConnectionContext,
    ) -> Result<BoxedLocalConnection, FlowBridgeError> {
        match self.policy {
            BootstrapPolicy::Direct => {}
            BootstrapPolicy::Reject => {
                return Err(FlowBridgeError::Dial(
                    "local policy fallback rejects direct traffic".to_owned(),
                ));
            }
            BootstrapPolicy::UnsupportedRules => {
                return Err(FlowBridgeError::Dial(
                    "configured policy rules require a Session/Transit runtime".to_owned(),
                ));
            }
        }
        let request = target_request(context.target);
        self.connector
            .connect_tcp(request)
            .await
            .map(|stream| Box::new(stream) as BoxedLocalConnection)
            .map_err(|error| FlowBridgeError::Dial(error.to_string()))
    }
}

#[cfg(test)]
fn target_request(target: TargetAddress) -> TargetRequest {
    match target.host {
        TargetHost::Hostname(host) => TargetRequest {
            original_hostname: Some(host),
            resolved_ip_candidates: Vec::new(),
            port: target.port,
        },
        TargetHost::Ip(address) => TargetRequest {
            original_hostname: None,
            resolved_ip_candidates: vec![address],
            port: target.port,
        },
    }
}

fn print_response(response: ResponseEnvelope) -> Result<(), CliError> {
    if !response.ok
        && let Some(error) = response.error
    {
        return Err(CliError::Remote {
            code: error.code,
            message: error.message,
        });
    }
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

#[cfg(unix)]
async fn call_local(
    socket: &std::path::Path,
    request: RequestEnvelope,
) -> Result<ResponseEnvelope, CliError> {
    let mut stream = tokio::net::UnixStream::connect(socket)
        .await
        .map_err(LocalProtocolError::from)?;
    exchange_local(&mut stream, &request).await
}

#[cfg(windows)]
async fn call_local(
    socket: &std::path::Path,
    request: RequestEnvelope,
) -> Result<ResponseEnvelope, CliError> {
    use std::time::Duration;

    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;
    const MAX_CONNECT_ATTEMPTS: usize = 100;
    const RETRY_DELAY: Duration = Duration::from_millis(50);

    let mut last_busy_error = None;
    for attempt in 0..MAX_CONNECT_ATTEMPTS {
        match ClientOptions::new().open(socket) {
            Ok(mut pipe) => return exchange_local(&mut pipe, &request).await,
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                last_busy_error = Some(error);
                if attempt + 1 < MAX_CONNECT_ATTEMPTS {
                    tokio::time::sleep(RETRY_DELAY).await;
                }
            }
            Err(error) => return Err(LocalProtocolError::from(error).into()),
        }
    }

    match last_busy_error {
        Some(error) => Err(LocalProtocolError::from(error).into()),
        None => {
            Err(LocalProtocolError::Io("named pipe connection retries exhausted".to_owned()).into())
        }
    }
}

#[cfg(not(any(unix, windows)))]
async fn call_local(
    _socket: &std::path::Path,
    _request: RequestEnvelope,
) -> Result<ResponseEnvelope, CliError> {
    Err(CliError::UnsupportedTransport {
        platform: std::env::consts::OS,
    })
}

#[cfg(any(unix, windows, test))]
async fn exchange_local<S>(
    stream: &mut S,
    request: &RequestEnvelope,
) -> Result<ResponseEnvelope, CliError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    write_object(stream, request).await?;
    Ok(read_object(stream).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    use std::net::SocketAddr;
    #[cfg(unix)]
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{mpsc, oneshot};

    static NEXT_CONTROL_SOCKET: AtomicU64 = AtomicU64::new(0);

    async fn echo_target() -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("target bind");
        let address = listener.local_addr().expect("target address");
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("target accept");
            let mut payload = Vec::new();
            stream.read_to_end(&mut payload).await.expect("target read");
            stream.write_all(&payload).await.expect("target write");
            payload
        });
        (address, task)
    }

    async fn start_runtime(
        listener: impl pathchord_ingress::IngressListener + 'static,
    ) -> (
        SocketAddr,
        oneshot::Sender<()>,
        tokio::task::JoinHandle<pathchord_ingress::RuntimeReport>,
        mpsc::Receiver<pathchord_ingress::ListenerRuntimeEvent>,
    ) {
        let mut runtime = ListenerRuntime::new(TcpIngressDialer::new(&PolicyConfig {
            fallback: Some(FallbackAction::Direct),
            ..PolicyConfig::default()
        }));
        let address = listener.local_addr().expect("proxy address");
        runtime.add_listener(listener).expect("runtime listener");
        let (events, receiver) = mpsc::channel(64);
        runtime.set_event_sender(events);
        let (shutdown, signal) = oneshot::channel();
        let task = tokio::spawn(async move {
            runtime
                .run_until_shutdown(async move {
                    let _ = signal.await;
                })
                .await
                .expect("runtime")
        });
        (address, shutdown, task, receiver)
    }

    #[test]
    fn parses_status_with_global_socket_and_actor() {
        let cli = Cli::try_parse_from([
            "pathchord",
            "--socket",
            "/tmp/ingress.sock",
            "--actor",
            "operator",
            "status",
        ])
        .expect("status args");
        assert_eq!(cli.socket, Some(PathBuf::from("/tmp/ingress.sock")));
        assert_eq!(cli.actor, "operator");
        assert_eq!(cli.command, Command::Status);
    }

    #[test]
    fn parses_ingress_config_argument() {
        let cli = Cli::try_parse_from(["pathchord", "ingress", "--config", "config.yaml"])
            .expect("ingress args");
        assert!(matches!(
            cli.command,
            Command::Ingress(IngressArgs { config: Some(config), .. }) if config.as_os_str() == "config.yaml"
        ));
    }

    #[test]
    fn parses_a_configuration_directory_without_an_implicit_working_directory_file() {
        let cli = Cli::try_parse_from(["pathchord", "ingress", "--config-dir", "conf.d"]).unwrap();
        assert!(
            matches!(cli.command, Command::Ingress(IngressArgs { config: None, config_dir: Some(directory), .. }) if directory == std::path::Path::new("conf.d"))
        );
        let cli = Cli::try_parse_from(["pathchord", "ingress"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Ingress(IngressArgs {
                config: None,
                config_dir: None,
                ..
            })
        ));
        assert!(
            Cli::try_parse_from([
                "pathchord",
                "ingress",
                "--config",
                "a.yaml",
                "--config-dir",
                "conf.d"
            ])
            .is_err()
        );
    }

    #[test]
    fn parses_enrollment_commands() {
        let add = Cli::try_parse_from([
            "pathchord",
            "enroll",
            "add",
            "--ingress-id",
            "ingress-a",
            "--egress-id",
            "egress-a",
            "--public-key",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "--expected-generation",
            "4",
            "--label",
            "admin.region=jp",
        ])
        .expect("enroll add args");
        assert!(matches!(
            add.command,
            Command::Enroll(EnrollmentArgs {
                command: EnrollmentCommand::Add(EnrollmentAddArgs {
                    ingress_id,
                    egress_id,
                    expected_generation: 4,
                    labels,
                    ..
                })
            }) if ingress_id == "ingress-a"
                && egress_id == "egress-a"
                && labels == vec!["admin.region=jp"]
        ));

        let leading_hyphen_key = "-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let add = Cli::try_parse_from([
            "pathchord",
            "enroll",
            "add",
            "--ingress-id",
            "ingress-a",
            "--egress-id",
            "egress-a",
            "--public-key",
            leading_hyphen_key,
            "--expected-generation",
            "4",
        ])
        .expect("base64url keys can begin with a hyphen");
        assert!(matches!(
            add.command,
            Command::Enroll(EnrollmentArgs {
                command: EnrollmentCommand::Add(EnrollmentAddArgs { public_key, .. })
            }) if public_key == leading_hyphen_key
        ));

        let revoke = Cli::try_parse_from([
            "pathchord",
            "enroll",
            "revoke",
            "--ingress-id",
            "ingress-a",
            "--expected-generation",
            "5",
        ])
        .expect("enroll revoke args");
        assert!(matches!(
            revoke.command,
            Command::Enroll(EnrollmentArgs {
                command: EnrollmentCommand::Revoke(EnrollmentMutationArgs {
                    ingress_id,
                    expected_generation: 5,
                })
            }) if ingress_id == "ingress-a"
        ));
    }

    #[test]
    fn preserves_hostname_for_egress_resolution() {
        let request = target_request(TargetAddress {
            host: TargetHost::Hostname("example.test".to_owned()),
            port: 443,
        });
        assert_eq!(request.original_hostname.as_deref(), Some("example.test"));
        assert!(request.resolved_ip_candidates.is_empty());
        assert_eq!(request.port, 443);
    }

    #[test]
    fn maps_ip_target_to_an_explicit_egress_candidate() {
        let address = "192.0.2.10".parse().expect("IP address");
        let request = target_request(TargetAddress {
            host: TargetHost::Ip(address),
            port: 8443,
        });
        assert_eq!(request.original_hostname, None);
        assert_eq!(request.resolved_ip_candidates, vec![address]);
        assert_eq!(request.port, 8443);
    }

    #[tokio::test]
    async fn http_listener_bridges_to_a_tcp_target() {
        let (target_address, target_task) = echo_target().await;
        let descriptor = ListenerDescriptor {
            id: pathchord_ingress::ListenerId::new("http-e2e"),
            kind: ListenerKind::Http,
            bind: Some("127.0.0.1:0".parse().expect("proxy bind")),
            interface: None,
            address: None,
            mtu: None,
            flow_tags: std::collections::BTreeSet::new(),
            process_metadata: pathchord_policy::ProcessMetadataRequest::default(),
            allowed_sources: Vec::new(),
            authentication_required: false,
        };
        let listener = pathchord_ingress::HttpConnectListener::bind(descriptor)
            .await
            .expect("HTTP bind");
        let (proxy_address, shutdown, runtime_task, mut events) = start_runtime(listener).await;

        let mut client = TcpStream::connect(proxy_address)
            .await
            .expect("proxy connect");
        let request = format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n",
            target_address, target_address
        );
        client
            .write_all(request.as_bytes())
            .await
            .expect("HTTP request");
        let mut response = [0_u8; 39];
        client
            .read_exact(&mut response)
            .await
            .expect("HTTP response");
        assert_eq!(&response, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        client.write_all(b"http-e2e").await.expect("HTTP payload");
        client.shutdown().await.expect("HTTP half-close");
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.expect("HTTP echo");
        assert_eq!(echoed, b"http-e2e");

        loop {
            match events.recv().await {
                Some(pathchord_ingress::ListenerRuntimeEvent::ConnectionCompleted { .. }) => {
                    break;
                }
                Some(_) => {}
                None => panic!("runtime event channel closed before completion"),
            }
        }
        shutdown.send(()).expect("runtime shutdown");
        let report = runtime_task.await.expect("runtime task");
        assert_eq!(report.accepted_connections, 1);
        assert_eq!(report.completed_connections, 1);
        assert_eq!(report.local_to_target_bytes, 8);
        assert_eq!(target_task.await.expect("target task"), b"http-e2e");
    }

    #[tokio::test]
    async fn socks_listener_bridges_to_a_tcp_target() {
        let (target_address, target_task) = echo_target().await;
        let descriptor = ListenerDescriptor {
            id: pathchord_ingress::ListenerId::new("socks-e2e"),
            kind: ListenerKind::Socks5,
            bind: Some("127.0.0.1:0".parse().expect("proxy bind")),
            interface: None,
            address: None,
            mtu: None,
            flow_tags: std::collections::BTreeSet::new(),
            process_metadata: pathchord_policy::ProcessMetadataRequest::default(),
            allowed_sources: Vec::new(),
            authentication_required: false,
        };
        let listener = pathchord_ingress::Socks5Listener::bind(descriptor)
            .await
            .expect("SOCKS bind");
        let (proxy_address, shutdown, runtime_task, mut events) = start_runtime(listener).await;

        let mut client = TcpStream::connect(proxy_address)
            .await
            .expect("proxy connect");
        client.write_all(&[5, 1, 0]).await.expect("SOCKS greeting");
        let mut method = [0_u8; 2];
        client.read_exact(&mut method).await.expect("SOCKS method");
        assert_eq!(method, [5, 0]);
        let target_ip = match target_address.ip() {
            std::net::IpAddr::V4(address) => address.octets(),
            std::net::IpAddr::V6(_) => panic!("test target must be IPv4"),
        };
        let target_port = target_address.port().to_be_bytes();
        client
            .write_all(&[
                5,
                1,
                0,
                1,
                target_ip[0],
                target_ip[1],
                target_ip[2],
                target_ip[3],
                target_port[0],
                target_port[1],
            ])
            .await
            .expect("SOCKS CONNECT");
        let mut reply = [0_u8; 10];
        client.read_exact(&mut reply).await.expect("SOCKS reply");
        assert_eq!(reply[1], 0);
        client.write_all(b"socks-e2e").await.expect("SOCKS payload");
        client.shutdown().await.expect("SOCKS half-close");
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.expect("SOCKS echo");
        assert_eq!(echoed, b"socks-e2e");

        loop {
            match events.recv().await {
                Some(pathchord_ingress::ListenerRuntimeEvent::ConnectionCompleted { .. }) => {
                    break;
                }
                Some(_) => {}
                None => panic!("runtime event channel closed before completion"),
            }
        }
        shutdown.send(()).expect("runtime shutdown");
        let report = runtime_task.await.expect("runtime task");
        assert_eq!(report.accepted_connections, 1);
        assert_eq!(report.completed_connections, 1);
        assert_eq!(report.local_to_target_bytes, 9);
        assert_eq!(target_task.await.expect("target task"), b"socks-e2e");
    }

    #[test]
    fn parses_system_proxy_commands() {
        let enable = Cli::try_parse_from([
            "pathchord",
            "system-proxy",
            "enable",
            "--listener-id",
            "local-http",
        ])
        .expect("enable args");
        assert!(matches!(
            enable.command,
            Command::SystemProxy(SystemProxyCommand::Enable(SystemProxyEnableArgs {
                listener_id
            })) if listener_id == "local-http"
        ));

        let disable =
            Cli::try_parse_from(["pathchord", "system-proxy", "disable"]).expect("disable args");
        assert_eq!(
            disable.command,
            Command::SystemProxy(SystemProxyCommand::Disable)
        );
    }

    #[test]
    fn request_builders_use_registered_operation_names_and_capabilities() {
        let status = status_request("operator");
        assert_eq!(status.operation, "status.get");
        assert_eq!(status.actor.capabilities, vec!["status:read"]);

        let enable = system_proxy_enable_request("operator", "local-http");
        assert_eq!(enable.operation, "system_proxy.enable");
        assert_eq!(enable.body["listener_id"], "local-http");
        assert_eq!(enable.actor.capabilities, vec!["system_proxy:write"]);

        let disable = system_proxy_disable_request("operator");
        assert_eq!(disable.operation, "system_proxy.disable");

        let list = authorizations_list_request("operator");
        assert_eq!(list.operation, "authorizations.list");
        assert_eq!(list.actor.capabilities, vec!["status:read"]);

        let enroll = authorization_enroll_request(
            "operator",
            "ingress-a",
            "egress-a",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            7,
            BTreeMap::from([("admin.region".to_owned(), "jp".to_owned())]),
        );
        assert_eq!(enroll.operation, "authorizations.enroll");
        assert_eq!(enroll.body["ingress_id"], "ingress-a");
        assert_eq!(enroll.body["administrator_labels"]["admin.region"], "jp");
        assert_eq!(
            enroll.expected_generation,
            Some(pathchord_ingress::GenerationExpectation {
                scope: "authorization".to_owned(),
                value: 7,
            })
        );

        let revoke = authorization_revoke_request("operator", "ingress-a", 8);
        assert_eq!(revoke.operation, "authorizations.revoke");
        assert_eq!(revoke.body["ingress_id"], "ingress-a");
        assert_eq!(revoke.expected_generation.expect("generation").value, 8);
    }

    #[test]
    fn administrator_labels_require_unique_key_value_pairs() {
        assert_eq!(
            parse_labels(vec!["admin.region=jp".to_owned()]).unwrap(),
            BTreeMap::from([("admin.region".to_owned(), "jp".to_owned())])
        );
        assert!(matches!(
            parse_labels(vec!["missing-separator".to_owned()]),
            Err(CliError::InvalidLabel { .. })
        ));
        assert!(matches!(
            parse_labels(vec!["a=1".to_owned(), "a=2".to_owned()]),
            Err(CliError::InvalidLabel { .. })
        ));
    }

    #[test]
    fn parses_node_and_key_generation_commands() {
        let keygen = Cli::try_parse_from(["pathchord", "keygen", "--output", "identity.key"])
            .expect("keygen args");
        assert!(matches!(
            keygen.command,
            Command::Keygen(KeygenArgs { output }) if output.as_os_str() == "identity.key"
        ));

        let egress = Cli::try_parse_from([
            "pathchord",
            "egress",
            "--egress-id",
            "egress-a",
            "--identity",
            "identity.key",
            "--bind",
            "127.0.0.1:7443",
        ])
        .expect("Egress args");
        assert!(matches!(
            egress.command,
            Command::Egress(EgressArgs { egress_id, binds, .. })
                if egress_id.as_deref() == Some("egress-a")
                    && binds == vec!["127.0.0.1:7443".parse().unwrap()]
        ));
    }

    #[test]
    fn identity_file_round_trips_and_is_never_overwritten() {
        let id = NEXT_CONTROL_SOCKET.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("pathchord-identity-{}-{id}", std::process::id()));
        let identity = generate_static_keypair().expect("identity");
        write_identity(&path, &identity).expect("write identity");
        let restored = load_identity(&path).expect("load identity");
        assert_eq!(restored.public(), identity.public());
        assert!(matches!(
            write_identity(&path, &identity),
            Err(CliError::IdentityIo(error)) if error.kind() == std::io::ErrorKind::AlreadyExists
        ));
        std::fs::remove_file(path).expect("remove identity");
    }

    #[tokio::test]
    async fn local_exchange_uses_the_canonical_protocol_framing() {
        let request = status_request("operator");
        let expected_request = request.clone();
        let request_id = request.request_id.clone();
        let (mut client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let received: RequestEnvelope = read_object(&mut server).await.expect("read request");
            let response = ResponseEnvelope::success(
                received.request_id.clone(),
                pathchord_ingress::GenerationExpectation {
                    scope: "observation".to_owned(),
                    value: 7,
                },
                serde_json::json!({"data_path_summary": "down"}),
            );
            write_object(&mut server, &response)
                .await
                .expect("write response");
            received
        });

        let response = exchange_local(&mut client, &request)
            .await
            .expect("local exchange");
        assert_eq!(server_task.await.expect("server task"), expected_request);
        assert_eq!(response.request_id, request_id);
        assert_eq!(response.observed_generation.value, 7);
        assert_eq!(
            response.result.expect("result")["data_path_summary"],
            "down"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn generic_local_server_serves_egress_authorizations() {
        let id = NEXT_CONTROL_SOCKET.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "pathchord-egress-control-{}-{id}",
            std::process::id()
        ));
        let store = Arc::new(
            pathchord_egress::AuthorizationStore::open(
                ":memory:",
                pathchord_egress::EgressId::new("egress-a"),
                [9; 32],
            )
            .expect("authorization store"),
        );
        let dispatcher = pathchord_egress::AuthorizationControlDispatcher::new(store);
        let server = LocalControlServer::bind(&path, dispatcher).expect("bind Egress control");
        let (shutdown, signal) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            server
                .run_until_shutdown(4, async move {
                    let _ = signal.await;
                })
                .await
        });

        let response = call_local(&path, authorizations_list_request("operator"))
            .await
            .expect("authorization list");
        assert!(response.ok);
        assert_eq!(
            response.result.expect("result")["items"]
                .as_array()
                .unwrap()
                .len(),
            0
        );

        shutdown.send(()).expect("shutdown receiver");
        server_task
            .await
            .expect("server task")
            .expect("server shutdown");
        assert!(!path.exists());
    }
}

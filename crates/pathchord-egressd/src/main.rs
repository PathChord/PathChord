use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::{ArgAction, Args, Parser};
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use pathchord_config::{
    EgressServiceResource, Role, RoleLayout, SelectedSource, SourceOrigin,
    parse_egress_service_documents,
};
use pathchord_control::{
    DEFAULT_MAX_CONCURRENT_CONTROL_REQUESTS, LocalControlServer, WebBearerToken, WebGateway,
    WebGatewayConfig, service_shutdown_signal, wait_for_shutdown,
};
use pathchord_core::{PathReady, ProtocolLimits};
use pathchord_egress::{
    AuthorizationControlDispatcher, AuthorizationStore, DiagnosticLevel, DiagnosticRole, EgressId,
    EgressNode, EgressNodeConfig, TcpTargetConnector, log_service_event,
};
use pathchord_noise::StaticKeypair;
use pathchord_policy::{EgressServiceSpec, EgressWebSettings};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};

const DEFAULT_BIND: &str = "0.0.0.0:7443";
const DEFAULT_MAX_CONCURRENT_PATHS: usize = 256;

#[derive(Debug, Parser)]
#[command(
    name = "pathchord-egressd",
    version,
    about = "PathChord Egress service"
)]
struct Cli {
    #[command(flatten)]
    args: EgressArgs,
}

#[derive(Debug, Clone, Args)]
struct EgressArgs {
    /// Egress resource file; mutually exclusive with --config-dir.
    #[arg(short = 'c', long, conflicts_with = "config_dir")]
    config: Option<PathBuf>,
    /// Egress resource directory; mutually exclusive with --config.
    #[arg(short = 'C', long, conflicts_with = "config")]
    config_dir: Option<PathBuf>,
    #[arg(long = "bind", action = ArgAction::Append)]
    binds: Vec<SocketAddr>,
    #[arg(long)]
    egress_id: Option<String>,
    #[arg(long)]
    identity: Option<PathBuf>,
    #[arg(long, allow_hyphen_values = true)]
    previous_identity_fingerprint: Option<String>,
    #[arg(long)]
    authorization_db: Option<PathBuf>,
    #[arg(long)]
    control_socket: Option<PathBuf>,
    #[arg(long)]
    max_wire_bandwidth_bps: Option<u64>,
    #[arg(long)]
    max_inbound_target_connections: Option<usize>,
    #[arg(long)]
    quota_remaining: Option<u64>,
    #[arg(long)]
    traffic_multiplier_basis_points: Option<u32>,
    #[arg(long)]
    web_bind: Option<SocketAddr>,
    #[arg(long)]
    web_token_file: Option<PathBuf>,
    #[arg(long = "web-origin")]
    web_origins: Vec<String>,
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    web_protected_transport: Option<bool>,
}

#[derive(Debug, Clone)]
struct EgressConfiguration {
    source_path: Option<PathBuf>,
    binds: Vec<SocketAddr>,
    egress_id: String,
    identity: PathBuf,
    previous_identity_fingerprint: Option<String>,
    authorization_db: PathBuf,
    control_socket: PathBuf,
    max_concurrent_paths: usize,
    max_wire_bandwidth_bps: u64,
    max_inbound_target_connections: usize,
    remote_dns_only: bool,
    quota_remaining: Option<u64>,
    traffic_multiplier_basis_points: u32,
    web_bind: Option<SocketAddr>,
    web_token_file: Option<PathBuf>,
    web_origins: Vec<String>,
    web_protected_transport: bool,
}

#[derive(Debug, Error)]
enum ServiceError {
    #[error("configuration source failed: {0}")]
    ConfigurationSource(#[from] pathchord_config::ConfigurationError),
    #[error("Egress configuration is invalid: {0}")]
    Configuration(String),
    #[error("identity file is invalid")]
    InvalidIdentity,
    #[error("identity file permissions must deny group and other access")]
    InsecureIdentityPermissions,
    #[error("identity file I/O failed: {0}")]
    IdentityIo(#[from] std::io::Error),
    #[error("diagnostic logging failed: {0}")]
    DiagnosticLogging(std::io::Error),
    #[error("Noise identity operation failed: {0}")]
    Noise(#[from] pathchord_noise::NoiseError),
    #[error("Egress authorization store failed: {0}")]
    AuthorizationStore(#[from] pathchord_egress::AuthorizationStoreError),
    #[error("Egress node failed: {0}")]
    EgressNode(#[from] pathchord_egress::EgressNodeError),
    #[error("local control server failed: {0}")]
    LocalServer(#[from] pathchord_control::LocalServerError),
    #[error("Web Gateway failed: {0}")]
    WebGateway(#[from] pathchord_control::WebGatewayError),
    #[error("service shutdown signal failed: {0}")]
    ShutdownSignal(String),
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    match run(Cli::parse().args).await {
        Ok(()) => {
            log_service_event(
                DiagnosticRole::Egress,
                DiagnosticLevel::Info,
                "service_stopped",
                None,
            );
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            let reason = match error {
                ServiceError::DiagnosticLogging(error)
                    if error.kind() == std::io::ErrorKind::InvalidInput =>
                {
                    "invalid_log_level"
                }
                ServiceError::DiagnosticLogging(_) => "log_initialization_failed",
                ServiceError::Configuration(_) | ServiceError::ConfigurationSource(_) => {
                    "configuration_failed"
                }
                ServiceError::LocalServer(_) | ServiceError::WebGateway(_) => "management_failed",
                ServiceError::EgressNode(_) => "egress_node_failed",
                _ => "service_failed",
            };
            log_service_event(
                DiagnosticRole::Egress,
                DiagnosticLevel::Fatal,
                "service_failed",
                Some(reason),
            );
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(args: EgressArgs) -> Result<(), ServiceError> {
    pathchord_egress::configure_diagnostic_logging(DiagnosticRole::Egress)
        .map_err(ServiceError::DiagnosticLogging)?;
    let args = resolve(args).await?;
    let restart_required = Arc::new(AtomicBool::new(false));
    let (watcher_stop, watcher_task) =
        start_restart_watcher(args.source_path.clone(), Arc::clone(&restart_required));
    let identity = load_identity(&args.identity)?;
    let fingerprint = match &identity {
        pathchord_egress::EgressPathIdentity::Noise(keypair) => *keypair.public(),
        pathchord_egress::EgressPathIdentity::Tls(credentials) => credentials
            .fingerprint()
            .map_err(|_| ServiceError::InvalidIdentity)?,
    };
    let egress_id = EgressId::new(args.egress_id.clone());
    let authorizations = Arc::new(match args.previous_identity_fingerprint.as_deref() {
        Some(encoded) if matches!(&identity, pathchord_egress::EgressPathIdentity::Tls(_)) => {
            use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
            let previous = URL_SAFE_NO_PAD
                .decode(encoded)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(ServiceError::InvalidIdentity)?;
            AuthorizationStore::rotate_egress_identity(
                &args.authorization_db,
                egress_id,
                previous,
                fingerprint,
            )?
        }
        Some(_) => return Err(ServiceError::InvalidIdentity),
        None => AuthorizationStore::open(&args.authorization_db, egress_id, fingerprint)?,
    });
    let node = Arc::new(
        EgressNode::bind(
            EgressNodeConfig {
                binds: args.binds,
                egress_id: args.egress_id,
                identity,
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
            let node = Arc::clone(&cleanup_node);
            async move {
                node.reconcile_authorizations_until(Duration::from_secs(10))
                    .await
                    .map_err(|error| error.to_string())
            }
        })
        .with_status_hook(move || {
            let node = Arc::clone(&status_node);
            let restart_required = Arc::clone(&restart_required);
            async move {
                let snapshot = node.snapshot().map_err(|error| error.to_string())?;
                let sample = node.status_sample();
                let capacity_available = matches!(sample.capacity_state, pathchord_core::CapacityState::Measured | pathchord_core::CapacityState::Provisional);
                let activity = node
                    .authorization_activity()
                    .map_err(|error| error.to_string())?;
                Ok(serde_json::json!({
                    "running": snapshot.running,
                    "egress": {
                        "configured_capacity_bps": sample.configured_capacity_bps,
                        "effective_capacity_bps": capacity_available.then_some(sample.effective_capacity_bps),
                        "current_wire_rate_bps": sample.current_wire_rate_bps,
                        "capacity_state": format!("{:?}", sample.capacity_state).to_ascii_lowercase(),
                        "admission_allowed": sample.admission_allowed,
                        "admission_reason": format!("{:?}", sample.admission_reason).to_ascii_lowercase(),
                        "service_state": format!("{:?}", sample.service_state).to_ascii_lowercase(),
                        "replication_allowance_bps": sample.replication_allowance_bps,
                    },
                    "local_addr": snapshot.local_addr.to_string(),
                    "local_addrs": snapshot.local_addrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    "listeners": snapshot.listeners.iter().map(|listener| serde_json::json!({
                        "endpoint_index": listener.endpoint_index,
                        "state": listener.state,
                        "failure_reason": listener.failure_reason,
                        "accepts": listener.accepts, "failures": listener.failures,
                    })).collect::<Vec<_>>(),
                    "accepted_paths": snapshot.accepted_paths,
                    "admitted_paths": snapshot.admitted_paths,
                    "active_paths": snapshot.active_paths,
                    "active_sessions": snapshot.active_sessions,
                    "active_streams": snapshot.active_streams,
                    "active_target_connections": snapshot.active_target_connections,
                    "last_session_end": snapshot.last_session_end,
                    "path_diagnostics": node.diagnostic_snapshot().map(|snapshot| snapshot.path_summary()),
                    "authorization_activity": activity,
                    "quota_remaining": snapshot.quota_remaining,
                    "traffic_multiplier_basis_points": snapshot.traffic_multiplier_basis_points,
                    "configuration": {
                        "state": if restart_required.load(Ordering::Relaxed) {
                            "restart_required"
                        } else {
                            "active"
                        }
                    },
                }))
            }
        })
        .with_resources_hook(move || {
            let node = Arc::clone(&resources_node);
            async move {
                let resources = node
                    .management_resource_snapshot()
                    .map_err(|error| error.to_string())?;
                Ok(serde_json::json!({
                    "path_metrics": resources.paths,
                    "stream_metrics": resources.streams,
                    "session_metrics": resources.sessions
                }))
            }
        });

    let server =
        LocalControlServer::bind(args.control_socket, dispatcher)?.with_diagnostics(|reason| {
            log_service_event(
                DiagnosticRole::Egress,
                DiagnosticLevel::Warn,
                "control_request_failed",
                Some(reason),
            )
        });
    let web_dispatcher = server.shared_dispatcher();
    let web_gateway = match args.web_bind {
        Some(bind) => Some(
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
        ),
        None => None,
    };

    log_service_event(
        DiagnosticRole::Egress,
        DiagnosticLevel::Info,
        "service_ready",
        None,
    );
    let (shutdown, _) = watch::channel(false);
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
                .map_err(ServiceError::from),
            None => {
                wait_for_shutdown(shutdown.subscribe()).await;
                Ok(())
            }
        }
    };
    tokio::pin!(node_future);
    tokio::pin!(server_future);
    tokio::pin!(web_future);
    let result = tokio::select! {
        result = &mut node_future => result.map(|_| ()).map_err(ServiceError::from),
        result = &mut server_future => result.map_err(ServiceError::from),
        result = &mut web_future => result,
        signal = service_shutdown_signal() => {
            signal.map_err(|error| ServiceError::ShutdownSignal(error.to_string()))?;
            let _ = shutdown.send(true);
            let _ = node_future.await;
            let _ = server_future.await;
            web_future.await
        }
    };
    let _ = shutdown.send(true);
    let _ = watcher_stop.send(());
    let _ = watcher_task.await;
    result
}

async fn resolve(args: EgressArgs) -> Result<EgressConfiguration, ServiceError> {
    let layout = RoleLayout::current(Role::Egress)?;
    let selected =
        SelectedSource::resolve(&layout, args.config.as_deref(), args.config_dir.as_deref())?;
    resolve_selected(args, selected, &layout).await
}

async fn resolve_selected(
    args: EgressArgs,
    selected: SelectedSource,
    layout: &RoleLayout,
) -> Result<EgressConfiguration, ServiceError> {
    if selected.origin == SourceOrigin::AccountDefault
        && !selected.path.try_exists()?
        && args.identity.is_some()
        && args.egress_id.is_some()
    {
        return merge(args, None, Path::new("."), None, layout);
    }
    let source = selected.bind().await?;
    let documents = source.load().await?;
    let service = parse_egress_service_documents(documents.documents.iter().map(String::as_str))
        .map_err(|error| ServiceError::Configuration(error.to_string()))?;
    let resolved = merge(
        args,
        Some(service),
        source.base_directory(),
        Some(source.path().to_owned()),
        layout,
    )?;
    source.validate_private_path("identity", &resolved.identity)?;
    source.validate_private_path("authorizationDb", &resolved.authorization_db)?;
    if let Some(path) = &resolved.web_token_file {
        source.validate_private_path("web.tokenFile", path)?;
    }
    Ok(resolved)
}

fn merge(
    args: EgressArgs,
    service: Option<EgressServiceResource>,
    base: &Path,
    source_path: Option<PathBuf>,
    layout: &RoleLayout,
) -> Result<EgressConfiguration, ServiceError> {
    let defaults = EgressServiceSpec::default();
    let service_name = service.as_ref().map(|service| service.name.as_str());
    let spec = service.as_ref().map_or(&defaults, |service| &service.spec);
    let path = |cli: Option<PathBuf>, configured: &Option<PathBuf>, fallback: &Path| {
        cli.unwrap_or_else(|| RoleLayout::resolve_path(base, configured.as_deref(), fallback))
    };
    let egress_id = spec
        .egress_id
        .clone()
        .or_else(|| service_name.map(str::to_owned))
        .or(args.egress_id)
        .ok_or_else(|| ServiceError::Configuration("egressId or --egress-id is required".into()))?;
    let identity = path(args.identity, &spec.identity, &layout.identity);
    let control_socket = path(args.control_socket, &spec.control_socket, &layout.socket);
    let resolved = EgressConfiguration {
        source_path,
        binds: if let Some(binds) = &spec.binds {
            binds.clone()
        } else if let Some(bind) = spec.bind {
            vec![bind]
        } else if args.binds.is_empty() {
            vec![DEFAULT_BIND.parse().expect("constant address")]
        } else {
            args.binds
        },
        egress_id,
        identity,
        previous_identity_fingerprint: args.previous_identity_fingerprint,
        authorization_db: path(
            args.authorization_db
                .filter(|_| spec.authorization_db.is_none()),
            &spec.authorization_db,
            &layout.authorization_db,
        ),
        control_socket,
        max_concurrent_paths: DEFAULT_MAX_CONCURRENT_PATHS,
        max_wire_bandwidth_bps: spec
            .max_wire_bandwidth_bps
            .or(args.max_wire_bandwidth_bps)
            .unwrap_or(1_000_000_000),
        max_inbound_target_connections: spec
            .max_inbound_target_connections
            .or(args.max_inbound_target_connections)
            .unwrap_or(4096),
        remote_dns_only: spec.remote_dns_only.unwrap_or(false),
        quota_remaining: spec.quota_remaining.or(args.quota_remaining),
        traffic_multiplier_basis_points: spec
            .traffic_multiplier_basis_points
            .or(args.traffic_multiplier_basis_points)
            .unwrap_or(10_000),
        web_bind: spec.web.as_ref().and_then(|web| web.bind).or(args.web_bind),
        web_token_file: spec
            .web
            .as_ref()
            .and_then(|web| web.token_file.as_ref())
            .map(|value| base.join(value))
            .or(args.web_token_file),
        web_origins: spec.web.as_ref().map_or(args.web_origins, |web| {
            web.allowed_origins.iter().cloned().collect()
        }),
        web_protected_transport: spec
            .web
            .as_ref()
            .and_then(|web| web.protected_transport)
            .or(args.web_protected_transport)
            .unwrap_or(false),
    };
    validate(resolved)
}

fn validate(config: EgressConfiguration) -> Result<EgressConfiguration, ServiceError> {
    EgressServiceSpec {
        binds: Some(config.binds.clone()),
        egress_id: Some(config.egress_id.clone()),
        identity: Some(config.identity.clone()),
        authorization_db: Some(config.authorization_db.clone()),
        control_socket: Some(config.control_socket.clone()),
        max_wire_bandwidth_bps: Some(config.max_wire_bandwidth_bps),
        max_inbound_target_connections: Some(config.max_inbound_target_connections),
        traffic_multiplier_basis_points: Some(config.traffic_multiplier_basis_points),
        web: Some(EgressWebSettings {
            bind: config.web_bind,
            token_file: config.web_token_file.clone(),
            allowed_origins: config.web_origins.iter().cloned().collect(),
            protected_transport: Some(config.web_protected_transport),
        }),
        ..EgressServiceSpec::default()
    }
    .validate()
    .map_err(|error| ServiceError::Configuration(error.to_owned()))?;
    Ok(config)
}

fn start_restart_watcher(
    source_path: Option<PathBuf>,
    restart_required: Arc<AtomicBool>,
) -> (oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let (stop, stop_receiver) = oneshot::channel();
    let task = tokio::spawn(async move {
        let Some(source_path) = source_path else {
            let _ = stop_receiver.await;
            return;
        };
        let (events, mut event_receiver) = mpsc::unbounded_channel();
        let mut watcher: RecommendedWatcher = match notify::recommended_watcher(move |event| {
            let _ = events.send(event);
        }) {
            Ok(watcher) => watcher,
            Err(_) => {
                let _ = stop_receiver.await;
                return;
            }
        };
        let watch_path = if source_path.is_dir() {
            source_path.clone()
        } else {
            source_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        };
        let mode = if watch_path.is_dir() {
            RecursiveMode::Recursive
        } else {
            RecursiveMode::NonRecursive
        };
        if watcher.watch(&watch_path, mode).is_err() {
            let _ = stop_receiver.await;
            return;
        }
        tokio::pin!(stop_receiver);
        loop {
            tokio::select! {
                _ = &mut stop_receiver => break,
                event = event_receiver.recv() => {
                    if event.is_some() {
                        restart_required.store(true, Ordering::Relaxed);
                    } else {
                        break;
                    }
                }
            }
        }
    });
    (stop, task)
}

fn load_identity(
    path: &std::path::Path,
) -> Result<pathchord_egress::EgressPathIdentity, ServiceError> {
    use pathchord_config::PathIdentityFile;

    let identity = pathchord_config::read_path_identity(path).map_err(|error| match error {
        pathchord_config::PrivateFileError::InsecurePermissions => {
            ServiceError::InsecureIdentityPermissions
        }
        pathchord_config::PrivateFileError::Io(err) => ServiceError::IdentityIo(err),
        _ => ServiceError::InvalidIdentity,
    })?;
    match identity {
        PathIdentityFile::Noise(key) => Ok(pathchord_egress::EgressPathIdentity::Noise(Arc::new(
            StaticKeypair::from_private(*key),
        ))),
        PathIdentityFile::Tls(pem) => pathchord_path::PathTlsCredentials::from_pem(&pem)
            .map(|credentials| pathchord_egress::EgressPathIdentity::Tls(Arc::new(credentials)))
            .map_err(|_| ServiceError::InvalidIdentity),
    }
}

fn load_web_token(path: &Path) -> Result<WebBearerToken, ServiceError> {
    use pathchord_config::PrivateFileError;
    pathchord_config::read_web_token(path)
        .map(|token| WebBearerToken::new(token.as_str()))
        .map_err(|error| match error {
            PrivateFileError::Io(err) => ServiceError::IdentityIo(err),
            PrivateFileError::InsecurePermissions => {
                ServiceError::Configuration("web token file permissions are insecure".into())
            }
            PrivateFileError::InvalidUtf8 => {
                ServiceError::Configuration("web token file is not UTF-8".into())
            }
            PrivateFileError::TooLarge => {
                ServiceError::Configuration("web token file is too large".into())
            }
            PrivateFileError::Invalid => {
                ServiceError::Configuration("web token file is invalid".into())
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(options: &[&str]) -> EgressArgs {
        Cli::parse_from(
            ["pathchord-egressd"]
                .into_iter()
                .chain(options.iter().copied()),
        )
        .args
    }

    #[test]
    fn resource_binds_win_in_order_and_cli_can_override_identity_and_socket() {
        let layout = RoleLayout::current(Role::Egress).unwrap();
        let base = std::env::temp_dir().join("egress-config");
        let service = parse_egress_service_documents([r#"apiVersion: pathchord.io/v1
kind: EgressService
metadata: {name: edge, namespace: tenant-a}
spec:
  binds: ['127.0.0.1:7443', '[::1]:8443']
  identity: resource.key
  controlSocket: resource.sock
  authorizationDb: ../private/authorizations.db
"#])
        .unwrap();
        let args = args(&[
            "--bind",
            "192.0.2.1:8443",
            "--egress-id",
            "cli",
            "--identity",
            "temporary.key",
            "--control-socket",
            "temporary.sock",
            "--authorization-db",
            "cli.db",
        ]);
        let result = merge(args, Some(service), &base, None, &layout).unwrap();
        assert_eq!(
            result.binds,
            ["127.0.0.1:7443", "[::1]:8443"].map(|addr| addr.parse::<SocketAddr>().unwrap())
        );
        assert_eq!(result.egress_id, "edge");
        assert_eq!(result.identity, Path::new("temporary.key"));
        assert_eq!(result.control_socket, Path::new("temporary.sock"));
        assert_eq!(
            result.authorization_db,
            base.join("../private/authorizations.db")
        );
    }

    #[tokio::test]
    async fn repeated_cli_binds_preserve_order_when_default_source_is_missing() {
        let layout = RoleLayout::current(Role::Egress).unwrap();
        let path =
            std::env::temp_dir().join(format!("pathchord-missing-egress-{}", std::process::id()));
        let source = |origin| SelectedSource {
            path: path.clone(),
            directory_required: true,
            origin,
        };
        let args = args(&[
            "--bind",
            "[::1]:8443",
            "--bind",
            "127.0.0.1:7443",
            "--egress-id",
            "edge",
            "--identity",
            "identity.key",
        ]);
        let result = resolve_selected(args.clone(), source(SourceOrigin::AccountDefault), &layout)
            .await
            .unwrap();
        assert_eq!(
            result.binds,
            ["[::1]:8443", "127.0.0.1:7443"].map(|addr| addr.parse::<SocketAddr>().unwrap())
        );
        assert!(matches!(
            resolve_selected(args, source(SourceOrigin::CommandLine), &layout).await,
            Err(ServiceError::ConfigurationSource(_))
        ));
    }

    #[test]
    fn minimal_service_uses_role_paths_and_listener() {
        let layout = RoleLayout::current(Role::Egress).unwrap();
        let service = parse_egress_service_documents([
            "apiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {name: edge}\nspec: {bind: '127.0.0.1:7444'}\n",
        ]).unwrap();
        let args = Cli::parse_from(["pathchord-egressd"]).args;
        let result = merge(args, Some(service), Path::new("."), None, &layout).unwrap();
        assert_eq!(result.egress_id, "edge");
        assert_eq!(result.identity, layout.identity);
        assert_eq!(result.authorization_db, layout.authorization_db);
        assert_eq!(result.control_socket, layout.socket);
        assert_eq!(
            result.binds,
            ["127.0.0.1:7444".parse::<SocketAddr>().unwrap()]
        );
        assert!(result.authorization_db.is_absolute());
    }
}

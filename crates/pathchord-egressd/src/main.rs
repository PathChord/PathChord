use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::{Args, Parser};
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use pathchord_config::{
    EgressServiceResource, Role, RoleLayout, SelectedSource, parse_egress_service_documents,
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
use pathchord_policy::{EgressServiceSpec, EgressWebSettings};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};

const DEFAULT_BIND: &str = "0.0.0.0:7443";
const DEFAULT_MAX_CONCURRENT_PATHS: usize = 256;

#[derive(Debug, Parser)]
#[command(
    name = "pathchord-egressd",
    version = option_env!("PATHCHORD_BUILD_VERSION").unwrap_or(env!("CARGO_PKG_VERSION")),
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
    /// Temporary local identity override for this invocation.
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Override the local Unix socket or Windows Named Pipe for this invocation.
    #[arg(
        long = "socket",
        visible_alias = "control-socket",
        value_name = "SOCKET"
    )]
    control_socket: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct EgressConfiguration {
    source: (PathBuf, EgressServiceResource),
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
    web_manage_sync: bool,
    pairing_exchange_url: Option<String>,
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
                ServiceError::InvalidIdentity => "invalid_identity",
                ServiceError::InsecureIdentityPermissions => "insecure_identity_permissions",
                ServiceError::IdentityIo(_) => "private_file_io_failed",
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
    let started = std::time::Instant::now();
    pathchord_egress::configure_diagnostic_logging(DiagnosticRole::Egress)
        .map_err(ServiceError::DiagnosticLogging)?;
    let args = resolve(args).await?;
    let restart_required = Arc::new(AtomicBool::new(false));
    let sync_config = args.source.0.clone();
    let sync_target = args.egress_id.clone();
    let (watcher_stop, watcher_task) =
        start_restart_watcher(args.source, Arc::clone(&restart_required));
    let identity = load_identity(&args.identity)?;
    let fingerprint = identity
        .fingerprint()
        .map_err(|_| ServiceError::InvalidIdentity)?;
    let egress_id = EgressId::new(args.egress_id.clone());
    let authorizations = Arc::new(match args.previous_identity_fingerprint.as_deref() {
        Some(encoded) => {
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
        None => AuthorizationStore::open(&args.authorization_db, egress_id, fingerprint)?,
    });
    let node = Arc::new(
        EgressNode::bind(
            EgressNodeConfig {
                binds: args.binds,
                egress_id: args.egress_id,
                identity: Arc::new(identity),
                authorizations: Arc::clone(&authorizations),
                protocol_limits: ProtocolLimits::default(),
                ready_limits: PathReady {
                    max_frame_payload: ProtocolLimits::HARD_MAX_FRAME_PAYLOAD as u64,
                    max_control_payload: ProtocolLimits::HARD_MAX_CONTROL_PAYLOAD as u64,
                    max_session_buffering: ProtocolLimits::HARD_MAX_SESSION_BUFFERING as u64,
                },
                required_capabilities: 1,
                supported_capabilities: pathchord_core::CAPABILITY_TCP_STREAM
                    | pathchord_core::CAPABILITY_UDP_SESSION
                    | pathchord_core::CAPABILITY_SESSION_SUSPEND
                    | pathchord_core::CAPABILITY_PATH_USAGE,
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
    let pairing_exchange_url = args.pairing_exchange_url.clone();
    let sync_store = Arc::downgrade(&authorizations);
    let sync_restart = Arc::clone(&restart_required);
    let sync_grants = sync_store.clone();
    let sync_peers = sync_store.clone();
    let sync = pathchord_sync_client::control::Controller::new(
        Role::Egress,
        args.authorization_db.with_added_extension("sync"),
        sync_config,
        move || {
            Some((
                u64::from(sync_restart.load(Ordering::Acquire)),
                sync_store.upgrade()?.snapshot().ok()?.generation(),
            ))
        },
    )
    .with_peer_owner(
        sync_target,
        move |generation, approved, actor_id, request_id| {
            let store = sync_peers.upgrade();
            async move {
                let request = pathchord_egress::AuthorizationMutationRequest {
                    actor_id,
                    request_id,
                    expected_generation: generation,
                    ingress_id: pathchord_egress::IngressId::new(approved.peer()),
                    mutation: pathchord_egress::AuthorizationMutation::Sync(approved),
                };
                Some(store?.mutate(request).ok()?.applied_generation)
            }
        },
    )
    .with_grant_check(move |ns| {
        sync_grants
            .upgrade()
            .is_some_and(|db| matches!(db.has_source_grants(ns), Ok(false)))
    });
    let dispatcher = AuthorizationControlDispatcher::new(authorizations)
        .with_sync_dispatcher(Arc::new(sync.clone()))
        .with_invitation_exchange(pairing_exchange_url.is_some())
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
            let pairing_exchange_url = pairing_exchange_url.clone();
            let restart_required = restart_required.load(Ordering::Relaxed);
            async move {
                let snapshot = node.snapshot().map_err(|error| error.to_string())?;
                let sample = node.status_sample();
                let capacity_available = matches!(sample.capacity_state, pathchord_core::CapacityState::Measured | pathchord_core::CapacityState::Provisional);
                let activity = node
                    .authorization_activity_snapshot()
                    .map_err(|error| error.to_string())?;
                Ok(serde_json::json!({
                    "running": snapshot.running,
                    "pairing_exchange_url": pairing_exchange_url,
                    "uptime_seconds": started.elapsed().as_secs(),
                    "restart_required": restart_required,
                    // The node samples its bound listeners and Sessions for this request.
                    // An idle bound listener stays configured until its first accept.
                    "freshness": "fresh",
                    "listeners_ready": snapshot.running && !snapshot.listeners.is_empty() &&
                        snapshot.listeners.iter().all(|listener| matches!(listener.state, "configured" | "available")),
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
                    "suspended_sessions": snapshot.suspended_sessions,
                    "suspension_count": snapshot.suspension.count,
                    "suspension_recoveries": snapshot.suspension.recoveries,
                    "suspension_expired": snapshot.suspension.expired,
                    "suspension_rejected": snapshot.suspension.rejected,
                    "suspension_udp_drops": snapshot.suspension.udp_drops,
                    "last_retired_suspension_duration_ms": snapshot.suspension.duration_ms,
                    "last_retired_suspension_reason": snapshot.suspension.last_reason,
                    "active_streams": snapshot.active_streams,
                    "active_target_connections": snapshot.active_target_connections,
                    "last_session_end": snapshot.last_session_end,
                    "last_session_end_generation": snapshot.last_session_end_generation,
                    "path_diagnostics": node.diagnostic_snapshot().map(|snapshot| snapshot.path_summary()),
                    "authorization_activity": activity.totals,
                    "authorization_key_activity": activity.by_fingerprint,
                    "quota_remaining": snapshot.quota_remaining,
                    "traffic_multiplier_basis_points": snapshot.traffic_multiplier_basis_points,
                    "configuration": {
                        "state": if restart_required {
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
                    actor_capabilities: {
                        let mut caps = WebGatewayConfig::default().actor_capabilities;
                        if args.web_token_file.is_some() {
                            caps.insert("sync:read".into());
                            if args.web_manage_sync {
                                caps.extend(
                                    [
                                        "sync:write",
                                        "sync:trust",
                                        "sync:admin",
                                        "config:read",
                                        "config:apply",
                                    ]
                                    .map(String::from),
                                );
                            }
                        }
                        caps
                    },
                    bearer_token: args
                        .web_token_file
                        .as_deref()
                        .map(load_web_token)
                        .transpose()?,
                    allowed_origins: args.web_origins.into_iter().collect(),
                    protected_transport: args.web_protected_transport,
                    pairing_exchange_enabled: args.pairing_exchange_url.is_some(),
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
        _ = sync.run_polling::<()>(None) => unreachable!(),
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
    let source = selected.bind().await?;
    let documents = source.load().await?;
    let service = parse_egress_service_documents(documents.documents.iter().map(String::as_str))
        .map_err(|error| ServiceError::Configuration(error.to_string()))?;
    let resolved = merge(
        args,
        service,
        source.base_directory(),
        source.path().to_owned(),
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
    service: EgressServiceResource,
    base: &Path,
    source_path: PathBuf,
    layout: &RoleLayout,
) -> Result<EgressConfiguration, ServiceError> {
    let spec = &service.spec;
    let path = |cli: Option<PathBuf>, configured: &Option<PathBuf>, fallback: &Path| {
        cli.unwrap_or_else(|| RoleLayout::resolve_path(base, configured.as_deref(), fallback))
    };
    let egress_id = spec
        .egress_id
        .clone()
        .unwrap_or_else(|| service.name.clone());
    let identity = path(args.identity, &spec.identity, &layout.identity);
    let control_socket = path(args.control_socket, &spec.control_socket, &layout.socket);
    let resolved = EgressConfiguration {
        source: (source_path, service.clone()),
        binds: if let Some(binds) = &spec.binds {
            binds.clone()
        } else if let Some(bind) = spec.bind {
            vec![bind]
        } else {
            vec![DEFAULT_BIND.parse().expect("constant address")]
        },
        egress_id,
        identity,
        previous_identity_fingerprint: spec.previous_identity_fingerprint.clone(),
        authorization_db: path(None, &spec.authorization_db, &layout.authorization_db),
        control_socket,
        max_concurrent_paths: DEFAULT_MAX_CONCURRENT_PATHS,
        max_wire_bandwidth_bps: spec.max_wire_bandwidth_bps.unwrap_or(1_000_000_000),
        max_inbound_target_connections: spec.max_inbound_target_connections.unwrap_or(4096),
        remote_dns_only: spec.remote_dns_only.unwrap_or(false),
        quota_remaining: spec.quota_remaining,
        traffic_multiplier_basis_points: spec.traffic_multiplier_basis_points.unwrap_or(10_000),
        web_bind: spec.web.as_ref().and_then(|web| web.bind),
        web_token_file: spec
            .web
            .as_ref()
            .and_then(|web| web.token_file.as_ref())
            .map(|value| base.join(value)),
        web_origins: spec.web.as_ref().map_or_else(Vec::new, |web| {
            web.allowed_origins.iter().cloned().collect()
        }),
        pairing_exchange_url: spec
            .web
            .as_ref()
            .and_then(|web| web.pairing_exchange_url.clone()),
        web_manage_sync: spec.web.as_ref().is_some_and(|web| web.manage_sync),
        web_protected_transport: spec
            .web
            .as_ref()
            .and_then(|web| web.protected_transport)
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
            manage_sync: config.web_manage_sync,
            pairing_exchange_url: config.pairing_exchange_url.clone(),
        }),
        ..EgressServiceSpec::default()
    }
    .validate()
    .map_err(|error| ServiceError::Configuration(error.to_owned()))?;
    Ok(config)
}

fn start_restart_watcher(
    (source_path, initial): (PathBuf, EgressServiceResource),
    restart_required: Arc<AtomicBool>,
) -> (oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let (stop, stop_receiver) = oneshot::channel();
    let task = tokio::spawn(async move {
        // Coalesce filesystem bursts. A periodic comparison also covers lost
        // events, failed watcher registration and replacement of the root.
        let (events, mut receiver) = mpsc::channel(1);
        let mut watcher: Option<RecommendedWatcher> =
            notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
                if !matches!(event, Ok(event) if event.kind.is_access()) {
                    let _ = events.try_send(());
                }
            })
            .ok();
        if let Some(watcher) = watcher.as_mut() {
            if source_path.is_dir() {
                let _ = watcher.watch(&source_path, RecursiveMode::Recursive);
            } else if let Some(parent) = source_path.parent() {
                let _ = watcher.watch(parent, RecursiveMode::NonRecursive);
            }
        }
        let mut poll = tokio::time::interval(Duration::from_secs(2));
        tokio::pin!(stop_receiver);
        loop {
            tokio::select! {
                _ = &mut stop_receiver => break,
                Some(()) = receiver.recv() => {},
                _ = poll.tick() => {},
            }
            let changed = match pathchord_config::load_egress_service(&source_path).await {
                Ok((_, current)) => current != initial,
                Err(_) => true,
            };
            restart_required.store(changed, Ordering::Relaxed);
        }
    });
    (stop, task)
}

fn load_identity(
    path: &std::path::Path,
) -> Result<pathchord_path::PathTlsCredentials, ServiceError> {
    let identity = pathchord_config::read_path_identity(path).map_err(|error| match error {
        pathchord_config::PrivateFileError::InsecurePermissions => {
            ServiceError::InsecureIdentityPermissions
        }
        pathchord_config::PrivateFileError::Io(err) => ServiceError::IdentityIo(err),
        _ => ServiceError::InvalidIdentity,
    })?;
    pathchord_path::PathTlsCredentials::from_pem(&identity)
        .map_err(|_| ServiceError::InvalidIdentity)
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
    fn socket_aliases_select_one_endpoint() {
        for flag in ["--socket", "--control-socket"] {
            assert_eq!(
                args(&[flag, "a.sock"]).control_socket.as_deref(),
                Some(Path::new("a.sock"))
            );
        }
        assert!(
            Cli::try_parse_from([
                "pathchord-egressd",
                "--socket",
                "a.sock",
                "--control-socket",
                "b.sock"
            ])
            .is_err()
        );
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
            "--identity",
            "temporary.key",
            "--control-socket",
            "temporary.sock",
        ]);
        let result = merge(args, service, &base, base.clone(), &layout).unwrap();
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
    async fn missing_source_and_legacy_overrides_are_rejected() {
        assert!(Cli::try_parse_from(["pathchord-egressd", "--bind", "127.0.0.1:7443"]).is_err());
        let selected = SelectedSource {
            path: std::env::temp_dir()
                .join(format!("pathchord-missing-egress-{}", std::process::id())),
            directory_required: true,
            origin: pathchord_config::SourceOrigin::AccountDefault,
        };
        assert!(
            resolve_selected(
                args(&["--identity", "temporary.key"]),
                selected,
                &RoleLayout::current(Role::Egress).unwrap()
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn minimal_service_uses_role_paths_and_listener() {
        let layout = RoleLayout::current(Role::Egress).unwrap();
        let service = parse_egress_service_documents([
            "apiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {name: edge}\nspec: {bind: '127.0.0.1:7444'}\n",
        ]).unwrap();
        let args = Cli::parse_from(["pathchord-egressd"]).args;
        let result = merge(args, service, Path::new("."), PathBuf::from("."), &layout).unwrap();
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

//! Ingress service startup and supervision.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
use async_trait::async_trait;
#[cfg(test)]
use base64::Engine as _;
use clap::Args;
use pathchord_control::{service_shutdown_signal, wait_for_shutdown};
#[cfg(not(windows))]
use pathchord_ingress::UnsupportedPlatformProxyAdapter;
#[cfg(windows)]
use pathchord_ingress::WindowsSystemProxyAdapter;
use pathchord_ingress::{
    ConfigHotReloader, ConfigReloadHandle, DEFAULT_MAX_CONCURRENT_CONTROL_REQUESTS, DnsAdapters,
    DnsRuntime, DynamicTransitRegistration, EndpointStateObservation, IngressControlService,
    IngressControlStore, IngressDataPlane, IngressDataPlaneConfig, IngressPlatformConfig,
    IngressPlatformFactories, IngressPlatformRuntime, ListenerCredentialError,
    ListenerCredentialVerifier, ListenerCredentialVerifierFactory, ListenerDescriptor,
    ListenerKind, LocalControlDispatcher, LocalControlServer, LocalDnsAdapter, MAX_NODE_COUNT,
    NodeHealthState, NodeId, NodeObservation, PathObservation, PlatformProxyAdapter,
    RejectListenerCredentials, SessionObservation, StaticListenerCredentialVerifier,
    StreamObservation, SubscriptionCacheSpec as ControlSubscriptionCacheSpec,
    SubscriptionId as ControlSubscriptionId,
    SubscriptionRefreshSpec as ControlSubscriptionRefreshSpec,
    SubscriptionSpec as ControlSubscriptionSpec, SystemProxyPlatform, TcpFlowOpener,
    TransitProbeState, UdpFlowOpener, WebGateway, WebGatewayConfig,
};
use pathchord_ingress::{RuntimeError, WebBearerToken};
#[cfg(test)]
use pathchord_ingress::{TargetAddress, TargetHost};
use pathchord_noise::StaticKeypair;
use pathchord_noise::generate_static_keypair;
use pathchord_path::diagnostics::{
    DiagnosticLevel, DiagnosticRole, configure_diagnostic_logging, log_service_event,
};
#[cfg(test)]
use pathchord_policy::FallbackAction;
use pathchord_policy::{
    AuthenticationMode, FlowProtocol, Generation, ListenerConfig,
    ListenerKind as PolicyListenerKind, PolicyConfig, RuntimeNodeState, SubscriptionSourceType,
    TransitProxyRuntimeStatus,
};
use pathchord_transit::TransitCredentialProvider;
use pathchord_transit::{
    AdapterRegistry, DynamicNodeState, DynamicTransitSnapshot, FileTransitCredentialProvider,
    HttpSubscriptionFetcher, RefreshOutcome, SubscriptionCredentialProvider, SubscriptionManager,
};
use thiserror::Error;
mod endpoint_protection;
use endpoint_protection::EndpointProtection;
#[cfg(test)]
mod node_observation_tests;

#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct IngressArgs {
    /// Resource file or directory; overrides PATHCHORD_CONFIG and the account default.
    #[arg(short = 'c', long, conflicts_with = "config_dir")]
    pub config: Option<PathBuf>,
    /// Configuration directory; overrides PATHCHORD_CONFIG_DIR and the account default.
    #[arg(short = 'C', long, conflicts_with = "config")]
    pub config_dir: Option<PathBuf>,
    /// Canonical Ingress identity used during Session attachment.
    #[arg(long)]
    pub ingress_id: Option<String>,
    /// Versioned private identity file. Required when Egress topology is configured.
    #[arg(long)]
    pub identity: Option<PathBuf>,
    /// Runtime cache and durable local data directory.
    #[arg(long)]
    pub data_dir: Option<PathBuf>,
    /// Directory containing private JSON credential maps named by credentialsRef.
    #[arg(long)]
    pub credentials_dir: Option<PathBuf>,
    /// Optional Web Gateway bind. Omit to keep the browser adapter disabled.
    #[arg(long)]
    pub web_bind: Option<SocketAddr>,
    /// File containing the Web bearer token. Required for non-loopback binds.
    #[arg(long)]
    pub web_token_file: Option<PathBuf>,
    /// Exact allowed Origin. May be repeated.
    #[arg(long = "web-origin")]
    pub web_origins: Vec<String>,
    /// Assert a trusted TLS or equivalent protected transport terminates upstream.
    #[arg(long)]
    pub web_protected_transport: bool,
}

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("configuration source selection failed: {0}")]
    SharedConfiguration(#[from] pathchord_config::ConfigurationError),
    #[error("configuration source {path} could not be loaded: {source}")]
    ConfigurationLoad {
        path: PathBuf,
        source: pathchord_ingress::ReloadError,
    },
    #[error("configuration validation failed: {0}")]
    Config(#[from] pathchord_policy::ConfigError),
    #[error("local control server failed: {0}")]
    LocalServer(#[from] pathchord_ingress::LocalServerError),
    #[error("listener runtime failed: {0}")]
    Runtime(#[from] RuntimeError),
    #[error("runtime observation update failed: {0}")]
    Observation(String),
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

impl ServiceError {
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

pub async fn run_ingress_service(
    socket: Option<PathBuf>,
    args: IngressArgs,
) -> Result<(), ServiceError> {
    configure_diagnostic_logging(DiagnosticRole::Ingress)
        .map_err(ServiceError::DiagnosticLogging)?;
    use pathchord_config::{Role, RoleLayout, SelectedSource};
    let layout = RoleLayout::current(Role::Ingress)?;
    let selected =
        SelectedSource::resolve(&layout, args.config.as_deref(), args.config_dir.as_deref())?;
    let source = selected.bind().await?;
    let reloader = ConfigHotReloader::bind(source.path().to_owned(), 1)
        .await
        .map_err(|error| ServiceError::ConfigurationLoad {
            path: source.path().to_owned(),
            source: error,
        })?;
    let reload_handle = reloader.handle();
    reload_handle.enable_runtime_commit()?;
    let initial_snapshot = reload_handle.snapshot()?;
    let policy_config = (*initial_snapshot.config).clone();
    let policy =
        pathchord_policy::ValidatedPolicySnapshot::new(Generation::new(1), policy_config.clone())
            .map_err(pathchord_policy::ConfigError::from)?;
    let settings = policy_config.ingress_service.as_ref();
    let base = source.base_directory();
    let socket = socket.unwrap_or_else(|| {
        RoleLayout::resolve_path(
            base,
            settings.and_then(|spec| spec.control_socket.as_deref()),
            &layout.socket,
        )
    });
    let startup_path = |configured: Option<&std::path::Path>,
                        legacy: Option<PathBuf>,
                        default: &std::path::Path| {
        configured
            .map(|path| base.join(path))
            .or(legacy)
            .unwrap_or_else(|| default.to_owned())
    };
    let data_dir = startup_path(
        settings.and_then(|spec| spec.data_dir.as_deref()),
        args.data_dir,
        &layout.state,
    );
    let credentials_dir = startup_path(
        settings.and_then(|spec| spec.credentials_dir.as_deref()),
        args.credentials_dir,
        &layout.credentials,
    );
    let identity_path = args.identity.or_else(|| {
        settings
            .and_then(|spec| spec.identity.as_ref())
            .map(|path| base.join(path))
    });
    source.validate_private_path("dataDir", &data_dir)?;
    source.validate_private_path("credentialsDir", &credentials_dir)?;
    if let Some(path) = &identity_path {
        source.validate_private_path("identity", path)?;
    }
    let identity = match identity_path {
        Some(path) => load_identity(&path)?,
        None if layout.identity.try_exists()? || !policy_config.egresses.is_empty() => {
            load_identity(&layout.identity)?
        }
        None => generate_static_keypair()?.into(),
    };
    let ingress_id = settings
        .and_then(|spec| spec.ingress_id.clone())
        .or(args.ingress_id)
        .unwrap_or_else(|| "local-ingress".to_owned());
    let platform = SystemProxyPlatform::current();
    let data_plane = Arc::new(IngressDataPlane::new_with_compiled(
        IngressDataPlaneConfig::new(ingress_id, identity, policy),
        (*initial_snapshot.compiled).clone(),
    )?);
    std::fs::create_dir_all(&data_dir)?;
    let credentials = Arc::new(FileTransitCredentialProvider::new(&credentials_dir)?);
    let source_dir = base.to_owned();
    let adapter_registry = AdapterRegistry::native(
        Arc::clone(&credentials),
        pathchord_ingress::DEFAULT_PATH_CONNECT_TIMEOUT,
    )
    .with_source_dir(source_dir);
    let adapter_registry = Arc::new(adapter_registry);
    for proxy in &policy_config.transit_proxies {
        let adapter = adapter_registry.build(proxy).await?;
        adapter.prepare().await?;
        let capabilities = adapter_capabilities(adapter.as_ref(), &proxy.options);
        data_plane
            .register_transit_adapter(
                proxy.id.clone(),
                adapter,
                TransitProxyRuntimeStatus {
                    state: RuntimeNodeState::Ready,
                    capabilities,
                    labels: BTreeMap::new(),
                    tags: BTreeSet::new(),
                    selection_score: 1,
                    quota_remaining: None,
                    traffic_multiplier_basis_points: None,
                },
            )
            .await?;
    }
    // Durable subscription mutations are authoritative before cache loading,
    // Path warmup, or listener startup. Reconcile only actual declarative
    // changes, then use the effective control snapshot for runtime sources.
    let control_store = Arc::new(IngressControlStore::open(
        data_dir.join("ingress-control.db"),
    )?);
    let mut control_service = IngressControlService::open_with_platform_proxy(
        control_store,
        platform_proxy_adapter(&data_dir),
    )?;
    control_service.set_reload_handle(reload_handle.clone());
    let (configured_nodes, configured_subscriptions) =
        declarative_control_resources(&policy_config)?;
    control_service.reconcile_declarative_resources(
        1,
        configured_nodes,
        configured_subscriptions,
    )?;
    let control_snapshot = control_service.snapshot();
    for (id, admin) in &control_snapshot.nodes {
        data_plane
            .apply_transit_admin_metadata(
                &pathchord_policy::TransitProxyId::new(id.as_str()),
                admin.labels.clone(),
                admin.tags.clone(),
            )
            .await;
    }
    let effective_subscriptions = control_snapshot
        .subscriptions
        .values()
        .map(|subscription| subscription.spec.runtime_config())
        .collect::<Result<Vec<_>, _>>()?;
    let mut subscription_ids = BTreeSet::new();
    subscription_ids.extend(
        policy_config
            .subscriptions
            .iter()
            .map(|source| source.id.as_str().to_owned()),
    );
    subscription_ids.extend(policy_config.transit_proxies.iter().filter_map(|node| {
        node.source
            .as_ref()
            .filter(|source| source.source_type != "static")
            .map(|source| source.subscription.clone())
    }));
    subscription_ids.extend(
        control_snapshot
            .subscriptions
            .keys()
            .map(|id| id.as_str().to_owned()),
    );
    for id in subscription_ids {
        let enabled = control_snapshot
            .subscriptions
            .iter()
            .any(|(key, value)| key.as_str() == id && value.spec.enabled);
        data_plane
            .initialize_subscription_visibility(&id, enabled)
            .await;
    }
    let subscription_credentials: Arc<dyn SubscriptionCredentialProvider> = credentials.clone();
    let fetcher = Arc::new(HttpSubscriptionFetcher::with_credentials(
        subscription_credentials,
    )?);
    let mut subscription_manager = SubscriptionManager::new(
        fetcher,
        data_dir.join("subscriptions"),
        adapter_registry.available_protocols(),
    );
    subscription_manager.reconcile(&effective_subscriptions);
    set_subscription_node_inventory(&mut subscription_manager, control_snapshot.nodes.keys());
    for subscription in &effective_subscriptions {
        let id = ControlSubscriptionId::new(subscription.id.as_str())?;
        let receipt = control_snapshot.subscriptions[&id].cache_commit();
        let loaded = subscription_manager
            .load_cache_with_commit(subscription, receipt)
            .await;
        if let Some(code) = cache_rejection(&loaded) {
            control_service.set_subscription_cache_metadata(
                &id,
                BTreeMap::from([("cache_diagnostic".to_owned(), code.to_owned())]),
            )?;
        }
    }
    let prepared = subscription_manager
        .snapshot()
        .prepare_adapters(adapter_registry.as_ref())
        .await;
    subscription_manager.commit_prepared_adapters(prepared)?;
    let startup_nodes = subscription_manager
        .snapshot()
        .nodes
        .keys()
        .cloned()
        .collect();
    let initial_adapter_diagnostics = publish_dynamic_nodes(
        data_plane.as_ref(),
        &mut subscription_manager,
        startup_nodes,
        &control_service,
    )
    .await;
    let dynamic_snapshot = Arc::new(tokio::sync::RwLock::new(
        subscription_manager.snapshot().clone(),
    ));
    let dns_runtime = if let Some(dns_policy) = policy_config.dns_policy.clone() {
        let mut adapters = DnsAdapters::default();
        if let Some(local) = &dns_policy.local {
            adapters = adapters.with_local(Arc::new(LocalDnsAdapter::new(local.servers.clone())?));
        }
        let remote = data_plane.dns_route_adapter();
        adapters = adapters
            .with_transit(Arc::clone(&remote))
            .with_egress(remote);
        Some(Arc::new(
            DnsRuntime::new(dns_policy, adapters)?
                .with_diagnostics(data_plane.diagnostic_history()),
        ))
    } else {
        None
    };
    // Give startup one bounded opportunity to establish a catch-all Path.
    // Maintenance continues after listeners start even if this node stalls.
    let _ = tokio::time::timeout(Duration::from_secs(1), data_plane.bootstrap_paths()).await;
    let protection = EndpointProtection::new(&policy_config);
    protection.configure(&policy_config);
    protection.subscriptions(&effective_subscriptions);
    protection.adapters(subscription_manager.snapshot());
    let protected_endpoints = protection.endpoints.clone();
    let tcp_opener: Arc<dyn TcpFlowOpener> = data_plane.clone();
    let udp_opener: Arc<dyn UdpFlowOpener> = data_plane.clone();
    let platform_factories = IngressPlatformFactories {
        listener_credentials: Arc::new(FileListenerCredentialFactory {
            provider: Arc::clone(&credentials),
        }),
        ..IngressPlatformFactories::default()
    };
    let mut platform_config = IngressPlatformConfig::new(data_dir.join("platform"));
    platform_config.dns = dns_runtime.clone();
    let mut runtime = IngressPlatformRuntime::bind_with_factories(
        platform_config,
        &policy_config.listeners,
        tcp_opener,
        udp_opener,
        protected_endpoints.clone(),
        platform_factories,
    )
    .await?;
    let mut dispatcher = LocalControlDispatcher::with_service(platform, control_service);
    dispatcher.set_subscription_data_plane(Arc::clone(&data_plane));
    dispatcher.set_protected_endpoints(protected_endpoints.clone());
    for listener in &policy_config.listeners {
        // TUN and UDP-only TPROXY listeners have no TCP socket address, but
        // they are still runnable resources and must be visible to control
        // inventory/status just like ordinary listeners.
        dispatcher
            .service_mut()
            .register_listener(listener_descriptor(listener.clone())?);
    }
    let observation_handle = dispatcher.service().observation_handle();
    let (runtime_events, mut event_receiver) = tokio::sync::mpsc::channel(256);
    runtime.set_listener_event_sender(runtime_events);
    let server = LocalControlServer::bind(socket.to_owned(), dispatcher)?;
    let control_dispatcher = server.shared_dispatcher();
    let node_control = Arc::clone(&control_dispatcher);
    sync_control_nodes(
        &control_dispatcher,
        &policy_config,
        subscription_manager.snapshot(),
        &initial_adapter_diagnostics,
        &effective_subscriptions,
        control_snapshot.generation,
    )
    .await?;
    let web = settings.and_then(|spec| spec.web.as_ref());
    let token_path = web
        .and_then(|settings| settings.token_file.as_deref())
        .map(|path| base.join(path))
        .or(args.web_token_file);
    if let Some(path) = &token_path {
        source.validate_private_path("web.tokenFile", path)?;
    }
    let web_bind = web.and_then(|settings| settings.bind).or(args.web_bind);
    let web_origins = web.map_or_else(
        || args.web_origins.into_iter().collect(),
        |settings| settings.allowed_origins.clone(),
    );
    let web_protected = web
        .and_then(|settings| settings.protected_transport)
        .unwrap_or(args.web_protected_transport);
    let web_gateway = if let Some(bind) = web_bind {
        let bearer_token = token_path.as_deref().map(load_web_token).transpose()?;
        let gateway = WebGateway::bind(
            WebGatewayConfig {
                bind,
                bearer_token,
                allowed_origins: web_origins,
                protected_transport: web_protected,
                ..WebGatewayConfig::default()
            },
            Arc::clone(&control_dispatcher),
        )
        .await?;
        Some(gateway)
    } else {
        None
    };
    if let Some(gateway) = &web_gateway {
        protection.web(gateway.local_addr()?, gateway.wildcard_accepts_ipv4()?);
    }
    let (shutdown, _) = tokio::sync::watch::channel(false);
    let runtime_future = runtime.run_until_shutdown(wait_for_shutdown(shutdown.subscribe()));
    let server_future = server.run_until_shutdown(
        DEFAULT_MAX_CONCURRENT_CONTROL_REQUESTS,
        wait_for_shutdown(shutdown.subscribe()),
    );
    let web_shutdown = shutdown.subscribe();
    let web_future = async move {
        match web_gateway {
            Some(gateway) => gateway
                .run_until_shutdown(wait_for_shutdown(web_shutdown))
                .await
                .map_err(ServiceError::from),
            None => {
                wait_for_shutdown(web_shutdown).await;
                Ok(())
            }
        }
    };
    let observation_plane = Arc::clone(&data_plane);
    let observation_dynamic_snapshot = Arc::clone(&dynamic_snapshot);
    let observation_egresses: Vec<String> = policy_config
        .egresses
        .iter()
        .map(|egress| egress.id.as_str().to_owned())
        .collect();
    log_service_event(
        DiagnosticRole::Ingress,
        DiagnosticLevel::Info,
        "service_ready",
        None,
    );
    let observation_shutdown = shutdown.subscribe();
    let listener_plane = Arc::clone(&observation_plane);
    let listener_observations = observation_handle.clone();
    let listener_events_future = async move {
        while let Some(event) = event_receiver.recv().await {
            listener_plane.log_listener_event(&event);
            listener_observations
                .apply_listener_event(event)
                .map_err(|error| ServiceError::Observation(error.to_string()))?;
        }
        Ok::<(), ServiceError>(())
    };
    let observation_future = async move {
        let mut shutdown = observation_shutdown;
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok::<(), ServiceError>(());
                    }
                }
                _ = interval.tick() => {
                    let session_snapshots = observation_plane.session_snapshots().await;
                    let egress_runtime = observation_egresses.iter().map(|egress_id| {
                        let session = session_snapshots.iter().find(|entry| &entry.egress_id == egress_id);
                        let status = session.and_then(|entry| entry.session.egress_status.as_ref());
                        (
                            egress_id.clone(),
                            pathchord_ingress::EgressRuntimeObservation {
                                report: status.map(|status| status.report.clone()),
                                age_ms: status.map_or(0, |status| status.age_ms),
                                fresh: status.is_some_and(|status| status.fresh),
                                active_udp_associations: session
                                    .map_or(0, |entry| entry.session.active_udp_associations),
                                pending_session_controls: session
                                    .map_or(0, |entry| entry.session.pending_session_controls),
                            },
                        )
                    }).collect();
                    let sessions: Vec<_> = session_snapshots.iter().map(|entry| {
                        SessionObservation {
                            session_id: entry.session.session_id,
                            egress_id: entry.egress_id.clone(),
                            state: entry.session.state,
                            admission_generation: Some(entry.admission_generation),
                            created_at_ms: entry.session.created_at_ms,
                            last_change_at_ms: entry.session.last_change_at_ms,
                            close_reason: None,
                            ready_paths: entry.session.ready_paths,
                            active_streams: entry.session.active_streams,
                            active_udp_associations: entry.session.active_udp_associations,
                            pending_session_controls: entry.session.pending_session_controls,
                            retained_outbound_bytes: entry.session.retained_outbound_bytes,
                            bytes_sent: entry.session.bytes_sent,
                            bytes_received: entry.session.bytes_received,
                            minimum_usable_paths: entry.minimum_usable_paths,
                            requested_target_usable_paths: entry.requested_target_usable_paths,
                            effective_target_usable_paths: entry.effective_target_usable_paths,
                            target_path_count: entry.target_path_count,
                            target_shortfall: entry.target_shortfall,
                            target_shortfall_reason: entry
                                .target_shortfall_reason
                                .map(|reason| reason.as_str().to_owned()),
                            usable_paths: entry
                                .session
                                .path_states
                                .values()
                                .filter(|state| matches!(state, pathchord_core::PathState::Active | pathchord_core::PathState::Degraded))
                                .count(),
                            eligible_transit_count: entry.eligible_transit_count,
                            traffic_policy_id: entry.traffic_policy_id.clone(),
                            traffic_policy_generation: None,
                            demand_upstream_bps: None,
                            demand_downstream_bps: None,
                            replication_cap_bps: entry.replication_cap_bps,
                            replication_upstream_used_bps: None,
                            replication_downstream_used_bps: None,
                            endpoint_count: entry.endpoint_states.len(),
                            endpoint_states: entry
                                .endpoint_states
                                .iter()
                                .map(|state| EndpointStateObservation {
                                    state: state.state.to_owned(),
                                    attempts: state.attempts,
                                    failures: state.failures,
                                })
                                .collect(),
                            path_endpoints: entry.path_endpoint.clone(),
                        }
                    }).collect();
                    let paths: Vec<_> = session_snapshots.iter().flat_map(|entry| {
                        entry.session.path_lifecycles.iter().map(move |(&path_id, lifecycle)| {
                            let quality = entry.session.path_quality.get(&path_id);
                            let exclusion_reason = quality
                                .and_then(|quality| quality.exclusion_reason)
                                .map(|reason| format!("{reason:?}").to_ascii_lowercase());
                            PathObservation {
                                path_id,
                                session_id: entry.session.session_id,
                                egress_id: Some(entry.egress_id.clone()),
                                endpoint_index: entry.path_endpoint.get(&path_id).copied(),
                                transit_proxy_id: entry.path_transit.get(&path_id).cloned(),
                                transit: quality.and_then(|quality| quality.attribution.clone()),
                                state: lifecycle.state,
                                ready_since_ms: lifecycle.ready_since_ms,
                                last_change_at_ms: Some(lifecycle.last_change_at_ms),
                                rtt_ms: quality.map(|quality| quality.rtt_ms),
                                jitter_ms: quality.map(|quality| quality.jitter_ms),
                                loss_ppm: quality.map(|quality| quality.loss_ppm),
                                throughput_bps: quality.map(|quality| quality.throughput_bps),
                                upstream_throughput_bps: quality
                                    .map(|quality| quality.upstream_throughput_bps),
                                downstream_throughput_bps: quality
                                    .map(|quality| quality.downstream_throughput_bps),
                                available_capacity_bps: quality
                                    .map(|quality| quality.effective_capacity_bps),
                                reordering_events: quality
                                    .map(|quality| quality.reordering_events),
                                control_pending: quality
                                    .map(|quality| quality.control_pending as u64),
                                control_retransmissions: quality
                                    .map(|quality| quality.control_retransmissions),
                                exclusion_reason,
                            }
                        })
                    }).collect();
                    let streams: Vec<_> = session_snapshots.iter().flat_map(|entry| {
                        let session_id = entry.session.session_id;
                        entry.session.streams.values().map(move |stream| {
                            let hostname = String::from_utf8_lossy(&stream.target.hostname);
                            StreamObservation {
                                session_id,
                                stream_id: stream.stream_id,
                                state: stream.state,
                                target_display: format!("{hostname}:{}", stream.target.port),
                                bytes_sent: stream.bytes_sent,
                                bytes_received: stream.bytes_received,
                                bytes_acked: stream.bytes_acked,
                                retransmissions: stream.retransmissions,
                                reorder_buffer_bytes: stream.reorder_buffer_bytes,
                                receive_window: stream.receive_window,
                                opened_at_ms: stream.opened_at_ms,
                                closed_at_ms: stream.closed_at_ms,
                                close_reason: stream.close_reason.clone(),
                            }
                        })
                    }).collect();
                    observation_handle
                        .replace_data_plane_observations(egress_runtime, sessions, paths, streams)
                        .map_err(|error| ServiceError::Observation(error.to_string()))?;
                    publish_probe_observations(&node_control, observation_plane.as_ref(), &observation_dynamic_snapshot).await?;
                }
            }
        }
    };
    let subscription_plane = Arc::clone(&data_plane);
    let subscription_registry = Arc::clone(&adapter_registry);
    let subscription_configs = effective_subscriptions;
    let subscription_future = SubscriptionWorker {
        adapter_diagnostics: initial_adapter_diagnostics,
        manager: subscription_manager,
        configs: subscription_configs,
        registry: subscription_registry,
        data_plane: subscription_plane,
        control: Arc::clone(&control_dispatcher),
        reload: reload_handle.clone(),
        protection: protection.clone(),
        dynamic_snapshot: Arc::clone(&dynamic_snapshot),
    }
    .run(shutdown.subscribe());
    let maintenance_future =
        run_data_plane_maintenance(Arc::clone(&data_plane), shutdown.subscribe());
    let probe_plane = Arc::clone(&data_plane);
    let probe_shutdown = shutdown.subscribe();
    let probe_future = async move {
        cancellable_ingress_work(probe_shutdown, probe_plane.run_node_probes()).await;
        Ok(())
    };
    let reload_future = reloader.run_until_shutdown(wait_for_shutdown(shutdown.subscribe()));
    let reload_apply_future = apply_reloaded_policies(
        reload_handle,
        Arc::clone(&data_plane),
        control_dispatcher,
        Arc::clone(&adapter_registry),
        protection.clone(),
        shutdown.subscribe(),
    );
    let protection_future = protection.run(shutdown.subscribe());
    // Network and scheduled probe tasks must keep polling while a publisher waits
    // for its durable transaction. Dropping the JoinSet cancels all children.
    let mut network_tasks = tokio::task::JoinSet::new();
    network_tasks
        .spawn(async move { runtime_future.await.map(|_| ()).map_err(ServiceError::from) });
    network_tasks.spawn(async move { server_future.await.map_err(ServiceError::from) });
    network_tasks.spawn(web_future);
    network_tasks.spawn(probe_future);
    let network = async move {
        while let Some(result) = network_tasks.join_next().await {
            result??;
        }
        Ok::<(), ServiceError>(())
    };
    let combined = async {
        let _ = tokio::try_join!(
            network,
            maintenance_future,
            observation_future,
            async {
                protection_future.await;
                Ok(())
            },
            listener_events_future,
            subscription_future,
            reload_apply_future,
            async { reload_future.await.map_err(ServiceError::from) },
        )?;
        Ok::<(), ServiceError>(())
    };
    tokio::pin!(combined);
    let result = tokio::select! {
        result = &mut combined => result,
        signal = service_shutdown_signal() => {
            signal.map_err(|error| ServiceError::ShutdownSignal(error.to_string()))?;
            let _ = shutdown.send(true);
            combined.await
        }
    };
    let _ = shutdown.send(true);
    let shutdown_result = data_plane.shutdown().await;
    result?;
    shutdown_result?;
    Ok(())
}

#[derive(Clone)]
struct FileListenerCredentialFactory {
    provider: Arc<FileTransitCredentialProvider>,
}

impl std::fmt::Debug for FileListenerCredentialFactory {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("FileListenerCredentialFactory([REDACTED])")
    }
}

#[async_trait::async_trait]
impl ListenerCredentialVerifierFactory for FileListenerCredentialFactory {
    async fn verifier_for(
        &self,
        listener: &ListenerConfig,
    ) -> Result<Arc<dyn ListenerCredentialVerifier>, ListenerCredentialError> {
        if listener.authentication == AuthenticationMode::Disabled {
            return Ok(Arc::new(RejectListenerCredentials));
        }
        let reference = listener
            .credentials_ref
            .as_deref()
            .ok_or(ListenerCredentialError::Invalid)?;
        let credential = self
            .provider
            .resolve(reference)
            .await
            .map_err(|error| match error {
                pathchord_transit::TransitCredentialError::Unavailable => {
                    ListenerCredentialError::Unavailable
                }
                pathchord_transit::TransitCredentialError::InvalidReference
                | pathchord_transit::TransitCredentialError::InvalidDocument
                | pathchord_transit::TransitCredentialError::TooLarge
                | pathchord_transit::TransitCredentialError::UnsafeFileType
                | pathchord_transit::TransitCredentialError::InsecurePermissions => {
                    ListenerCredentialError::Invalid
                }
                pathchord_transit::TransitCredentialError::Io => ListenerCredentialError::Provider,
            })?
            .ok_or(ListenerCredentialError::Unavailable)?;
        let username = credential
            .field("username")
            .ok_or(ListenerCredentialError::Invalid)?;
        let password = credential
            .field("password")
            .ok_or(ListenerCredentialError::Invalid)?;
        Ok(Arc::new(StaticListenerCredentialVerifier::new(
            username,
            password.as_bytes(),
        )))
    }
}

#[cfg(windows)]
fn platform_proxy_adapter(data_dir: &std::path::Path) -> Arc<dyn PlatformProxyAdapter> {
    Arc::new(WindowsSystemProxyAdapter::new(
        data_dir.join("system-proxy-journal.json"),
    ))
}

#[cfg(not(windows))]
fn platform_proxy_adapter(_data_dir: &std::path::Path) -> Arc<dyn PlatformProxyAdapter> {
    Arc::new(UnsupportedPlatformProxyAdapter)
}

struct SubscriptionWorker {
    adapter_diagnostics:
        BTreeMap<pathchord_policy::TransitProxyId, pathchord_transit::NodeDiagnostic>,
    manager: SubscriptionManager,
    configs: Vec<pathchord_policy::SubscriptionConfig>,
    registry: Arc<AdapterRegistry<FileTransitCredentialProvider>>,
    data_plane: Arc<IngressDataPlane>,
    control: Arc<tokio::sync::Mutex<LocalControlDispatcher>>,
    reload: ConfigReloadHandle,
    protection: EndpointProtection,
    dynamic_snapshot: Arc<tokio::sync::RwLock<DynamicTransitSnapshot>>,
}

impl SubscriptionWorker {
    async fn run(
        self,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), ServiceError> {
        let mut manager = self.manager;
        let mut configs = self.configs;
        let registry = self.registry;
        let data_plane = self.data_plane;
        let control = self.control;
        let reload = self.reload;
        let protection = self.protection;
        let dynamic_snapshot = self.dynamic_snapshot;
        let mut adapter_diagnostics = self.adapter_diagnostics;
        let mut inventory_generation = None;
        let mut due: BTreeMap<_, _> = configs
            .iter()
            .map(|config| (config.id.clone(), tokio::time::Instant::now()))
            .collect();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                _ = tick.tick() => {
                    let mut tick_shutdown = shutdown.clone();
                    let mut storage_backoff = None;
                    let work = async {
                    let mut refreshed = false;
                    let mut releasable = BTreeSet::new();
                    let snapshot = control.lock().await.service().snapshot();
                    let mut observed_generation = snapshot.generation;
                    let latest = snapshot.subscriptions.values()
                        .map(|state| state.spec.runtime_config())
                        .collect::<Result<Vec<_>, _>>()?;
                    if inventory_generation != Some(observed_generation) {
                        set_subscription_node_inventory(&mut manager, snapshot.nodes.keys());
                        inventory_generation = Some(observed_generation);
                    }
                    if latest != configs {
                        protection.subscriptions(&latest);
                        let changed_ids: BTreeSet<_> = latest.iter()
                            .filter(|next| configs.iter().find(|old| old.id == next.id) != Some(*next))
                            .map(|config| config.id.clone())
                            .collect();
                        let previous_ids: BTreeSet<_> =
                            configs.iter().map(|config| config.id.clone()).collect();
                        let next_ids: BTreeSet<_> = latest.iter().map(|config| config.id.clone()).collect();
                        manager.reconcile(&latest);
                        let observations = control.lock().await.service().observation_handle();
                        for id in previous_ids.difference(&next_ids) {
                            observations.remove_subscription_runtime(&ControlSubscriptionId::new(id.as_str())?)?;
                        }
                        for config in &latest {
                            if changed_ids.contains(&config.id) {
                                let control_id = ControlSubscriptionId::new(config.id.as_str())?;
                                let receipt = snapshot.subscriptions[&control_id].cache_commit();
                                match manager.load_cache_with_commit(config, receipt).await {
                                    Ok(pathchord_transit::CacheLoadOutcome::Loaded { .. }) => {
                                        releasable.insert(config.id.clone());
                                        let mut dispatcher = control.lock().await;
                                        dispatcher.service_mut().set_subscription_cache_metadata(
                                            &control_id,
                                            BTreeMap::new(),
                                        )?;
                                        observed_generation = dispatcher.service().snapshot().generation;
                                    }
                                    outcome => {
                                        let Some(code) = cache_rejection(&outcome) else {continue;};
                                        let mut dispatcher = control.lock().await;
                                        dispatcher.service_mut().set_subscription_cache_metadata(
                                            &control_id,
                                            BTreeMap::from([("cache_diagnostic".to_owned(), code.to_owned())]),
                                        )?;
                                        observed_generation = dispatcher.service().snapshot().generation;
                                    }
                                }
                            }
                        }
                        configs = latest;
                        refreshed = true;
                        due.retain(|id, _| configs.iter().any(|config| &config.id == id));
                        for config in &configs {
                            if changed_ids.contains(&config.id) {
                                due.insert(config.id.clone(), tokio::time::Instant::now());
                            } else {
                                due.entry(config.id.clone()).or_insert_with(tokio::time::Instant::now);
                            }
                        }
                    }
                    let now = tokio::time::Instant::now();
                    loop {
                        let requested = control.lock().await.service().next_queued_subscription_refresh();
                        let Some(requested) = requested else { break; };
                        let config = configs
                            .iter()
                            .find(|config| config.id.as_str() == requested.as_str());
                        let Some(config) = config else { return Ok(()); };
                        let Some(candidate) = cancellable_subscription_refresh(
                            &manager, config, observed_generation, &mut tick_shutdown,
                        ).await else { return Ok(()); };
                        let mut dispatcher = control.lock().await;
                        let current = dispatcher.service().snapshot();
                        if current.generation != observed_generation
                            || current.subscriptions.get(&requested)
                                .and_then(|state| state.spec.runtime_config().ok()).as_ref() != Some(config)
                        {
                            return Ok(());
                        }
                        let result = commit_subscription_refresh(
                            &mut manager, candidate, observed_generation, &mut dispatcher, &requested, &data_plane, &registry, &protection,
                        ).await;
                        let Some(outcome) = refresh_result(result, config, &mut storage_backoff)? else {
                            refreshed = true;
                            break;
                        };
                        observed_generation = dispatcher.service().snapshot().generation;
                        if matches!(outcome, RefreshOutcome::Published { .. }) { releasable.insert(config.id.clone()); }
                        drop(dispatcher);
                        refreshed = true;
                    }
                    for config in &configs {
                        if storage_backoff.is_some() { break; }
                        if !config.enabled
                            || config.source.source_type == SubscriptionSourceType::Static
                        {
                            continue;
                        }
                        let Some(next) = due.get_mut(&config.id) else {
                            continue;
                        };
                        if now < *next {
                            continue;
                        }
                        let Some(candidate) = cancellable_subscription_refresh(
                            &manager, config, observed_generation, &mut tick_shutdown,
                        ).await else { return Ok(()); };
                        let control_id = ControlSubscriptionId::new(config.id.as_str())?;
                        let mut dispatcher = control.lock().await;
                        let current = dispatcher.service().snapshot();
                        if current.generation != observed_generation
                            || current.subscriptions.get(&control_id)
                                .and_then(|state| state.spec.runtime_config().ok()).as_ref() != Some(config)
                        {
                            return Ok(());
                        }
                        let result = commit_subscription_refresh(
                            &mut manager, candidate, observed_generation, &mut dispatcher, &control_id, &data_plane, &registry, &protection,
                        ).await;
                        let Some(outcome) = refresh_result(result, config, &mut storage_backoff)? else {
                            refreshed = true;
                            break;
                        };
                        observed_generation = dispatcher.service().snapshot().generation;
                        if matches!(outcome, RefreshOutcome::Published { .. }) { releasable.insert(config.id.clone()); }
                        drop(dispatcher);
                        *next = now + Duration::from_secs(config.refresh.interval_seconds);
                        refreshed = true;
                    }
                    let draining: Vec<_> = manager
                        .snapshot()
                        .nodes
                        .values()
                        .filter(|node| node.state == DynamicNodeState::Draining)
                        .map(|node| node.config.id.clone())
                        .collect();
                    for id in &draining {
                        data_plane.drain_transit(id).await;
                    }
                    let mut completed = BTreeSet::new();
                    for id in draining {
                        if !data_plane.transit_in_use(&id).await {
                            completed.insert(id);
                        }
                    }
                    if !completed.is_empty() {
                        let mut dispatcher = control.lock().await;
                        let current = dispatcher.service().snapshot();
                        let current_configs = current.subscriptions.values()
                            .map(|state| state.spec.runtime_config())
                            .collect::<Result<Vec<_>, _>>()?;
                        if current.generation != observed_generation || current_configs != configs {
                            return Ok(());
                        }
                        manager.complete_draining(&completed);
                        for id in &completed {
                            data_plane.remove_dynamic_transit(id).await;
                            // A new-source candidate may take over this ID as
                            // soon as the old Path has drained. Preserve its
                            // administrator metadata while replacing the adapter.
                            if !manager.snapshot().nodes.contains_key(id) {
                                let id = NodeId::new(id.as_str())?;
                                dispatcher.service().observation_handle().remove_node_metadata(&id)?;
                                dispatcher.service_mut().remove_node(&id)?;
                            }
                        }
                        observed_generation = dispatcher.service().snapshot().generation;
                        refreshed = true;
                    }
                    if refreshed {
                        let prepared = manager.snapshot().prepare_adapters(registry.as_ref()).await;
                        let dispatcher = control.lock().await;
                        let current = dispatcher.service().snapshot();
                        let current_configs = current.subscriptions.values()
                            .map(|state| state.spec.runtime_config())
                            .collect::<Result<Vec<_>, _>>()?;
                        if current.generation != observed_generation || current_configs != configs {
                            return Ok(());
                        }
                        if manager.commit_prepared_adapters(prepared).is_err() { return Ok(()); }
                        protection.adapters(manager.snapshot());
                        let mut published = dynamic_snapshot.write().await;
                        let mut changed: BTreeSet<_> = manager.snapshot().changed_nodes(&published).cloned().collect();
                        for id in &releasable {
                            if data_plane.allow_subscription_after_refresh(id.as_str()).await {
                                changed.extend(manager.snapshot().nodes.iter()
                                    .filter(|(_, node)| &node.source_subscription == id)
                                    .map(|(id, _)| id.clone()));
                            }
                        }
                        adapter_diagnostics.retain(|id, _| manager.snapshot().nodes.contains_key(id) && !changed.contains(id));
                        adapter_diagnostics.extend(publish_dynamic_nodes(data_plane.as_ref(), &mut manager, changed, dispatcher.service()).await);
                        *published = manager.snapshot().clone();
                        drop(published);
                        drop(dispatcher);
                    }
                    let policy = reload.snapshot()?.config;
                    if let Err(error) = sync_control_nodes(
                        &control,
                        &policy,
                        manager.snapshot(),
                        &adapter_diagnostics,
                        &configs,
                        observed_generation,
                    )
                    .await
                    {
                        if matches!(
                            error,
                            ServiceError::Control(pathchord_ingress::ControlError::ResourceLimit { .. })
                        ) {
                            log_service_event(
                                DiagnosticRole::Ingress,
                                DiagnosticLevel::Warn,
                                "subscription_nodes_over_limit",
                                Some("control_node_capacity"),
                            );
                            return Ok::<(), ServiceError>(());
                        }
                        return Err(error);
                    }
                    let observations = control.lock().await.service().observation_handle();
                    for config in &configs {
                        let count = manager.snapshot().nodes.values().filter(|node| {
                            node.state != DynamicNodeState::Draining
                                && node.config.source.as_ref().is_some_and(|source| source.subscription == config.id.as_str())
                        }).count();
                        let next = if config.enabled && config.source.source_type != SubscriptionSourceType::Static {
                            due.get(&config.id).map(|deadline| {
                                let wait = deadline.saturating_duration_since(tokio::time::Instant::now());
                                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                                    .unwrap_or_default().saturating_add(wait).as_millis().min(u128::from(u64::MAX)) as u64
                            })
                        } else { None };
                        observations.set_subscription_runtime(ControlSubscriptionId::new(config.id.as_str())?, next, count)?;
                    }
                    Ok::<(), ServiceError>(())
                    };
                    match cancellable_ingress_work(shutdown.clone(), work).await {
                        Some(Err(ServiceError::Control(pathchord_ingress::ControlError::PersistenceUnavailable))) => {
                            storage_backoff.get_or_insert(Duration::from_secs(1));
                        }
                        Some(result) => result?,
                        None => return Ok(()),
                    }
                    if let Some(delay) = storage_backoff {
                        log_service_event(DiagnosticRole::Ingress, DiagnosticLevel::Warn,
                            "subscription_storage_unavailable", Some("persistence_unavailable"));
                        tick.reset_after(delay);
                    }
                }
            }
        }
    }
}

// Both automatic and explicitly queued refreshes share the durable store.
// Keep the queue entry on a rejected write and retry after the source backoff.
fn refresh_result(
    result: Result<RefreshOutcome, ServiceError>,
    config: &pathchord_policy::SubscriptionConfig,
    storage_backoff: &mut Option<Duration>,
) -> Result<Option<RefreshOutcome>, ServiceError> {
    match result {
        Err(ServiceError::Control(pathchord_ingress::ControlError::PersistenceUnavailable)) => {
            *storage_backoff = Some(Duration::from_secs(config.refresh.backoff_seconds));
            Ok(None)
        }
        other => other.map(Some),
    }
}

async fn cancellable_ingress_work<T>(
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    let cancelled = async move {
        loop {
            if *shutdown.borrow() {
                return;
            }
            if shutdown.changed().await.is_err() {
                return;
            }
        }
    };
    tokio::select! { result = work => Some(result), () = cancelled => None }
}

async fn cancellable_subscription_refresh(
    manager: &SubscriptionManager,
    config: &pathchord_policy::SubscriptionConfig,
    generation: u64,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> Option<Result<pathchord_transit::PreparedSubscriptionRefresh, RefreshOutcome>> {
    tokio::select! {
        _ = shutdown.changed() => None,
        outcome = manager.prepare_refresh(config, generation) => Some(outcome),
    }
}

fn set_subscription_node_inventory<'a>(
    manager: &mut SubscriptionManager,
    nodes: impl Iterator<Item = &'a NodeId>,
) {
    manager.set_node_inventory(
        MAX_NODE_COUNT,
        nodes
            .map(|id| pathchord_policy::TransitProxyId::new(id.as_str()))
            .collect(),
    );
}

fn cache_rejection(
    outcome: &Result<pathchord_transit::CacheLoadOutcome, pathchord_transit::SubscriptionError>,
) -> Option<&'static str> {
    match outcome {
        Ok(pathchord_transit::CacheLoadOutcome::Incompatible { code }) => Some(code),
        Err(pathchord_transit::SubscriptionError::NodeInventoryLimit) => {
            Some("control_node_capacity")
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn commit_subscription_refresh(
    manager: &mut SubscriptionManager,
    candidate: Result<pathchord_transit::PreparedSubscriptionRefresh, RefreshOutcome>,
    generation: u64,
    dispatcher: &mut LocalControlDispatcher,
    id: &ControlSubscriptionId,
    data_plane: &IngressDataPlane,
    registry: &AdapterRegistry<FileTransitCredentialProvider>,
    protection: &EndpointProtection,
) -> Result<RefreshOutcome, ServiceError> {
    // Fence adapters whose admitted identity changes before publishing them.
    // Unchanged admissions must remain usable while cache I/O and adapter
    // preparation await; unavailable siblings have no admission to invalidate.
    // A rejected commit restores the previously verified snapshot below.
    let invalidated: Vec<_> = candidate
        .as_ref()
        .ok()
        .map(|candidate| candidate.invalidated_adapters(manager.snapshot()))
        .unwrap_or_default()
        .into_iter()
        .filter(|id| manager.snapshot().validated_admission(id).is_some())
        .collect();
    let fenced = !invalidated.is_empty();
    if fenced {
        data_plane.suspend_dynamic_transit(&invalidated).await;
        manager.suspend_admissions(&invalidated);
    }
    let mut control_error = None;
    let outcome = match candidate {
        Ok(prepared) => {
            let previous_receipt = dispatcher
                .service()
                .snapshot()
                .subscriptions
                .get(id)
                .and_then(|state| state.cache_commit())
                .map(str::to_owned);
            manager
                .commit_prepared_refresh_with(prepared, generation, previous_receipt, |receipt| {
                    match dispatcher
                        .service_mut()
                        .complete_subscription_refresh_with_cache(
                            id,
                            true,
                            None,
                            receipt.as_deref(),
                        ) {
                        Ok(_) => Ok(()),
                        Err(error) => {
                            control_error = Some(error);
                            Err(pathchord_transit::SubscriptionError::ControlCommit)
                        }
                    }
                })
                .await
        }
        Err(outcome) => outcome,
    };
    data_plane.log_subscription_refresh(id.as_str(), &outcome);
    if fenced && !matches!(outcome, RefreshOutcome::Published { .. }) {
        let source = pathchord_policy::SubscriptionId::new(id.as_str());
        let prepared = manager
            .snapshot()
            .prepare_source_adapters(registry, Some(&source))
            .await;
        manager.commit_prepared_adapters(prepared)?;
        protection.adapters(manager.snapshot());
        publish_dynamic_nodes(
            data_plane,
            manager,
            invalidated.into_iter().collect(),
            dispatcher.service(),
        )
        .await;
    }
    if let Some(error) = control_error {
        return Err(error.into());
    }
    if let RefreshOutcome::Retained { error, .. } = &outcome {
        // Stale candidates never alter either the control state or cache.
        if *error != pathchord_transit::SubscriptionError::StaleCandidate {
            dispatcher.service_mut().complete_subscription_refresh(
                id,
                false,
                Some(error.to_string()),
            )?;
        }
    }
    Ok(outcome)
}

async fn run_data_plane_maintenance(
    data_plane: Arc<IngressDataPlane>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), ServiceError> {
    // Path replacement is a transport-recovery action rather than a slow
    // capacity adjustment. Poll the Session snapshot at one-second cadence so
    // a reserved Path is attached promptly after a disconnect.
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            _ = interval.tick() => {
                if cancellable_ingress_work(shutdown.clone(), data_plane.warmup()).await.is_none() {
                    return Ok(());
                }
            },
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn apply_reloaded_policies(
    handle: ConfigReloadHandle,
    data_plane: Arc<IngressDataPlane>,
    control: Arc<tokio::sync::Mutex<LocalControlDispatcher>>,
    adapter_registry: Arc<AdapterRegistry<FileTransitCredentialProvider>>,
    protection: EndpointProtection,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), ServiceError> {
    let mut applied_generation = handle.status().active_generation;
    let mut interval = tokio::time::interval(Duration::from_millis(250));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            _ = interval.tick() => {
                let Some(snapshot) = handle.pending_snapshot()? else { continue; };
                if snapshot.generation <= applied_generation { continue; }
                let validated = pathchord_policy::ValidatedPolicySnapshot::new(
                    Generation::new(snapshot.generation),
                    (*snapshot.config).clone(),
                ).map_err(pathchord_policy::ConfigError::from)?;
                let prepared = match cancellable_ingress_work(
                    shutdown.clone(),
                    data_plane.prepare_static_snapshot_with_compiled(
                        &validated,
                        (*snapshot.compiled).clone(),
                        adapter_registry.as_ref(),
                    ),
                ).await {
                    Some(Ok(prepared)) => prepared,
                    Some(Err(error)) => {
                        handle.reject_runtime_candidate(snapshot.generation, error.to_string())?;
                        continue;
                    }
                    None => return Ok(()),
                };
                let (nodes, subscriptions) = declarative_control_resources(&snapshot.config)?;
                let mut dispatcher = control.lock().await;
                let previous_subscriptions = dispatcher.service().snapshot().subscriptions;
                let handle_for_commit = handle.clone();
                let protection = &protection;
                let candidate_policy = Arc::clone(&snapshot.config);
                let outcome = data_plane.commit_static_snapshot_with_subscription_visibility(prepared, move || {
                    let committed = handle_for_commit
                        .commit_runtime_candidate(snapshot.generation, || {
                            dispatcher
                                .service_mut()
                                .reconcile_declarative_resources(
                                    snapshot.generation,
                                    nodes,
                                    subscriptions,
                                )
                                .map_err(|_| pathchord_ingress::ReloadError::ControlCommit)
                        })
                        .map_err(|_| pathchord_ingress::DataPlaneError::ControlCommitRejected)?;
                    if committed {
                        protection.configure(&candidate_policy);
                        let current = dispatcher.service().snapshot().subscriptions;
                        let mut visibility: BTreeMap<String, (bool, bool)> = previous_subscriptions.keys()
                            .map(|id| (id.as_str().to_owned(), (false, true)))
                            .collect();
                        for (id, state) in current {
                            let changed = previous_subscriptions.get(&id).is_none_or(|previous| previous.spec != state.spec);
                            visibility.insert(id.as_str().to_owned(), (state.spec.enabled, changed));
                        }
                        Ok(visibility)
                    } else {
                        Err(pathchord_ingress::DataPlaneError::ControlCommitRejected)
                    }
                }).await;
                let outcome = match outcome {
                    Ok(outcome) => outcome,
                    Err(pathchord_ingress::DataPlaneError::ControlCommitRejected) => continue,
                    Err(error) => {
                        let _ = handle.reject_runtime_candidate(snapshot.generation, error.to_string());
                        continue;
                    }
                };
                applied_generation = outcome.generation;
            }
        }
    }
}

fn declarative_control_resources(
    config: &PolicyConfig,
) -> Result<(Vec<NodeId>, Vec<ControlSubscriptionSpec>), ServiceError> {
    let nodes = config
        .transit_proxies
        .iter()
        .map(|proxy| NodeId::new(proxy.id.as_str()))
        .collect::<Result<Vec<_>, _>>()?;
    let subscriptions = config
        .subscriptions
        .iter()
        .map(|subscription| {
            Ok(ControlSubscriptionSpec {
                id: ControlSubscriptionId::new(subscription.id.as_str())?,
                source_type: subscription.source.source_type.as_str().to_owned(),
                display_name: subscription.id.resource_name().to_owned(),
                enabled: subscription.enabled,
                url: subscription.source.url.clone(),
                credentials_ref: subscription.source.credentials_ref.clone(),
                user_agent: subscription.source.user_agent.clone(),
                refresh: ControlSubscriptionRefreshSpec {
                    interval_seconds: subscription.refresh.interval_seconds,
                    timeout_seconds: subscription.refresh.timeout_seconds,
                    max_attempts: subscription.refresh.max_attempts,
                    backoff_seconds: subscription.refresh.backoff_seconds,
                },
                cache: subscription
                    .cache
                    .as_ref()
                    .map(|cache| ControlSubscriptionCacheSpec {
                        path: cache.path.clone(),
                        max_age_seconds: cache.max_age_seconds,
                    }),
            })
        })
        .collect::<Result<Vec<_>, pathchord_ingress::ControlError>>()?;
    Ok((nodes, subscriptions))
}

async fn publish_dynamic_nodes(
    data_plane: &IngressDataPlane,
    manager: &mut SubscriptionManager,
    ids: BTreeSet<pathchord_policy::TransitProxyId>,
    control: &IngressControlService,
) -> BTreeMap<pathchord_policy::TransitProxyId, pathchord_transit::NodeDiagnostic> {
    let mut diagnostics = BTreeMap::new();
    for id in ids {
        let snapshot = manager.snapshot();
        let Some(node) = snapshot.nodes.get(&id) else {
            continue;
        };
        let admin = NodeId::new(id.as_str())
            .ok()
            .and_then(|id| control.node_admin(&id))
            .cloned()
            .unwrap_or_default();
        let mut status = TransitProxyRuntimeStatus {
            state: match node.state {
                DynamicNodeState::Active => RuntimeNodeState::Ready,
                DynamicNodeState::Pending => RuntimeNodeState::Down,
                DynamicNodeState::Draining => RuntimeNodeState::Draining,
                DynamicNodeState::Unavailable(_) => RuntimeNodeState::Down,
            },
            capabilities: BTreeSet::new(),
            labels: admin.labels,
            tags: admin.tags,
            selection_score: 1,
            quota_remaining: node
                .usage
                .as_ref()
                .and_then(|usage| usage.remaining_bytes()),
            traffic_multiplier_basis_points: node
                .usage
                .as_ref()
                .and_then(|usage| usage.traffic_multiplier_basis_points),
        };
        if let Some(admission) = snapshot.validated_admission(&node.config.id) {
            let adapter = admission.adapter();
            status.capabilities = adapter_capabilities(adapter.as_ref(), &node.config.options);
            let outcome = data_plane
                .register_verified_dynamic_transit_adapter(node.config.clone(), admission, status)
                .await;
            if outcome == DynamicTransitRegistration::Registered {
                continue;
            }
            manager.reject_admitted_adapter(&id);
            diagnostics.insert(
                id,
                pathchord_transit::NodeDiagnostic {
                    code: pathchord_transit::NodeUnavailableReason::AdapterUnavailable,
                    fields: Vec::new(),
                    message: "node adapter could not be installed".into(),
                },
            );
            continue;
        }
        status.state = match node.state {
            DynamicNodeState::Draining => RuntimeNodeState::Draining,
            _ => RuntimeNodeState::Down,
        };
        status.capabilities.clear();
        data_plane
            .publish_dynamic_transit_status(node.config.clone(), status)
            .await;
    }
    diagnostics
}

type NodeSourceIdentity = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

struct ProbeObservationFence {
    control_generation: u64,
    dynamic_generation: u64,
    policy_generation: u64,
    sources: BTreeMap<NodeId, NodeSourceIdentity>,
}

fn node_source_identities(
    observations: &pathchord_ingress::ObservationSnapshot,
) -> BTreeMap<NodeId, NodeSourceIdentity> {
    observations
        .node_metadata
        .iter()
        .map(|(id, metadata)| {
            (
                id.clone(),
                (
                    metadata.namespace.clone(),
                    metadata.protocol.clone(),
                    metadata.endpoint.clone(),
                    metadata.source_subscription.clone(),
                ),
            )
        })
        .collect()
}

fn configured_node_identity(node: &pathchord_policy::TransitProxyConfig) -> NodeSourceIdentity {
    (
        Some(node.id.namespace().to_owned()),
        Some(node.protocol.clone()),
        Some(format!("{}:{}", node.endpoint.host, node.endpoint.port)),
        node.source
            .as_ref()
            .map(|source| source.subscription.clone()),
    )
}

fn empty_node_observation() -> NodeObservation {
    NodeObservation {
        state: NodeHealthState::Unknown,
        rtt_ms: None,
        jitter_ms: None,
        loss_ppm: None,
        throughput_bps: None,
        effective_capacity_bps: None,
        diagnostic: None,
        usage: None,
    }
}

async fn probe_observation_fence(
    control: &Arc<tokio::sync::Mutex<LocalControlDispatcher>>,
    data_plane: &IngressDataPlane,
    dynamic: &tokio::sync::RwLock<DynamicTransitSnapshot>,
) -> ProbeObservationFence {
    // Publication and reload already acquire control before dynamic. Never
    // retain a data-plane lock while waiting for either of these locks.
    let dispatcher = control.lock().await;
    ProbeObservationFence {
        control_generation: dispatcher.service().snapshot().generation,
        dynamic_generation: dynamic.read().await.generation,
        policy_generation: data_plane.policy_generation(),
        sources: node_source_identities(&dispatcher.service().observation_snapshot()),
    }
}

async fn apply_probe_observations(
    control: &Arc<tokio::sync::Mutex<LocalControlDispatcher>>,
    data_plane: &IngressDataPlane,
    dynamic: &tokio::sync::RwLock<DynamicTransitSnapshot>,
    fence: ProbeObservationFence,
    probes: BTreeMap<pathchord_policy::TransitProxyId, pathchord_ingress::TransitProbeObservation>,
) -> Result<(), ServiceError> {
    let mut dispatcher = control.lock().await;
    let snapshot = dispatcher.service().snapshot();
    if snapshot.generation != fence.control_generation
        || dynamic.read().await.generation != fence.dynamic_generation
        || data_plane.policy_generation() != fence.policy_generation
    {
        return Ok(());
    }
    let observations = dispatcher.service().observation_snapshot();
    let current_sources = node_source_identities(&observations);
    let existing = observations.nodes;
    for (id, probe) in probes {
        let Ok(node_id) = NodeId::new(id.as_str()) else {
            continue;
        };
        if !snapshot.nodes.contains_key(&node_id)
            || !fence.sources.contains_key(&node_id)
            || fence.sources.get(&node_id) != current_sources.get(&node_id)
        {
            continue;
        }
        let mut observation = existing
            .get(&node_id)
            .cloned()
            .unwrap_or_else(empty_node_observation);
        observation.state = if observation.diagnostic.is_some() {
            NodeHealthState::Down
        } else {
            match probe.state {
                TransitProbeState::Up => NodeHealthState::Up,
                TransitProbeState::Degraded => NodeHealthState::Degraded,
                TransitProbeState::Down => NodeHealthState::Down,
                TransitProbeState::Unknown => NodeHealthState::Unknown,
            }
        };
        observation.rtt_ms = probe
            .rtt_ms
            .map(|value| value.min(u64::from(u32::MAX)) as u32);
        observation.jitter_ms = probe
            .jitter_ms
            .map(|value| value.min(u64::from(u32::MAX)) as u32);
        observation.loss_ppm = probe.loss_ppm;
        observation.throughput_bps = probe.throughput_bps;
        observation.effective_capacity_bps = probe.effective_capacity_bps;
        dispatcher
            .service_mut()
            .set_node_observation(node_id, observation)
            .map_err(|error| ServiceError::Observation(error.to_string()))?;
    }
    Ok(())
}

async fn publish_probe_observations(
    control: &Arc<tokio::sync::Mutex<LocalControlDispatcher>>,
    data_plane: &IngressDataPlane,
    dynamic: &tokio::sync::RwLock<DynamicTransitSnapshot>,
) -> Result<(), ServiceError> {
    let fence = probe_observation_fence(control, data_plane, dynamic).await;
    let probes = data_plane.transit_observations().await;
    apply_probe_observations(control, data_plane, dynamic, fence, probes).await
}

#[allow(clippy::too_many_arguments)]
async fn sync_control_nodes(
    control: &Arc<tokio::sync::Mutex<LocalControlDispatcher>>,
    policy: &PolicyConfig,
    snapshot: &DynamicTransitSnapshot,
    adapter_diagnostics: &BTreeMap<
        pathchord_policy::TransitProxyId,
        pathchord_transit::NodeDiagnostic,
    >,
    subscriptions: &[pathchord_policy::SubscriptionConfig],
    expected_generation: u64,
) -> Result<(), ServiceError> {
    let mut dispatcher = control.lock().await;
    let control_snapshot = dispatcher.service().snapshot();
    if control_snapshot.generation != expected_generation {
        return Ok(());
    }
    let previous = dispatcher.service().observation_snapshot();
    let previous_sources = node_source_identities(&previous);
    let observations = dispatcher.service().observation_handle();
    for node in &policy.transit_proxies {
        let id = NodeId::new(node.id.as_str())?;
        if !control_snapshot.nodes.contains_key(&id) {
            continue;
        }
        if previous.nodes.contains_key(&id)
            && previous_sources.get(&id) != Some(&configured_node_identity(node))
        {
            dispatcher
                .service_mut()
                .set_node_observation(id.clone(), empty_node_observation())?;
        }
        observations.set_node_metadata(
            id,
            Some(node.id.namespace().to_owned()),
            Some(node.protocol.clone()),
            Some(format!("{}:{}", node.endpoint.host, node.endpoint.port)),
            node.source
                .as_ref()
                .map(|source| source.subscription.clone()),
            node.labels.clone(),
        )?;
    }
    for node in snapshot.nodes.values() {
        // The worker's last snapshot can outlive deletion or replacement
        // of its source. Check and register under the same control lock.
        let source = ControlSubscriptionId::new(node.source_subscription.as_str())?;
        let expected = subscriptions
            .iter()
            .find(|config| config.id == node.source_subscription);
        let current = control_snapshot
            .subscriptions
            .get(&source)
            .and_then(|state| state.spec.runtime_config().ok());
        if expected.is_none() || current.as_ref() != expected {
            continue;
        }
        let id = NodeId::new(node.config.id.as_str())?;
        if node.state == DynamicNodeState::Draining && !control_snapshot.nodes.contains_key(&id) {
            continue;
        }
        dispatcher.service_mut().add_node(id.clone())?;
        let same_source =
            previous_sources.get(&id) == Some(&configured_node_identity(&node.config));
        let mut observation = previous
            .nodes
            .get(&id)
            .filter(|_| same_source)
            .cloned()
            .unwrap_or_else(empty_node_observation);
        let had_diagnostic = observation.diagnostic.is_some();
        observation.diagnostic = adapter_diagnostics
            .get(&node.config.id)
            .cloned()
            .or_else(|| node.diagnostic.clone());
        observation.usage = node.usage.clone();
        observation.state = if observation.diagnostic.is_some() {
            NodeHealthState::Down
        } else {
            match node.state {
                DynamicNodeState::Active if had_diagnostic => NodeHealthState::Unknown,
                DynamicNodeState::Active => observation.state,
                DynamicNodeState::Pending => NodeHealthState::Unknown,
                DynamicNodeState::Draining => NodeHealthState::Degraded,
                DynamicNodeState::Unavailable(_) => NodeHealthState::Down,
            }
        };
        observations.set_node_metadata(
            id.clone(),
            Some(node.config.id.namespace().to_owned()),
            Some(node.config.protocol.clone()),
            Some(format!(
                "{}:{}",
                node.config.endpoint.host, node.config.endpoint.port
            )),
            node.config
                .source
                .as_ref()
                .map(|source| source.subscription.clone()),
            node.config.labels.clone(),
        )?;
        dispatcher
            .service_mut()
            .set_node_observation(id, observation)?;
    }
    Ok(())
}

fn adapter_capabilities(
    adapter: &dyn pathchord_transit::TransitAdapter,
    options: &pathchord_policy::TransitOptions,
) -> BTreeSet<FlowProtocol> {
    let mut capabilities = BTreeSet::new();
    if adapter.supports_tcp() {
        capabilities.insert(FlowProtocol::Tcp);
    }
    if adapter.supports_udp() && options.udp != Some(false) {
        capabilities.insert(FlowProtocol::Udp);
    }
    capabilities
}

fn listener_descriptor(listener: ListenerConfig) -> Result<ListenerDescriptor, ServiceError> {
    let kind = match listener.kind {
        PolicyListenerKind::Http => ListenerKind::Http,
        PolicyListenerKind::Socks5 => ListenerKind::Socks5,
        PolicyListenerKind::Mixed => ListenerKind::Mixed,
        PolicyListenerKind::Tproxy => ListenerKind::Tproxy,
        PolicyListenerKind::Redirect => ListenerKind::Redirect,
        PolicyListenerKind::Tun => ListenerKind::Tun,
    };
    let bind = listener
        .bind
        .as_ref()
        .map(|bind_endpoint| {
            parse_bind(&bind_endpoint.host, bind_endpoint.port).ok_or_else(|| {
                ServiceError::InvalidListenerBind {
                    listener_id: listener.id.as_str().to_owned(),
                    bind: format!("{}:{}", bind_endpoint.host, bind_endpoint.port),
                }
            })
        })
        .transpose()?;
    let mut allowed_sources = listener.allowed_sources;
    if let Some(bind) = bind
        && allowed_sources.is_empty()
        && bind.ip().is_loopback()
    {
        let prefix = if bind.is_ipv4() { 32 } else { 128 };
        allowed_sources.push(format!("{}/{}", bind.ip(), prefix));
    }
    Ok(ListenerDescriptor {
        id: listener.id,
        kind,
        bind,
        interface: listener.interface,
        address: listener.address,
        mtu: listener.mtu,
        flow_tags: listener.flow_tags,
        process_metadata: listener.process_metadata,
        allowed_sources,
        authentication_required: matches!(listener.authentication, AuthenticationMode::Required),
    })
}

fn parse_bind(host: &str, port: u16) -> Option<std::net::SocketAddr> {
    let value = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    value.parse().ok()
}

fn load_identity(
    path: &std::path::Path,
) -> Result<pathchord_ingress::IngressPathIdentity, ServiceError> {
    use pathchord_config::PathIdentityFile;

    let identity = pathchord_config::read_path_identity(path).map_err(|error| match error {
        pathchord_config::PrivateFileError::Invalid
        | pathchord_config::PrivateFileError::TooLarge
        | pathchord_config::PrivateFileError::InvalidUtf8 => ServiceError::InvalidIdentity,
        pathchord_config::PrivateFileError::InsecurePermissions => {
            ServiceError::InsecureIdentityPermissions
        }
        pathchord_config::PrivateFileError::Io(err) => ServiceError::IdentityIo(err),
    })?;
    match identity {
        PathIdentityFile::Noise(key) => Ok(pathchord_ingress::IngressPathIdentity::Noise(
            StaticKeypair::from_private(*key),
        )),
        PathIdentityFile::Tls(pem) => pathchord_path::PathTlsCredentials::from_pem(&pem)
            .map(pathchord_ingress::IngressPathIdentity::Tls)
            .map_err(|_| ServiceError::InvalidIdentity),
    }
}

fn load_web_token(path: &std::path::Path) -> Result<WebBearerToken, ServiceError> {
    pathchord_config::read_web_token(path)
        .map(|token| WebBearerToken::new(token.as_str()))
        .map_err(|error| match error {
            pathchord_config::PrivateFileError::Invalid
            | pathchord_config::PrivateFileError::TooLarge
            | pathchord_config::PrivateFileError::InvalidUtf8 => ServiceError::InvalidWebToken,
            pathchord_config::PrivateFileError::InsecurePermissions => {
                ServiceError::InsecureWebTokenPermissions
            }
            pathchord_config::PrivateFileError::Io(err) => ServiceError::IdentityIo(err),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;
    #[tokio::test]
    async fn shutdown_cancels_inflight_subscription_backend_work() {
        struct DropFlag(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let owner = DropFlag(Arc::clone(&dropped));
        let (started, ready) = tokio::sync::oneshot::channel();
        let (cancel, shutdown) = tokio::sync::watch::channel(false);
        let work = async move {
            let _owner = owner;
            let _ = started.send(());
            std::future::pending::<()>().await;
        };
        let task = tokio::spawn(cancellable_ingress_work(shutdown, work));
        ready.await.unwrap();
        cancel.send(true).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap()
                .is_none()
        );
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn declared_subscriptions_keep_qualified_ids_and_canonical_display_names_in_control() {
        let configs: Vec<_> = ["tenant-a", "tenant-b"]
            .into_iter()
            .map(|namespace| pathchord_policy::SubscriptionConfig {
                id: pathchord_policy::SubscriptionId::in_namespace(namespace, "provider"),
                enabled: true,
                source: pathchord_policy::SubscriptionSource {
                    source_type: pathchord_policy::SubscriptionSourceType::Clash,
                    url: format!("https://example.test/{namespace}"),
                    credentials_ref: Some(format!("{namespace}-secret")),
                    user_agent: None,
                },
                refresh: Default::default(),
                cache: None,
            })
            .collect();
        let config = PolicyConfig {
            subscriptions: configs.clone(),
            ..Default::default()
        };
        let (_, specs) = declarative_control_resources(&config).unwrap();
        assert_ne!(specs[0].id, specs[1].id);
        for (spec, expected) in specs.iter().zip(&configs) {
            assert_eq!(spec.display_name, "provider");
            assert_eq!(spec.runtime_config().unwrap(), *expected);
        }
    }

    #[test]
    fn maps_policy_listener_bind_and_kind() {
        for (policy_kind, kind) in [
            (PolicyListenerKind::Http, ListenerKind::Http),
            (PolicyListenerKind::Socks5, ListenerKind::Socks5),
            (PolicyListenerKind::Mixed, ListenerKind::Mixed),
        ] {
            let listener = ListenerConfig {
                id: pathchord_policy::ListenerId::new("local-http"),
                kind: policy_kind,
                platform: "any".to_owned(),
                bind: Some(pathchord_policy::Endpoint {
                    host: "127.0.0.1".into(),
                    port: 8080,
                }),
                allowed_sources: Vec::new(),
                authentication: AuthenticationMode::Required,
                backend: Default::default(),
                credentials_ref: Some("listener-users".to_owned()),
                flow_tags: std::collections::BTreeSet::new(),
                process_metadata: pathchord_policy::ProcessMetadataRequest::default(),
                mark: None,
                route_table: None,
                protocols: std::collections::BTreeSet::from([pathchord_policy::FlowProtocol::Tcp]),
                interface: None,
                address: None,
                mtu: None,
                bypass: Vec::new(),
                proxy_ref: None,
            };
            let descriptor = listener_descriptor(listener).expect("descriptor");
            assert_eq!(descriptor.kind, kind);
            assert_eq!(descriptor.bind.expect("bind").port(), 8080);
            assert_eq!(descriptor.allowed_sources, vec!["127.0.0.1/32"]);
            assert!(descriptor.authentication_required);
        }
    }
}

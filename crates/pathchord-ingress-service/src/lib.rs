//! Ingress service startup and supervision.

use std::collections::{BTreeMap, BTreeSet};

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
use async_trait::async_trait;
#[cfg(any(test, feature = "standalone"))]
use base64::Engine as _;
use pathchord_config::ConfigurationSource;
#[cfg(feature = "standalone")]
use pathchord_config::RoleLayout;
use pathchord_control::wait_for_shutdown;
use pathchord_ingress::RuntimeError;
use pathchord_ingress::TunDeviceConfig;
#[cfg(not(windows))]
use pathchord_ingress::UnsupportedPlatformProxyAdapter;
#[cfg(windows)]
use pathchord_ingress::WindowsSystemProxyAdapter;
#[cfg(feature = "standalone")]
use pathchord_ingress::{ConfigHotReloader, WebBearerToken, WebGateway, WebGatewayConfig};
use pathchord_ingress::{
    ConfigReloadHandle, DEFAULT_MAX_CONCURRENT_CONTROL_REQUESTS, DnsAdapters, DnsRuntime,
    EndpointStateObservation, IngressControlService, IngressControlStore, IngressDataPlane,
    IngressDataPlaneConfig, IngressPlatformConfig, IngressPlatformFactories,
    IngressPlatformRuntime, ListenerCredentialError, ListenerCredentialVerifier,
    ListenerCredentialVerifierFactory, ListenerDescriptor, ListenerKind, LocalControlDispatcher,
    LocalControlServer, LocalDnsAdapter, MAX_NODE_COUNT, NodeHealthState, NodeId, NodeObservation,
    PathObservation, PlatformProxyAdapter, RejectListenerCredentials, SessionObservation,
    StaticListenerCredentialVerifier, StreamObservation, SubscriptionId as ControlSubscriptionId,
    SystemProxyPlatform, TcpFlowOpener, TransitProbeState, UdpFlowOpener, adapter_capabilities,
};
#[cfg(test)]
use pathchord_ingress::{TargetAddress, TargetHost};
use pathchord_path::diagnostics::{DiagnosticLevel, DiagnosticRole, log_service_event};
#[cfg(test)]
use pathchord_policy::FallbackAction;
use pathchord_policy::FlowProtocol;
use pathchord_policy::{
    AuthenticationMode, Generation, ListenerConfig, ListenerKind as PolicyListenerKind,
    PolicyConfig, RuntimeNodeState, SubscriptionSourceType, TransitProxyRuntimeStatus,
};
use pathchord_transit::TransitCredentialProvider;
use pathchord_transit::{
    AdapterRegistry, DynamicNodeState, DynamicTransitSnapshot, FileTransitCredentialProvider,
    HttpSubscriptionFetcher, RefreshOutcome, SubscriptionCredentialProvider, SubscriptionManager,
};
use thiserror::Error;
use tokio::sync::oneshot;
mod activation;
mod android_profile;
#[cfg(all(feature = "standalone", any(windows, target_os = "linux")))]
mod desktop_capture;
#[cfg(feature = "standalone")]
mod desktop_network;
#[cfg(feature = "standalone")]
mod desktop_subscriptions;
#[cfg(all(feature = "standalone", windows))]
pub use desktop_capture::windows::helper as desktop_tun_helper;
#[cfg(feature = "standalone")]
pub use desktop_subscriptions::desktop_subscription_cache;
#[cfg(feature = "standalone")]
mod web_rules;
pub use android_profile::AndroidProfile;
mod management;
pub use management::{EmbeddedManagement, EmbeddedReceiver, embedded_management};
mod endpoint_protection;
use endpoint_protection::EndpointProtection;
#[cfg(test)]
mod node_observation_tests;

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error(
        "embedded Ingress requires absolute host paths, a DNS policy, one TCP/UDP TUN and no host overrides"
    )]
    InvalidEmbeddedProfile,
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
    #[cfg(feature = "standalone")]
    #[error("Web bearer token file is invalid")]
    InvalidWebToken,
    #[cfg(feature = "standalone")]
    #[error("Web bearer token file permissions must deny group and other access")]
    InsecureWebTokenPermissions,
    #[error("identity file I/O failed: {0}")]
    IdentityIo(#[from] std::io::Error),
    #[error("diagnostic logging failed: {0}")]
    DiagnosticLogging(std::io::Error),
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
    #[cfg(feature = "standalone")]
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
            Self::InvalidIdentity => "invalid_identity",
            Self::ConfigurationLoad { .. } | Self::SharedConfiguration(_) | Self::Config(_) => {
                "configuration_failed"
            }
            Self::LocalServer(_) => "management_failed",
            #[cfg(feature = "standalone")]
            Self::WebGateway(_) => "management_failed",
            _ => "service_failed",
        }
    }
}

enum Host {
    #[cfg(feature = "standalone")]
    Daemon {
        layout: RoleLayout,
        socket: Option<PathBuf>,
        identity: Option<PathBuf>,
    },
    Embedded {
        private_dir: PathBuf,
        factories: IngressPlatformFactories,
    },
}

#[cfg(feature = "standalone")]
/// Run with the standalone daemon's preselected configuration and shutdown source.
pub async fn run_daemon(
    source: ConfigurationSource,
    layout: RoleLayout,
    socket: Option<PathBuf>,
    identity: Option<PathBuf>,
    ready: impl FnOnce(),
    stop: impl Future<Output = std::io::Result<()>>,
) -> Result<(), ServiceError> {
    let links = desktop_network::Links::start()
        .map_err(|_| ServiceError::Observation("invalid desktop network selection".into()))?;
    let daemon = Box::pin(run(
        source,
        Host::Daemon {
            layout,
            socket,
            identity,
        },
        None,
        ready,
        stop,
    ));
    if let Some(links) = links {
        tokio::select! {result=daemon=>result,()=links.watch()=>Err(ServiceError::Observation("network watcher stopped".into()))}
    } else {
        daemon.await
    }
}

fn embedded_tun(config: &PolicyConfig) -> Result<TunDeviceConfig, ServiceError> {
    let [listener] = config.listeners.as_slice() else {
        return Err(ServiceError::InvalidEmbeddedProfile);
    };
    if listener.kind != PolicyListenerKind::Tun
        || !matches!(listener.platform.as_str(), "any" | "android")
        || !listener.protocols.contains(&FlowProtocol::Tcp)
        || !listener.protocols.contains(&FlowProtocol::Udp)
        || config.dns_policy.is_none()
        || config.ingress_service.as_ref().is_some_and(|service| {
            service.web.is_some()
                || service.control_socket.is_some()
                || service.identity.is_some()
                || service.data_dir.is_some()
                || service.credentials_dir.is_some()
        })
    {
        return Err(ServiceError::InvalidEmbeddedProfile);
    }
    TunDeviceConfig::parse(
        listener
            .interface
            .clone()
            .ok_or(ServiceError::InvalidEmbeddedProfile)?,
        listener
            .address
            .as_deref()
            .ok_or(ServiceError::InvalidEmbeddedProfile)?,
        u16::try_from(listener.mtu.unwrap_or(1500))
            .map_err(|_| ServiceError::InvalidEmbeddedProfile)?,
    )
    .map_err(|_| ServiceError::InvalidEmbeddedProfile)
}

#[cfg(feature = "standalone")]
/// Validate the exact graph used for the VPN plan before asking the OS for a descriptor.
/// Startup repeats validation against the active snapshot before opening any network backend.
pub async fn preflight_embedded(config: PathBuf) -> Result<TunDeviceConfig, ServiceError> {
    if !config.is_absolute() {
        return Err(ServiceError::InvalidEmbeddedProfile);
    }
    let reloader = ConfigHotReloader::bind(config, 1).await?;
    embedded_tun(&reloader.handle().snapshot()?.config)
}

#[cfg(feature = "standalone")]
/// Host an in-process VPN without account discovery, external control transports or signals.
/// Closing the stop channel also requests shutdown. Await completion before reusing storage.
pub async fn run_embedded(
    config: PathBuf,
    private_dir: PathBuf,
    factories: IngressPlatformFactories,
    ready: oneshot::Sender<()>,
    stop: oneshot::Receiver<()>,
) -> Result<(), ServiceError> {
    run_host(config, private_dir, factories, ready, stop, None).await
}

/// Run an immutable, in-memory Android profile. The private management receiver
/// is owned by this invocation and cannot outlive the VPN generation.
pub async fn run_embedded_managed(
    config: PathBuf,
    private_dir: PathBuf,
    factories: IngressPlatformFactories,
    ready: oneshot::Sender<()>,
    stop: oneshot::Receiver<()>,
    control: EmbeddedReceiver,
    profile: AndroidProfile,
) -> Result<(), ServiceError> {
    run_host(
        config,
        private_dir,
        factories,
        ready,
        stop,
        Some((control, profile)),
    )
    .await
}

async fn run_host(
    config: PathBuf,
    private_dir: PathBuf,
    factories: IngressPlatformFactories,
    ready: oneshot::Sender<()>,
    mut stop: oneshot::Receiver<()>,
    managed: Option<(EmbeddedReceiver, AndroidProfile)>,
) -> Result<(), ServiceError> {
    if !config.is_absolute() || !private_dir.is_absolute() {
        return Err(ServiceError::InvalidEmbeddedProfile);
    }
    let config = if managed.is_some() {
        let root = config
            .parent()
            .ok_or(ServiceError::InvalidEmbeddedProfile)?;
        tokio::fs::create_dir_all(root).await?;
        root.to_owned()
    } else {
        config
    };
    let source = tokio::select! {
        biased;
        _ = &mut stop => return Ok(()),
        source = ConfigurationSource::bind(config) => source?,
    };
    Box::pin(run(
        source,
        Host::Embedded {
            private_dir,
            factories,
        },
        managed,
        move || {
            let _ = ready.send(());
        },
        async move {
            let _ = stop.await;
            Ok(())
        },
    ))
    .await
}

/// Only a declaration positively identified in the user's selected source
/// may retain the legacy local enrollment behavior. A generated file stays
/// generated even after localization. Compare the complete Egress list again
/// before using paths from a second discovery snapshot.
async fn generated_egresses(
    source: &ConfigurationSource,
    expected: &[pathchord_policy::EgressConfig],
    managed: &[String],
) -> Result<BTreeSet<String>, ServiceError> {
    if expected.is_empty() {
        return Ok(BTreeSet::new());
    }
    let loaded = source.load().await?;
    let current = pathchord_policy::KubeConfig::from_documents(
        loaded.documents.iter().chain(managed).map(String::as_str),
    )?
    .into_policy_config()?;
    if current.egresses != expected {
        return Err(pathchord_config::ConfigurationError::Transaction(
            "Egress declarations changed while checking provenance",
        )
        .into());
    }
    let mut generated = BTreeSet::new();
    let root = source.base_directory().join("synced");
    let generated_files = loaded
        .files
        .iter()
        .zip(&loaded.documents)
        .filter(|(file, _)| file.starts_with(&root))
        .map(|(_, text)| text);
    for text in generated_files.chain(managed) {
        for resource in pathchord_policy::resource_objects(text)? {
            if resource.get("kind").and_then(|v| v.as_str()) != Some("Egress") {
                continue;
            }
            let metadata = resource
                .get("metadata")
                .ok_or(ServiceError::InvalidIdentity)?;
            let ns = metadata
                .get("namespace")
                .and_then(|v| v.as_str())
                .unwrap_or("default");
            let name = metadata
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or(ServiceError::InvalidIdentity)?;
            generated.insert(
                pathchord_policy::EgressId::in_namespace(ns, name)
                    .as_str()
                    .to_owned(),
            );
        }
    }
    Ok(generated)
}

async fn run(
    source: ConfigurationSource,
    host: Host,
    managed: Option<(EmbeddedReceiver, AndroidProfile)>,
    ready: impl FnOnce(),
    stop: impl Future<Output = std::io::Result<()>>,
) -> Result<(), ServiceError> {
    #[cfg(feature = "standalone")]
    let mut reloader = None;
    let embedded = managed.is_some();
    let workspace = activation::workspace(&source, &host, embedded).await?;
    let (reload_handle, mut management, embedded_identity, sync_profile) = match managed {
        Some((receiver, profile)) => {
            let handle = profile.with_managed(activation::managed(&workspace)?)?;
            handle.enable_runtime_commit()?;
            (handle, Some(receiver), profile.identity, Some(profile.yaml))
        }
        #[cfg(not(feature = "standalone"))]
        None => return Err(ServiceError::InvalidEmbeddedProfile),
        #[cfg(feature = "standalone")]
        None => {
            let storage = workspace.clone();
            let watcher =
                ConfigHotReloader::bind_with_managed(source.path().to_owned(), 1, move || {
                    activation::managed(&storage)
                })
                .await
                .map_err(|error| ServiceError::ConfigurationLoad {
                    path: source.path().to_owned(),
                    source: error,
                })?;
            let handle = watcher.handle();
            handle.enable_runtime_commit()?;
            reloader = Some(watcher);
            (handle, None, None, None)
        }
    };
    let activation_source = ConfigurationSource::bind(source.path().to_owned()).await?;
    let sync_profile = sync_profile.map(Arc::new);
    let activation_source = if let Some(profile) = &sync_profile {
        activation_source.embedded_profile(profile.clone())?
    } else {
        activation_source
    };
    let initial_snapshot = reload_handle.snapshot()?;
    let policy_config = (*initial_snapshot.config).clone();
    let policy =
        pathchord_policy::ValidatedPolicySnapshot::new(Generation::new(1), policy_config.clone())
            .map_err(pathchord_policy::ConfigError::from)?;
    let settings = policy_config.ingress_service.as_ref();
    let base = source.base_directory();
    let (socket, data_dir, credentials_dir, identity_path, factories) = match host {
        #[cfg(feature = "standalone")]
        Host::Daemon {
            layout,
            socket,
            identity,
        } => {
            let socket = socket.unwrap_or_else(|| {
                RoleLayout::resolve_path(
                    base,
                    settings.and_then(|spec| spec.control_socket.as_deref()),
                    &layout.socket,
                )
            });
            let (data_dir, credentials_dir) = layout.ingress_storage_paths(base, settings);
            let identity_path = identity.or_else(|| {
                settings
                    .and_then(|spec| spec.identity.as_ref())
                    .map(|path| base.join(path))
            });
            if let Some(path) = &identity_path {
                source.validate_private_path("identity", path)?;
            }
            let identity_path = match identity_path {
                Some(path) => Some(path),
                None if layout.identity.try_exists()? || !policy_config.egresses.is_empty() => {
                    Some(layout.identity)
                }
                None => None,
            };
            (Some(socket), data_dir, credentials_dir, identity_path, None)
        }
        Host::Embedded {
            private_dir,
            factories,
        } => {
            embedded_tun(&policy_config)?;
            source.validate_private_path("privateDir", &private_dir)?;
            let identity =
                (!policy_config.egresses.is_empty()).then(|| private_dir.join("identity.json"));
            (
                None::<PathBuf>,
                private_dir.join("state"),
                private_dir.join("credentials"),
                identity,
                Some(factories),
            )
        }
    };
    source.validate_private_path("dataDir", &data_dir)?;
    source.validate_private_path("credentialsDir", &credentials_dir)?;
    let identity = if management.is_some() {
        embedded_identity
    } else {
        identity_path.as_deref().map(load_identity).transpose()?
    };
    let ingress_id = settings
        .and_then(|spec| spec.ingress_id.clone())
        .unwrap_or_else(|| "local-ingress".to_owned());
    #[cfg(feature = "standalone")]
    let public_request = identity
        .as_ref()
        .map(|key| {
            let pin = key
                .fingerprint()
                .map_err(|_| ServiceError::InvalidIdentity)?;
            Ok::<_, ServiceError>(pathchord_policy::pairing::Document::Request {
                v: 1,
                ingress_id: ingress_id.clone(),
                public_key: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pin),
            })
        })
        .transpose()?;
    let platform = SystemProxyPlatform::current();
    let mut data_plane = IngressDataPlane::new_with_compiled(
        IngressDataPlaneConfig::new(ingress_id.clone(), identity, policy),
        (*initial_snapshot.compiled).clone(),
    )?;
    if let Some(routes) = management.as_mut().and_then(|m| m.1.take()) {
        data_plane.set_device_routing(routes);
    }
    std::fs::create_dir_all(&data_dir)?;
    if !policy_config.egresses.is_empty() {
        let generated = generated_egresses(
            &activation_source,
            &policy_config.egresses,
            &activation::managed(&workspace)?,
        )
        .await?;
        let trust_path = data_dir.join("egress-trust.sqlite");
        source.validate_private_path("egress trust", &trust_path)?;
        data_plane = data_plane.with_egress_trust(&trust_path, &generated)?;
    }
    let data_plane = Arc::new(data_plane);
    #[cfg(feature = "standalone")]
    let _desktop_cache_owner = if settings.and_then(|s| s.data_dir.as_deref())
        == Some(std::path::Path::new("../state"))
        && base.ends_with("config")
    {
        Some(desktop_subscriptions::lock(&data_dir)?)
    } else {
        None
    };
    let credentials = Arc::new(FileTransitCredentialProvider::new(&credentials_dir)?);
    let source_dir = base.to_owned();
    let adapter_registry = AdapterRegistry::native(
        Arc::clone(&credentials),
        pathchord_ingress::DEFAULT_PATH_CONNECT_TIMEOUT,
    )
    .with_source_dir(source_dir);
    let adapter_registry = Arc::new(adapter_registry);
    for proxy in &policy_config.transit_proxies {
        let adapter = adapter_registry.prepare_static(proxy).await?;
        let capabilities = adapter_capabilities(adapter.as_ref(), proxy);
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
    // The embedded profile can contain sensitive subscription URLs. Never
    // replicate its control snapshot to a plaintext on-disk database.
    let control_store = Arc::new(IngressControlStore::open(if management.is_some() {
        PathBuf::from(":memory:")
    } else {
        data_dir.join("ingress-control.db")
    })?);
    let cache_root = data_dir.join("subscriptions");
    let mut control_service = IngressControlService::open_with_cache_root(
        control_store,
        platform_proxy_adapter(&data_dir),
        cache_root.clone(),
    )?;
    control_service.set_reload_handle(reload_handle.clone());
    control_service.reconcile_policy_resources(1, &policy_config)?;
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
        .map(|subscription| subscription.runtime_config())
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
    let mut subscription_manager =
        SubscriptionManager::new(fetcher, cache_root, adapter_registry.available_protocols());
    subscription_manager.reconcile(&effective_subscriptions);
    for subscription in &effective_subscriptions {
        let id = ControlSubscriptionId::new(subscription.id.as_str())?;
        set_subscription_node_inventory(
            &mut subscription_manager,
            control_service.current_snapshot(),
            &id,
        );
        let receipt = control_snapshot.subscriptions[&id].cache_commit();
        let loaded = subscription_manager
            .load_cache_with_commit(subscription, receipt)
            .await;
        if matches!(
            loaded,
            Ok(pathchord_transit::CacheLoadOutcome::Loaded { .. })
        ) {
            let stale = stale_subscription_nodes(
                control_service.current_snapshot(),
                subscription_manager.snapshot(),
                |owner| owner == &id,
            );
            control_service.remove_nodes(stale)?;
        } else if let Some(code) = cache_rejection(&loaded) {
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
        let mut dns = DnsRuntime::new(dns_policy, adapters)?
            .with_diagnostics(data_plane.diagnostic_history());
        if let Some(hints) = data_plane.device_routing().and_then(|r| r.hints()) {
            dns = dns.with_hints(hints);
        }
        Some(Arc::new(dns))
    } else {
        None
    };
    // Give startup one bounded opportunity to establish a catch-all Path.
    // Maintenance continues after listeners start even if this node stalls.
    tokio::pin!(stop);
    tokio::select! {
        biased;
        signal = &mut stop => {
            data_plane.shutdown().await?;
            return signal.map_err(|error| ServiceError::ShutdownSignal(error.to_string()));
        }
        _ = tokio::time::timeout(Duration::from_secs(1), data_plane.bootstrap_paths()) => {}
    }
    let protection = EndpointProtection::new(&policy_config);
    protection.configure(&policy_config);
    protection.subscriptions(&effective_subscriptions);
    protection.adapters(subscription_manager.snapshot());
    let protected_endpoints = protection.endpoints.clone();
    let tcp_opener: Arc<dyn TcpFlowOpener> = data_plane.clone();
    let udp_opener: Arc<dyn UdpFlowOpener> = data_plane.clone();
    let platform_factories = factories.unwrap_or_else(|| IngressPlatformFactories {
        listener_credentials: Arc::new(FileListenerCredentialFactory {
            provider: Arc::clone(&credentials),
        }),
        ..IngressPlatformFactories::default()
    });
    #[cfg(all(feature = "standalone", any(windows, target_os = "linux")))]
    let platform_factories = if socket.is_some()
        && let Some(tun) = desktop_capture::prepare(&policy_config).await?
    {
        IngressPlatformFactories {
            tun,
            ..platform_factories
        }
    } else {
        platform_factories
    };
    let mut platform_config = IngressPlatformConfig::new(data_dir.join("platform"));
    platform_config.dns = dns_runtime.clone();
    #[cfg(target_os = "linux")]
    if data_plane.device_routing().is_none()
        && policy_config.listeners.iter().any(|l| l.kernel_routing)
    {
        platform_config.kernel_policy = Some(reload_handle.clone());
    }
    let mut runtime = IngressPlatformRuntime::bind_with_factories(
        platform_config,
        &policy_config.listeners,
        tcp_opener,
        udp_opener,
        protected_endpoints.clone(),
        platform_factories,
    )
    .await?;
    let traffic = management.as_ref().map(|_| runtime.monitor_tun());
    let startup_generation = control_service.current_snapshot().generation;
    let mut dispatcher = LocalControlDispatcher::with_service(platform, control_service);
    let sync_reload = reload_handle.clone();
    let sync_plane = Arc::downgrade(&data_plane);
    let sync_grants = sync_plane.clone();
    let sync_peers = sync_plane.clone();
    let mut sync_controller = pathchord_sync_client::control::Controller::new(
        pathchord_config::Role::Ingress,
        data_dir.join("sync"),
        source.path().to_owned(),
        move || {
            Some((
                sync_reload.snapshot().ok()?.generation,
                sync_plane
                    .upgrade()?
                    .egress_trust_generation()
                    .unwrap_or_default(),
            ))
        },
    )
    .with_peer_owner(ingress_id.clone(), move |generation, approved, _, _| {
        let plane = sync_peers.upgrade();
        async move {
            Some(
                plane?
                    .update_egress_trust(
                        generation,
                        pathchord_ingress::EgressTrustChange::Directory(&approved),
                    )
                    .await
                    .ok()?
                    .generation,
            )
        }
    })
    .with_grant_check(move |ns| {
        sync_grants.upgrade().is_some_and(|plane| {
            plane.egress_trust_generation().is_some() && !plane.has_source_grants(ns)
        })
    });
    if let Some(profile) = sync_profile {
        sync_controller = sync_controller.with_shared_profile(profile);
    } else {
        let provider = Arc::clone(&credentials);
        sync_controller = sync_controller
            .with_slot_directory(credentials_dir.clone())
            .with_private_provider(move |slot| provider.private_fields(slot));
    }
    dispatcher.set_sync_dispatcher(Arc::new(sync_controller.clone()));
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
    if let Some(seconds) = settings.and_then(|spec| spec.observation_stale_after_seconds) {
        dispatcher
            .service_mut()
            .set_observation_stale_after(seconds);
    }
    let observation_handle = dispatcher.service().observation_handle();
    let (runtime_events, mut event_receiver) = tokio::sync::mpsc::channel(256);
    runtime.set_listener_event_sender(runtime_events);
    let (server, control_dispatcher) = if let Some(socket) = socket {
        let server = LocalControlServer::bind(socket, dispatcher)?.with_diagnostics(|reason| {
            log_service_event(
                DiagnosticRole::Ingress,
                DiagnosticLevel::Warn,
                "control_request_failed",
                Some(reason),
            )
        });
        let control_dispatcher = server.shared_dispatcher();
        (Some(server), control_dispatcher)
    } else {
        (None, Arc::new(tokio::sync::Mutex::new(dispatcher)))
    };
    let node_control = Arc::clone(&control_dispatcher);
    sync_control_nodes(
        &control_dispatcher,
        &policy_config,
        subscription_manager.snapshot(),
        &initial_adapter_diagnostics,
        &effective_subscriptions,
        startup_generation,
    )
    .await?;
    #[cfg(feature = "standalone")]
    let web_gateway = {
        let web = settings.and_then(|spec| spec.web.as_ref());
        let token_path = web
            .and_then(|settings| settings.token_file.as_deref())
            .map(|path| base.join(path));
        if let Some(path) = &token_path {
            source.validate_private_path("web.tokenFile", path)?;
        }
        let web_bind = web.and_then(|settings| settings.bind);
        let web_origins = web.map_or_else(Default::default, |settings| {
            settings.allowed_origins.clone()
        });
        let web_protected = web
            .and_then(|settings| settings.protected_transport)
            .unwrap_or(false);
        let web_gateway = if let Some(bind) = web_bind {
            let bearer_token = token_path.as_deref().map(load_web_token).transpose()?;
            let mut gateway_config = WebGatewayConfig::default();
            if bearer_token.is_some() && management.is_none() {
                gateway_config.actor_capabilities.insert("sync:read".into());
                if web.is_some_and(|settings| settings.manage_sync) {
                    gateway_config.actor_capabilities.extend(
                        [
                            "sync:write",
                            "sync:trust",
                            "sync:admin",
                            "config:read",
                            "config:apply",
                            "enrollment:write",
                        ]
                        .map(String::from),
                    );
                }
                if web.is_some_and(|settings| settings.edit_rules) {
                    gateway_config
                        .actor_capabilities
                        .insert("rules:write".into());
                }
                let mut store = web_rules::RuleStore::new(source);
                if web.is_some_and(|settings| settings.edit_resources) {
                    gateway_config
                        .actor_capabilities
                        .insert("resources:write".into());
                    store.request = public_request;
                }
                gateway_config.rule_store = Some(Arc::new(store));
            }
            let gateway = WebGateway::bind(
                WebGatewayConfig {
                    bind,
                    bearer_token,
                    allowed_origins: web_origins,
                    protected_transport: web_protected,
                    ..gateway_config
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
        web_gateway
    };
    let (shutdown, _) = tokio::sync::watch::channel(false);
    let runtime_future = runtime.run_until_shutdown(wait_for_shutdown(shutdown.subscribe()));
    let observation_plane = Arc::clone(&data_plane);
    let observation_dynamic_snapshot = Arc::clone(&dynamic_snapshot);
    let observation_egresses: Vec<String> = policy_config
        .egresses
        .iter()
        .map(|egress| egress.id.as_str().to_owned())
        .collect();
    let observation_shutdown = shutdown.subscribe();
    let listener_plane = Arc::clone(&observation_plane);
    let listener_observations = observation_handle.clone();
    let listener_events_future = async move {
        let mut heartbeat = tokio::time::interval(Duration::from_secs(1));
        loop {
            let event = tokio::select! {
                event = event_receiver.recv() => match event {Some(event) => event, None => break},
                _ = heartbeat.tick() => {
                    listener_observations.listener_heartbeat().map_err(|error| ServiceError::Observation(error.to_string()))?;
                    continue;
                }
            };
            listener_plane.log_listener_event(&event);
            match listener_observations.apply_listener_event(event) {
                Ok(()) | Err(pathchord_ingress::ControlError::ResourceLimit { .. }) => {}
                Err(error) => return Err(ServiceError::Observation(error.to_string())),
            }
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
                    let mut suspension = observation_plane.suspension_totals().await;
                    let egress_runtime = observation_egresses.iter().map(|egress_id| {
                        let session = session_snapshots.iter().find(|entry| &entry.egress_id == egress_id);
                        let status = session.and_then(|entry| entry.session.egress_status.as_ref());
                        (
                            egress_id.clone(),
                            pathchord_ingress::EgressRuntimeObservation {
                                suspension: suspension.remove(egress_id).unwrap_or_default(),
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
                        let mut directional = entry.session.path_quality.iter()
                            .filter(|(id, _)| entry.session.path_states.get(id).is_some_and(|state| matches!(state, pathchord_core::PathState::Active | pathchord_core::PathState::Degraded)))
                            .map(|(_, path)| path).peekable();
                        let demand = if directional.peek().is_some() {
                            directional.try_fold((0_u64, 0_u64), |(up, down), path| path.sampled_throughput.then(|| (up.saturating_add(path.upstream_throughput_bps), down.saturating_add(path.downstream_throughput_bps))))
                        } else { None };
                        SessionObservation {
                            ingress_id: Some(ingress_id.clone()),
                            control_acked: Some(entry.session.control_acked),
                            control_retransmissions: Some(entry.session.control_retransmissions),
                            reconnect_attempts: Some(entry.reconnect_attempts),
                            session_id: entry.session.session_id,
                            egress_id: entry.egress_id.clone(),
                            state: entry.session.state,
                            suspension: entry.session.suspension,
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
                            usable_paths: entry.session.usable_paths,
                            eligible_transit_count: entry.eligible_transit_count,
                            active_transit_count: entry.active_transit_count,
                            traffic_policy_id: entry.traffic_policy_id.clone(),
                            traffic_policy_generation: entry.traffic_policy_id.as_ref().map(|_| entry.admission_generation),
                            demand_upstream_bps: demand.map(|(up, _)| up),
                            demand_downstream_bps: demand.map(|(_, down)| down),
                            replication_cap_bps: entry.replication_cap_bps,
                            replication_upstream_used_bps: entry.replication_cap_bps.map(|_| entry.session.local_replication_used_bps),
                            replication_downstream_used_bps: None,
                            endpoint_count: entry.endpoint_states.len(),
                            endpoint_states: entry
                                .endpoint_states
                                .iter()
                                .map(|state| EndpointStateObservation {
                                    failure_reason: state.failure_reason,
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
                                downstream_jitter_ms: quality.and_then(|path| path.downstream_jitter_ms),
                                upstream_reordering_events: quality.map(|path| path.upstream_reordering_events),
                                frame_sent: quality.map(|path| path.frame_sent),
                                frame_received: quality.map(|path| path.frame_received),
                                frame_lost: quality.map(|path| path.frame_lost),
                                frame_duplicate: quality.map(|path| path.frame_duplicate),
                                congestion_window_bytes: quality.and_then(|path| path.congestion_window_bytes),
                                upstream_effective_capacity_bps: quality.and_then(|path| path.upstream_effective_capacity_bps),
                                downstream_effective_capacity_bps: quality.and_then(|path| path.downstream_effective_capacity_bps),
                                establishment_ms: quality.and_then(|path| path.attribution.as_ref()?.establishment_ms),
                                path_id,
                                session_id: entry.session.session_id,
                                egress_id: Some(entry.egress_id.clone()),
                                endpoint_index: entry.path_endpoint.get(&path_id).copied(),
                                transit_proxy_id: entry.path_transit.get(&path_id).cloned(),
                                transit: quality.and_then(|quality| quality.attribution.clone()),
                                state: lifecycle.state,
                                ready_since_ms: lifecycle.ready_since_ms,
                                last_change_at_ms: Some(lifecycle.last_change_at_ms),
                                rtt_ms: quality.filter(|path| path.sampled_rtt).map(|path| path.rtt_ms),
                                jitter_ms: quality.filter(|path| path.sampled_rtt).map(|path| path.jitter_ms),
                                loss_ppm: quality.filter(|path| path.sampled_rtt).map(|path| path.loss_ppm),
                                throughput_bps: quality.filter(|path| path.sampled_throughput).map(|path| path.throughput_bps),
                                upstream_throughput_bps: quality.filter(|path| path.sampled_throughput).map(|path| path.upstream_throughput_bps),
                                downstream_throughput_bps: quality.filter(|path| path.sampled_throughput).map(|path| path.downstream_throughput_bps),
                                available_capacity_bps: quality.and_then(|path| path.upstream_effective_capacity_bps.max(path.downstream_effective_capacity_bps)),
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
                            let (target_kind, target_display) = if stream.target.hostname.is_empty() {
                                ("ip", stream.target.resolved_addresses.first().map(|ip| std::net::SocketAddr::new(*ip, stream.target.port).to_string()).unwrap_or_default())
                            } else {
                                ("hostname", format!("{}:{}", String::from_utf8_lossy(&stream.target.hostname), stream.target.port))
                            };
                            StreamObservation {
                                session_id,
                                stream_id: stream.stream_id,
                                state: stream.state,
                                target_display, target_kind, target_port: stream.target.port, admitted_generation: stream.admitted_generation,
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
    // A managed profile has a fixed resource graph and exactly one writer
    // for manual refresh requests. Reloadable hosts still poll for edits.
    let refresh_requested = tokio::sync::Notify::new();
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
    .run(
        shutdown.subscribe(),
        management.as_ref().map(|_| &refresh_requested),
    );
    let maintenance_future =
        run_data_plane_maintenance(Arc::clone(&data_plane), shutdown.subscribe());
    let probe_plane = Arc::clone(&data_plane);
    let probe_shutdown = shutdown.subscribe();
    let probe_future = async move {
        cancellable_ingress_work(probe_shutdown, probe_plane.run_node_probes()).await;
        Ok(())
    };
    let management_future = async {
        if let (Some(receiver), Some(traffic)) = (management, traffic) {
            cancellable_ingress_work(
                shutdown.subscribe(),
                receiver.run(
                    control_dispatcher.clone(),
                    data_plane.clone(),
                    traffic,
                    policy_config.node_probe.is_some(),
                    dynamic_snapshot.clone(),
                    &refresh_requested,
                ),
            )
            .await;
        }
        Ok::<(), ServiceError>(())
    };
    let activation_changes = sync_controller.activation_changes();
    let reload_future = async {
        let watcher = async {
            #[cfg(feature = "standalone")]
            if let Some(reloader) = reloader {
                reloader
                    .run_until_shutdown(wait_for_shutdown(shutdown.subscribe()))
                    .await?;
            }
            Ok::<(), ServiceError>(())
        };
        let watch_workspace = async {
            cancellable_ingress_work(
                shutdown.subscribe(),
                activation::monitor(
                    workspace,
                    activation_source,
                    embedded,
                    reload_handle.clone(),
                    activation_changes,
                ),
            )
            .await;
            Ok::<(), ServiceError>(())
        };
        let apply = apply_reloaded_policies(
            reload_handle.clone(),
            Arc::clone(&data_plane),
            control_dispatcher.clone(),
            Arc::clone(&adapter_registry),
            protection.clone(),
            shutdown.subscribe(),
        );
        tokio::try_join!(
            Box::pin(apply),
            Box::pin(watcher),
            Box::pin(watch_workspace)
        )?;
        Ok::<(), ServiceError>(())
    };
    let protection_future = protection.run(shutdown.subscribe());
    // Network and scheduled probe tasks must keep polling while a publisher waits
    // for its durable transaction. Dropping the JoinSet cancels all children.
    let mut network_tasks = tokio::task::JoinSet::new();
    network_tasks
        .spawn(async move { runtime_future.await.map(|_| ()).map_err(ServiceError::from) });
    if let Some(server) = server {
        let server_shutdown = shutdown.subscribe();
        network_tasks.spawn(async move {
            server
                .run_until_shutdown(
                    DEFAULT_MAX_CONCURRENT_CONTROL_REQUESTS,
                    wait_for_shutdown(server_shutdown),
                )
                .await
                .map_err(ServiceError::from)
        });
    }
    #[cfg(feature = "standalone")]
    if let Some(gateway) = web_gateway {
        let web_shutdown = shutdown.subscribe();
        network_tasks.spawn(async move {
            gateway
                .run_until_shutdown(wait_for_shutdown(web_shutdown))
                .await
                .map_err(ServiceError::from)
        });
    }
    network_tasks.spawn(probe_future);
    let network = async move {
        while let Some(result) = network_tasks.join_next().await {
            result??;
        }
        Ok::<(), ServiceError>(())
    };
    // Worker futures retain substantial protocol state. Keep that state off
    // the host thread stack, including in unoptimized Android debug builds.
    let poll_shutdown = shutdown.subscribe();
    let sync_poll = async {
        tokio::select! {
            _=wait_for_shutdown(poll_shutdown)=>{},
            _=sync_controller.run_polling(pathchord_transit::outbound::network_changes())=>{}
        }
        Ok(())
    };
    let mut combined = Box::pin(async {
        let _ = tokio::try_join!(
            Box::pin(network),
            Box::pin(maintenance_future),
            Box::pin(sync_poll),
            Box::pin(observation_future),
            async {
                Box::pin(protection_future).await;
                Ok(())
            },
            Box::pin(listener_events_future),
            Box::pin(subscription_future),
            Box::pin(management_future),
            Box::pin(reload_future),
        )?;
        Ok::<(), ServiceError>(())
    });
    // A stop requested during platform setup wins over readiness. Still drive
    // the supervisor until the already-started workers have all returned.
    let result = tokio::select! {
        biased;
        signal = &mut stop => {
            let _ = shutdown.send(true);
            let result = combined.await;
            signal.map_err(|error| ServiceError::ShutdownSignal(error.to_string())).and(result)
        }
        result = async {
            ready();
            (&mut combined).await
        } => result,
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

mod subscriptions;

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

fn set_subscription_node_inventory(
    manager: &mut SubscriptionManager,
    control: &pathchord_ingress::IngressControlSnapshot,
    source: &ControlSubscriptionId,
) {
    // The manager itself counts live and draining nodes. Reserve the other
    // sources' slots, but let this one replace its own unrestored inventory.
    manager.set_node_inventory(
        MAX_NODE_COUNT,
        control
            .nodes
            .iter()
            .filter(|(_, node)| node.subscription_owner.as_ref() != Some(source))
            .map(|(id, _)| pathchord_policy::TransitProxyId::new(id.as_str()))
            .collect(),
    );
}

fn stale_subscription_nodes(
    control: &pathchord_ingress::IngressControlSnapshot,
    dynamic: &DynamicTransitSnapshot,
    refreshed: impl Fn(&ControlSubscriptionId) -> bool,
) -> Vec<NodeId> {
    control
        .nodes
        .iter()
        .filter_map(|(id, node)| {
            let owner = node.subscription_owner.as_ref()?;
            // Failed or missing cache reads are not an authoritative empty
            // snapshot. Keep preferences until refresh succeeds or the source ends.
            let retired = !control
                .subscriptions
                .get(owner)
                .is_some_and(|state| state.spec.enabled);
            ((retired || refreshed(owner))
                && !dynamic
                    .nodes
                    .contains_key(&pathchord_policy::TransitProxyId::new(id.as_str())))
            .then(|| id.clone())
        })
        .collect()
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

// Unmanaged hosts have no network watch and continue using the usual timer.
async fn network_change(
    networks: &mut Option<tokio::sync::watch::Receiver<pathchord_transit::outbound::NetworkPlan>>,
) {
    if let Some(changes) = networks {
        if changes.changed().await.is_ok() {
            return;
        }
        *networks = None;
    }
    std::future::pending().await
}

async fn run_data_plane_maintenance(
    data_plane: Arc<IngressDataPlane>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), ServiceError> {
    // Network changes need immediate action even when maintenance is in
    // baseline backoff. Keep the interval for health and ordinary Path loss.
    let mut networks = pathchord_transit::outbound::network_changes();
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {return Ok(());}
                continue;
            }
            _ = network_change(&mut networks) => (),
            _ = interval.tick() => (),
        }
        if cancellable_ingress_work(shutdown.clone(), data_plane.warmup())
            .await
            .is_none()
        {
            return Ok(());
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
                match cancellable_ingress_work(shutdown.clone(), handle.apply_pending_policy(
                    &data_plane, &control, &adapter_registry, |policy| protection.configure(policy),
                )).await {
                    Some(result) => result?,
                    None => return Ok(()),
                }
            }
        }
    }
}

async fn publish_dynamic_nodes(
    data_plane: &IngressDataPlane,
    manager: &mut SubscriptionManager,
    ids: BTreeSet<pathchord_policy::TransitProxyId>,
    control: &IngressControlService,
) -> BTreeMap<pathchord_policy::TransitProxyId, pathchord_transit::NodeDiagnostic> {
    data_plane
        .publish_subscription_nodes(manager, ids, &BTreeSet::new(), control)
        .await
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
    sync_control_nodes_locked(
        &mut dispatcher,
        policy,
        snapshot,
        adapter_diagnostics,
        subscriptions,
        expected_generation,
    )
}

fn sync_control_nodes_locked(
    dispatcher: &mut LocalControlDispatcher,
    policy: &PolicyConfig,
    snapshot: &DynamicTransitSnapshot,
    adapter_diagnostics: &BTreeMap<
        pathchord_policy::TransitProxyId,
        pathchord_transit::NodeDiagnostic,
    >,
    subscriptions: &[pathchord_policy::SubscriptionConfig],
    expected_generation: u64,
) -> Result<(), ServiceError> {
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
    // The data plane rejects colliding dynamic adapters. Keep the same
    // ownership here even when the rejected node has a diagnostic or drains.
    let declared: BTreeSet<_> = policy.transit_proxies.iter().map(|node| &node.id).collect();
    let mut live = Vec::with_capacity(snapshot.nodes.len());
    for node in snapshot.nodes.values() {
        if declared.contains(&node.config.id) {
            continue;
        }
        // The worker's last snapshot can outlive deletion or replacement
        // of its source. Check and register under the same control lock.
        let source = ControlSubscriptionId::new(node.source_subscription.as_str())?;
        let expected = subscriptions
            .iter()
            .find(|config| config.id == node.source_subscription);
        let current = control_snapshot
            .subscriptions
            .get(&source)
            .and_then(|state| state.runtime_config().ok());
        if expected.is_none() || current.as_ref() != expected {
            continue;
        }
        let id = NodeId::new(node.config.id.as_str())?;
        if node.state == DynamicNodeState::Draining && !control_snapshot.nodes.contains_key(&id) {
            continue;
        }
        live.push((id, source, node));
    }
    dispatcher.service_mut().add_subscription_nodes(
        live.iter()
            .map(|(id, owner, _)| (id.clone(), owner.clone())),
    )?;
    for (id, _, node) in live {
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
        match observations.set_node_metadata(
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
        ) {
            Ok(()) => {}
            Err(pathchord_ingress::ControlError::FieldTooLarge { .. }) => {
                // A malformed observation must not terminate the worker or
                // leave metadata from a previous generation under this ID.
                observations.remove_node_metadata(&id)?;
                observation = empty_node_observation();
                observation.state = NodeHealthState::Down;
                observation.diagnostic = Some(pathchord_transit::NodeDiagnostic {
                    code: pathchord_transit::NodeUnavailableReason::InvalidNode,
                    fields: vec!["metadata".into()],
                    message: "invalid imported node metadata".into(),
                });
            }
            Err(error) => return Err(error.into()),
        }
        dispatcher
            .service_mut()
            .set_node_observation(id, observation)?;
    }
    Ok(())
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
) -> Result<pathchord_path::PathTlsCredentials, ServiceError> {
    let identity = pathchord_config::read_path_identity(path).map_err(|error| match error {
        pathchord_config::PrivateFileError::Invalid
        | pathchord_config::PrivateFileError::TooLarge
        | pathchord_config::PrivateFileError::InvalidUtf8 => ServiceError::InvalidIdentity,
        pathchord_config::PrivateFileError::InsecurePermissions => {
            ServiceError::InsecureIdentityPermissions
        }
        pathchord_config::PrivateFileError::Io(err) => ServiceError::IdentityIo(err),
    })?;
    pathchord_path::PathTlsCredentials::from_pem(&identity)
        .map_err(|_| ServiceError::InvalidIdentity)
}

#[cfg(feature = "standalone")]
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
        let specs = config
            .subscriptions
            .iter()
            .map(pathchord_ingress::SubscriptionSpec::try_from)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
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
                kernel_routing: false,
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

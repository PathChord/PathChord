//! Ingress-owned policy, Transit, Session, and logical TCP Stream runtime.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::stream::{self, StreamExt};
use pathchord_core::{
    CAPABILITY_PATH_USAGE, CAPABILITY_SESSION_SUSPEND, ErrorClass, PathId, PathUsage,
    ProtocolLimits, SessionId, SessionState, TargetEndpoint as WireTargetEndpoint,
};
use pathchord_path::diagnostics::{
    DiagnosticHistory, DiagnosticLevel, DiagnosticRole, DiagnosticSnapshot, PathAttribution,
};
use pathchord_path::{
    AutoscaleDecision, AutoscaleInput, BoxedSessionStream, ClientTicketStore,
    DEFAULT_MAX_SESSION_PATHS, IngressSessionHandle, MultipathConfig, MultipathPathObservation,
    OpenStreamError, OpenUdpError, PathAdmissionError, PathAdmissionOutcome, PathAutoscaler,
    PathAutoscalerConfig, PathEconomicStatus, PathQualitySnapshot, PathTlsCredentials, PathTlsMode,
    PathTlsPins, SESSION_SUSPEND_GRACE, SessionDiagnostics, SessionRuntimeError, SessionSnapshot,
    TicketClaim, TlsAttach, TlsPathAdmission, TlsRecordStream, connect_path_tls,
};
use pathchord_policy::{
    CompiledPolicy, EgressConfig, EgressId, EgressRouteCandidate, EgressRuntimeStatus, Evaluation,
    FlowProtocol, PolicyContext, ProxyRoutePlan, RejectReason, RoutePlan, RuntimeCatalog,
    RuntimeNodeState, Selector, TrafficPolicy, TrafficPolicyId, TransitCandidate,
    TransitProxyConfig, TransitProxyId, TransitProxyRuntimeStatus, ValidatedPolicySnapshot,
};
use pathchord_transit::{
    AdapterRegistry, ConnectRequest, DirectTransitAdapter, Endpoint as TransitEndpoint,
    TransitAdapter, TransitCredentialProvider, TransitError, ValidatedTransitAdapter,
};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use crate::{
    BoxedLocalConnection, BoxedUdpFlowHandle, ConnectionContext, DnsAdapterError, DnsRouteAdapter,
    DnsRouteRequest, DnsRouteSelection, FlowBridgeError, MAX_DNS_MESSAGE_BYTES, TcpFlowOpener,
};

#[path = "egress_trust.rs"]
mod egress_trust;
pub use egress_trust::{EgressTrustChange, EgressTrustError, EgressTrustOutcome};

#[path = "data_plane_network.rs"]
mod network;
use network::{NetworkPool, PathBinding};
use pathchord_transit::outbound::{self, NetworkPlan};

#[path = "data_plane_quality.rs"]
mod quality;
use quality::{QualityBand, TransitHistory, TransitRanks};

pub const DEFAULT_PATH_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ORDINARY_PROXY_ATTEMPTS: usize = 8;
const MAX_EGRESS_DIAL_ATTEMPTS: usize = 4;
// Every join consumes one ticket. Avoid launching a whole wave of TLS
// connections that cannot possibly resume before a peer issues more.
const MAX_CONCURRENT_REFILL_HANDSHAKES: usize = pathchord_path::MAX_TICKETS_PER_SESSION;
const BACKGROUND_PATH_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const TCP_CAPABILITY: u64 = pathchord_core::CAPABILITY_TCP_STREAM;
const UDP_CAPABILITY: u64 = pathchord_core::CAPABILITY_UDP_SESSION;
const STATIC_PATH_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const TRUST_FAILURE_WINDOW: Duration = Duration::from_secs(60);
const TRUST_FAILURE_COOLDOWN: Duration = Duration::from_secs(300);
const TRUST_FAILURE_THRESHOLD: usize = 3;
const AUTOSCALE_DECISION_INTERVAL: Duration = Duration::from_secs(5);
const BASELINE_RETRY_BASE: Duration = Duration::from_secs(5);
const BASELINE_RETRY_MAX: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticReloadOutcome {
    pub generation: u64,
    pub added: Vec<TransitProxyId>,
    pub changed: Vec<TransitProxyId>,
    pub removed: Vec<TransitProxyId>,
}

pub struct PreparedStaticReload {
    probe: Option<crate::TransitProbeConfig>,
    base_generation: u64,
    compiled: CompiledPolicy,
    configs: BTreeMap<TransitProxyId, TransitProxyConfig>,
    adapters: BTreeMap<TransitProxyId, Arc<dyn TransitAdapter>>,
    outcome: StaticReloadOutcome,
}

impl std::fmt::Debug for PreparedStaticReload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedStaticReload")
            .field("base_generation", &self.base_generation)
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct IngressDataPlaneConfig {
    pub ingress_id: String,
    /// May be omitted only when no Egress is configured.
    pub identity: Option<PathTlsCredentials>,
    pub policy: ValidatedPolicySnapshot,
    pub path_connect_timeout: Duration,
}

impl IngressDataPlaneConfig {
    pub fn new(
        ingress_id: impl Into<String>,
        identity: impl Into<Option<PathTlsCredentials>>,
        policy: ValidatedPolicySnapshot,
    ) -> Self {
        Self {
            ingress_id: ingress_id.into(),
            identity: identity.into(),
            policy,
            path_connect_timeout: DEFAULT_PATH_CONNECT_TIMEOUT,
        }
    }
}

struct DialedPath {
    fingerprint: [u8; 32],
    binding: PathBinding,
    stream: tokio_rustls::client::TlsStream<BoxedSessionStream>,
    admission: TlsPathAdmission,
    claim: Option<TicketClaim>,
}

// The Session owns its ticket inventory and immutable capability intersection.
// A replacement attempt always carries that owner and can never fall back to
// bootstrap if a concurrent maintenance pass retires the slot.
struct SessionTls {
    watcher: Option<egress_trust::Watch>,
    id: SessionId,
    client: tokio_rustls::rustls::ClientConfig,
    tickets: Arc<ClientTicketStore>,
    capabilities: u64,
}

#[derive(Clone, Copy)]
enum PathIntent<'a> {
    Bootstrap(&'a SessionTls),
    Join(&'a AdmittedSession),
}

impl<'a> PathIntent<'a> {
    fn tls(self) -> &'a SessionTls {
        match self {
            Self::Bootstrap(tls) => tls,
            Self::Join(session) => &session.tls,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DataPlaneSnapshot {
    pub configured_egresses: usize,
    pub sessions: usize,
    pub ready_paths: usize,
    pub streams: usize,
    pub retained_outbound_bytes: usize,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub path_quality: BTreeMap<PathId, PathQualitySnapshot>,
    pub egress_aggregate_capacity_bps: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataPlaneSessionSnapshot {
    pub admission_generation: u64,
    pub egress_id: String,
    pub session: SessionSnapshot,
    pub path_transit: BTreeMap<PathId, String>,
    pub path_endpoint: BTreeMap<PathId, usize>,
    pub endpoint_states: Vec<EgressEndpointRuntimeSnapshot>,
    pub reconnect_attempts: u64,
    pub minimum_usable_paths: usize,
    pub requested_target_usable_paths: u64,
    pub effective_target_usable_paths: usize,
    pub target_path_count: usize,
    pub target_shortfall: u64,
    pub target_shortfall_reason: Option<PathTargetShortfallReason>,
    pub eligible_transit_count: usize,
    pub active_transit_count: Option<usize>,
    pub traffic_policy_id: Option<String>,
    pub replication_cap_bps: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathTargetShortfallReason {
    RuntimeLimit,
    AdmissionBlocked,
    NoEligibleTransit,
    ConnectFailed,
    Recovering,
}

impl PathTargetShortfallReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RuntimeLimit => "runtime_limit",
            Self::AdmissionBlocked => "admission_blocked",
            Self::NoEligibleTransit => "no_eligible_transit",
            Self::ConnectFailed => "connect_failed",
            Self::Recovering => "recovering",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynamicTransitRegistration {
    Registered,
    SourceBlocked,
    StaticConflict,
    StaleAdmission,
}

#[derive(Debug, Error)]
pub enum DataPlaneError {
    #[error("Ingress identity is invalid")]
    InvalidIngressIdentity,
    #[error("configured Egress public key is invalid")]
    InvalidEgressKey,
    #[error(transparent)]
    EgressTrust(#[from] EgressTrustError),
    #[error("policy compilation failed: {0}")]
    PolicyCompile(#[from] pathchord_policy::CompileError),
    #[error("compiled policy does not match its validated configuration generation")]
    PolicyGenerationMismatch,
    #[error("local policy rejected the flow")]
    PolicyRejected,
    #[error("no usable route is available")]
    NoUsableRoute,
    #[error("Transit adapter is unavailable: {0}")]
    TransitUnavailable(String),
    #[error("Transit connection failed: {0}")]
    Transit(#[from] TransitError),
    #[error("Path admission failed: {0}")]
    Admission(#[from] PathAdmissionError),
    #[error("Egress rejected Path admission")]
    AdmissionRejected,
    #[error("Session failed: {0}")]
    Session(#[from] SessionRuntimeError),
    #[error("Stream open failed: {0}")]
    Stream(#[from] OpenStreamError),
    #[error("UDP Association open failed: {0}")]
    Udp(#[from] OpenUdpError),
    #[error("Ingress data plane is shutting down")]
    ShuttingDown,
    #[error("secure identifier generation failed")]
    IdentifierGeneration,
    #[error("static Transit reload generation conflicts with the active snapshot")]
    StaticReloadConflict,
    #[error("changing Egress topology requires restarting the data plane")]
    StaticReloadRequiresRestart,
    #[error("static Transit identity conflicts with a subscription node")]
    StaticDynamicConflict,
    #[error("node probe configuration is invalid")]
    InvalidProbeConfig,
    #[error("control-plane reload transaction was rejected")]
    ControlCommitRejected,
}

#[derive(Clone)]
struct AdmittedSession {
    fingerprint: [u8; 32],
    tls: Arc<SessionTls>,
    handle: Arc<IngressSessionHandle>,
    generation: u64,
}

struct SessionSlot {
    egress: EgressConfig,
    session: Mutex<Option<AdmittedSession>>,
    retired_suspension: std::sync::Mutex<pathchord_path::SuspensionStats>,
    dial_gate: Mutex<()>,
    networks: Mutex<NetworkPool>,
    recovery_generation: Mutex<Option<(SessionId, u64)>>,
    transit_history: Mutex<TransitHistory>,
    transit_paths: Mutex<BTreeMap<TransitProxyId, BTreeSet<PathId>>>,
    draining_paths: Mutex<BTreeMap<PathId, (TransitProxyId, Instant)>>,
    autoscaler: Mutex<PathAutoscaler>,
    eligible_transits: Mutex<BTreeMap<TransitProxyId, u32>>,
    path_target: Mutex<PathTargetState>,
    baseline_retry: Mutex<PathRetryState>,
    diversity_retry: Mutex<PathRetryState>,
    session_attempts: std::sync::atomic::AtomicU64,
    replication_budget_bytes: Mutex<Option<u64>>,
    session_policy: Mutex<Option<MultipathConfig>>,
    endpoint_cursor: AtomicUsize,
    endpoint_states: Mutex<Vec<EgressEndpointRuntimeSnapshot>>,
    path_endpoints: Mutex<BTreeMap<PathId, usize>>,
    warmup_cursor: std::sync::atomic::AtomicUsize,
    trust_failures: Mutex<TrustFailureState>,
    maintenance_sample: Mutex<(Instant, u64)>,
    last_autoscale_decision: Mutex<Instant>,
    maintenance_epoch: Instant,
}

#[derive(Debug)]
struct PathTargetState {
    requested: u64,
    effective: usize,
    current: usize,
}

#[derive(Debug)]
struct PathRetryState {
    failures: u32,
    next_attempt: Instant,
}

impl PathRetryState {
    fn new(now: Instant) -> Self {
        Self {
            failures: 0,
            next_attempt: now,
        }
    }

    fn finish(&mut self, succeeded: bool) {
        let now = Instant::now();
        if succeeded {
            self.failures = 0;
            self.next_attempt = now;
            return;
        }
        self.failures = self.failures.saturating_add(1);
        let shift = self.failures.saturating_sub(1).min(31);
        let multiplier = 1_u32.checked_shl(shift).unwrap_or(u32::MAX);
        self.next_attempt = now
            + BASELINE_RETRY_BASE
                .saturating_mul(multiplier)
                .min(BASELINE_RETRY_MAX);
    }
}

fn add_suspension(
    total: &mut pathchord_path::SuspensionStats,
    current: &pathchord_path::SuspensionStats,
) {
    total.count = total.count.saturating_add(current.count);
    total.recoveries = total.recoveries.saturating_add(current.recoveries);
    total.expired = total.expired.saturating_add(current.expired);
    total.rejected = total.rejected.saturating_add(current.rejected);
    total.udp_drops = total.udp_drops.saturating_add(current.udp_drops);
    if current.count > 0 || current.last_reason.is_some() {
        total.last_reason = current.last_reason;
        total.duration_ms = current.duration_ms;
    }
}

impl SessionSlot {
    // Call under the slot lock so a snapshot cannot include a retired actor twice.
    fn retire(&self, owner: &mut Option<AdmittedSession>) -> Option<AdmittedSession> {
        let retired = owner.take()?;
        let mut total = self
            .retired_suspension
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        add_suspension(&mut total, &retired.handle.suspension_stats());
        Some(retired)
    }

    async fn suspension_totals(&self) -> pathchord_path::SuspensionStats {
        let owner = self.session.lock().await;
        let mut total = *self
            .retired_suspension
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(active) = owner.as_ref() {
            add_suspension(&mut total, &active.handle.suspension_stats());
        }
        total
    }

    async fn session_handle(&self) -> Option<Arc<IngressSessionHandle>> {
        self.session
            .lock()
            .await
            .as_ref()
            .map(|session| Arc::clone(&session.handle))
    }

    fn new(egress: EgressConfig) -> Self {
        let min_paths = configured_minimum_paths(&egress);
        let endpoint_count = egress.endpoints.len();
        let now = Instant::now();
        let max_paths = DEFAULT_MAX_SESSION_PATHS;
        let requested = configured_path_baseline(&egress);
        let effective = requested.min(max_paths as u64) as usize;
        Self {
            egress,
            session: Mutex::new(None),
            retired_suspension: std::sync::Mutex::default(),
            dial_gate: Mutex::new(()),
            networks: Mutex::new(NetworkPool::default()),
            recovery_generation: Mutex::new(None),
            transit_history: Mutex::default(),
            transit_paths: Mutex::new(BTreeMap::new()),
            draining_paths: Mutex::new(BTreeMap::new()),
            autoscaler: Mutex::new(
                PathAutoscaler::new(PathAutoscalerConfig {
                    min_paths: min_paths.min(max_paths),
                    max_paths,
                    ..PathAutoscalerConfig::default()
                })
                .expect("static autoscaler configuration"),
            ),
            eligible_transits: Mutex::new(BTreeMap::new()),
            path_target: Mutex::new(PathTargetState {
                requested,
                effective,
                current: effective,
            }),
            session_attempts: std::sync::atomic::AtomicU64::default(),
            baseline_retry: Mutex::new(PathRetryState::new(now)),
            diversity_retry: Mutex::new(PathRetryState::new(now)),
            replication_budget_bytes: Mutex::new(None),
            session_policy: Mutex::new(None),
            endpoint_cursor: AtomicUsize::new(0),
            endpoint_states: Mutex::new(
                (0..endpoint_count)
                    .map(|_| EgressEndpointRuntimeSnapshot {
                        state: "configured",
                        ..EgressEndpointRuntimeSnapshot::default()
                    })
                    .collect(),
            ),
            path_endpoints: Mutex::new(BTreeMap::new()),
            warmup_cursor: std::sync::atomic::AtomicUsize::new(0),
            trust_failures: Mutex::new(TrustFailureState::default()),
            maintenance_sample: Mutex::new((now, 0)),
            last_autoscale_decision: Mutex::new(
                now.checked_sub(AUTOSCALE_DECISION_INTERVAL).unwrap_or(now),
            ),
            maintenance_epoch: now,
        }
    }

    // Called under the dial gate. A failed baseline refill while a Path
    // was usable may have backed off for minutes. Give each suspension
    // one immediate attempt without resetting the actor's grace deadline.
    async fn begin_recovery(&self, session: SessionId, generation: u64) {
        let episode = (session, generation);
        let mut last = self.recovery_generation.lock().await;
        if *last != Some(episode) {
            self.reset_baseline_retry().await;
            *last = Some(episode);
        }
    }

    async fn baseline_attempt_due(&self) -> bool {
        Instant::now() >= self.baseline_retry.lock().await.next_attempt
    }

    async fn finish_baseline_attempt(&self, succeeded: bool) {
        self.baseline_retry.lock().await.finish(succeeded);
    }

    async fn reset_baseline_retry(&self) {
        self.baseline_retry.lock().await.finish(true);
        self.diversity_retry.lock().await.finish(true);
    }

    fn endpoint_candidates(&self) -> Vec<(usize, pathchord_policy::Endpoint)> {
        let count = self.egress.endpoints.len();
        if count == 0 {
            return Vec::new();
        }
        let start = self.endpoint_cursor.fetch_add(1, Ordering::Relaxed) % count;
        (0..count)
            .map(|offset| {
                let index = (start + offset) % count;
                (index, self.egress.endpoints[index].clone())
            })
            .collect()
    }

    async fn record_endpoint_attempt(
        &self,
        endpoint_index: usize,
        failure_reason: Option<&'static str>,
    ) {
        let mut states = self.endpoint_states.lock().await;
        if let Some(state) = states.get_mut(endpoint_index) {
            state.attempts = state.attempts.saturating_add(1);
            state.failure_reason = failure_reason;
            if failure_reason.is_none() {
                state.state = "available";
            } else {
                state.failures = state.failures.saturating_add(1);
                state.state = "failed";
            }
        }
    }

    async fn record_path_endpoint(&self, path_id: PathId, endpoint_index: usize) {
        self.path_endpoints
            .lock()
            .await
            .insert(path_id, endpoint_index);
    }

    async fn endpoint_states_snapshot(&self) -> Vec<EgressEndpointRuntimeSnapshot> {
        self.endpoint_states.lock().await.clone()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressEndpointRuntimeSnapshot {
    pub failure_reason: Option<&'static str>,
    pub state: &'static str,
    pub attempts: u64,
    pub failures: u64,
}

#[derive(Debug, Default)]
struct TrustFailureState {
    failures: VecDeque<Instant>,
    retry_after: Option<Instant>,
    blocked_until: Option<Instant>,
    last_session: Option<SessionId>,
}

impl TrustFailureState {
    fn observe(&mut self, session: pathchord_path::SessionAdmissionSummary, now: Instant) {
        if !session.closed
            || !session.trust_failure
            || self.last_session == Some(session.session_id)
        {
            return;
        }
        self.last_session = Some(session.session_id);
        while self
            .failures
            .front()
            .is_some_and(|failure| now.duration_since(*failure) > TRUST_FAILURE_WINDOW)
        {
            self.failures.pop_front();
        }
        self.failures.push_back(now);
        if self.failures.len() >= TRUST_FAILURE_THRESHOLD {
            self.blocked_until = Some(now + TRUST_FAILURE_COOLDOWN);
            self.retry_after = self.blocked_until;
            return;
        }
        let exponent = (self.failures.len().saturating_sub(1) as u32).min(5);
        self.retry_after = Some(now + Duration::from_secs(1_u64 << exponent));
    }

    fn can_attempt(&mut self, now: Instant) -> bool {
        if self.blocked_until.is_some_and(|until| now >= until) {
            self.blocked_until = None;
            self.failures.clear();
        }
        self.retry_after
            .is_none_or(|retry_after| now >= retry_after)
    }
}

/// Coalesces Session transitions between policy evaluations. A change which
/// races a refresh stays pending, including when the refreshing flow is cancelled.
#[derive(Default)]
struct AdmissionChanges(std::sync::Mutex<BTreeMap<EgressId, u64>>);

impl AdmissionChanges {
    fn mark(&self, id: &EgressId) {
        let mut changes = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let version = changes.entry(id.clone()).or_default();
        *version = version.wrapping_add(1);
    }
}

pub type ProxyRuleRuntimeRow = (String, Option<String>, Vec<String>);
pub type ConnectionProvenance = (String, String, Option<String>, Vec<String>);

pub struct IngressDataPlane {
    egress_trust: Option<egress_trust::Store>,
    diagnostics: Arc<DiagnosticHistory>,
    ingress_id: String,
    identity: Option<PathTlsCredentials>,
    compiled: RwLock<CompiledPolicy>,
    generation: std::sync::atomic::AtomicU64,
    egresses: BTreeMap<EgressId, EgressConfig>,
    transit_configs: RwLock<BTreeMap<TransitProxyId, TransitProxyConfig>>,
    configuration_gate: RwLock<()>,
    traffic_policies: RwLock<BTreeMap<TrafficPolicyId, TrafficPolicy>>,
    dynamic_transit_configs: RwLock<BTreeMap<TransitProxyId, TransitProxyConfig>>,
    dynamic_admissions: RwLock<BTreeMap<TransitProxyId, ValidatedTransitAdapter>>,
    blocked_subscriptions: RwLock<BTreeSet<String>>,
    transit_adapters: RwLock<BTreeMap<TransitProxyId, Arc<dyn TransitAdapter>>>,
    runtime: RwLock<RuntimeCatalog>,
    sessions: BTreeMap<EgressId, Arc<SessionSlot>>,
    admission_changes: Arc<AdmissionChanges>,
    admission_refresh: Mutex<()>,
    path_connect_timeout: Duration,
    shutting_down: std::sync::atomic::AtomicBool,
    retired_paths: Mutex<JoinSet<()>>,
    probes: Mutex<crate::node_probe::ProbeStore>,
    probe_running: Mutex<()>,
    pub(crate) payload: Arc<crate::payload::Payload>,
    probe_request: tokio::sync::Notify,
    preferred_proxy: std::sync::RwLock<Option<TransitProxyId>>,
    /// Bounded decision provenance keyed by the listener-assigned connection ID.
    connection_provenance: std::sync::RwLock<BTreeMap<String, ConnectionProvenance>>,
    device_routing: Option<crate::DeviceRouting>,
}

impl std::fmt::Debug for IngressDataPlane {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IngressDataPlane")
            .field("ingress_id", &self.ingress_id)
            .field(
                "generation",
                &self.generation.load(std::sync::atomic::Ordering::Relaxed),
            )
            .field("egress_count", &self.egresses.len())
            .field(
                "transit_count",
                &self
                    .transit_configs
                    .try_read()
                    .map(|configs| configs.len())
                    .ok(),
            )
            .finish_non_exhaustive()
    }
}

impl IngressDataPlane {
    pub fn new(config: IngressDataPlaneConfig) -> Result<Self, DataPlaneError> {
        let compiled = CompiledPolicy::compile(&config.policy)?;
        Self::new_with_compiled(config, compiled)
    }

    /// Construct the runtime with the exact policy already validated and
    /// compiled by the configuration loader, including external data.
    pub fn new_with_compiled(
        config: IngressDataPlaneConfig,
        compiled: CompiledPolicy,
    ) -> Result<Self, DataPlaneError> {
        if !valid_identifier(config.ingress_id.as_bytes()) {
            return Err(DataPlaneError::InvalidIngressIdentity);
        }
        if !compiled.matches_snapshot(&config.policy) {
            return Err(DataPlaneError::PolicyGenerationMismatch);
        }
        let generation = config.policy.generation();
        let policy = config.policy.config();
        let egresses: BTreeMap<_, _> = policy
            .egresses
            .iter()
            .cloned()
            .map(|egress| (egress.id.clone(), egress))
            .collect();
        let transit_configs: BTreeMap<_, _> = policy
            .transit_proxies
            .iter()
            .cloned()
            .map(|transit| (transit.id.clone(), transit))
            .collect();
        let traffic_policies: BTreeMap<_, _> = policy
            .traffic_policies
            .iter()
            .cloned()
            .map(|policy| (policy.id.clone(), policy))
            .collect();
        if config.identity.is_none() && !egresses.is_empty() {
            return Err(DataPlaneError::InvalidIngressIdentity);
        }
        let sessions = egresses
            .iter()
            .map(|(id, egress)| (id.clone(), Arc::new(SessionSlot::new(egress.clone()))))
            .collect();
        let mut runtime = RuntimeCatalog::default();
        let mut transit_adapters: BTreeMap<TransitProxyId, Arc<dyn TransitAdapter>> =
            BTreeMap::new();
        for (id, transit) in &transit_configs {
            if transit.protocol == "direct" {
                transit_adapters.insert(
                    id.clone(),
                    Arc::new(DirectTransitAdapter::new(
                        id.as_str(),
                        config.path_connect_timeout,
                    )),
                );
                runtime.set_transit_proxy(
                    id.clone(),
                    TransitProxyRuntimeStatus {
                        state: RuntimeNodeState::Ready,
                        capabilities: if transit.options.udp == Some(false) {
                            BTreeSet::from([FlowProtocol::Tcp])
                        } else {
                            BTreeSet::from([FlowProtocol::Tcp, FlowProtocol::Udp])
                        },
                        selection_score: 1,
                        quota_remaining: None,
                        traffic_multiplier_basis_points: None,
                        ..TransitProxyRuntimeStatus::default()
                    },
                );
            }
        }
        for (id, egress) in &egresses {
            runtime.set_egress(
                id.clone(),
                EgressRuntimeStatus {
                    state: RuntimeNodeState::Down,
                    usable_paths: 0,
                    labels: egress.labels.clone(),
                    tags: BTreeSet::new(),
                },
            );
        }
        let mut probes = crate::node_probe::ProbeStore::default();
        probes.configure(crate::TransitProbeConfig::from_policy(
            policy.node_probe.as_ref(),
        )?);
        Ok(Self {
            egress_trust: None,
            ingress_id: config.ingress_id,
            identity: config.identity,
            compiled: RwLock::new(compiled),
            generation: std::sync::atomic::AtomicU64::new(generation.get()),
            egresses,
            transit_configs: RwLock::new(transit_configs),
            configuration_gate: RwLock::new(()),
            traffic_policies: RwLock::new(traffic_policies),
            dynamic_transit_configs: RwLock::new(BTreeMap::new()),
            dynamic_admissions: RwLock::new(BTreeMap::new()),
            blocked_subscriptions: RwLock::new(BTreeSet::new()),
            transit_adapters: RwLock::new(transit_adapters),
            runtime: RwLock::new(runtime),
            sessions,
            admission_changes: Arc::default(),
            admission_refresh: Mutex::new(()),
            path_connect_timeout: config.path_connect_timeout,
            shutting_down: std::sync::atomic::AtomicBool::new(false),
            retired_paths: Mutex::new(JoinSet::new()),
            probes: Mutex::new(probes),
            probe_running: Mutex::new(()),
            payload: Arc::default(),
            probe_request: Default::default(),
            preferred_proxy: std::sync::RwLock::default(),
            connection_provenance: std::sync::RwLock::default(),
            device_routing: None,
            diagnostics: Arc::new(
                DiagnosticHistory::new(DiagnosticRole::Ingress)
                    .map_err(|_| DataPlaneError::IdentifierGeneration)?,
            ),
        })
    }

    pub fn diagnostic_history(&self) -> Arc<DiagnosticHistory> {
        Arc::clone(&self.diagnostics)
    }

    pub fn log_listener_event(&self, event: &crate::ListenerRuntimeEvent) {
        use crate::ListenerRuntimeEvent::*;
        let level = match event {
            ListenerFailed { .. } => DiagnosticLevel::Error,
            ConnectionFailed { .. } => DiagnosticLevel::Warn,
            ListenerStarted { .. } | ListenerStopped { .. } => DiagnosticLevel::Info,
            _ => DiagnosticLevel::Debug,
        };
        self.diagnostics.log(level, "listener", || match event {
            ListenerStarted { listener_id, .. } => serde_json::json!({"outcome":"started","listener_id":listener_id.as_str()}),
            ListenerStopped { listener_id } => serde_json::json!({"outcome":"stopped","listener_id":listener_id.as_str()}),
            ProtocolRejected { listener_id, .. } => serde_json::json!({"outcome":"protocol_rejected","listener_id":listener_id.as_str()}),
            PolicyRejected { listener_id, .. } => serde_json::json!({"outcome":"policy_rejected","listener_id":listener_id.as_str()}),
            ListenerFailed { listener_id, .. } => serde_json::json!({"outcome":"listener_failed","listener_id":listener_id.as_str()}),
            ConnectionAccepted { listener_id, connection_id, .. } => serde_json::json!({"outcome":"accepted","listener_id":listener_id.as_str(),"connection_id":connection_id}),
            ConnectionFailed { listener_id, connection_id, error } => serde_json::json!({
                "outcome":"failed","listener_id":listener_id.as_str(),"connection_id":connection_id,
                "error_class":error.class,"io_side":error.io_side,"io_operation":error.io_operation,
                "io_kind":error.io_kind.map(|kind| format!("{kind:?}")),
                "abort_io_kind":error.abort_kind.map(|kind| format!("{kind:?}"))
            }),
            ConnectionCompleted { listener_id, connection_id, stats } => serde_json::json!({
                "outcome":"completed","listener_id":listener_id.as_str(),"connection_id":connection_id,
                "local_to_target_bytes":stats.local_to_target_bytes,"target_to_local_bytes":stats.target_to_local_bytes
            }),
        });
    }

    pub fn log_subscription_refresh(&self, id: &str, outcome: &pathchord_transit::RefreshOutcome) {
        use pathchord_transit::RefreshOutcome;
        self.diagnostics.log(
            if matches!(outcome, RefreshOutcome::Retained { .. }) {
                DiagnosticLevel::Warn
            } else {
                DiagnosticLevel::Debug
            },
            "subscription_refresh",
            || {
                let (outcome, attempts) = match outcome {
                    RefreshOutcome::Published { attempts, .. } => ("published", Some(*attempts)),
                    RefreshOutcome::Retained { attempts, .. } => ("retained", Some(*attempts)),
                    RefreshOutcome::Disabled { .. } => ("disabled", None),
                };
                serde_json::json!({"subscription_id":id,"outcome":outcome,"attempts":attempts})
            },
        );
    }

    pub fn diagnostic_snapshot(&self) -> DiagnosticSnapshot {
        self.diagnostics.snapshot()
    }

    pub async fn register_transit_adapter(
        &self,
        id: TransitProxyId,
        adapter: Arc<dyn TransitAdapter>,
        mut status: TransitProxyRuntimeStatus,
    ) -> Result<(), DataPlaneError> {
        let _configuration = self.configuration_gate.write().await;
        let config = self.transit_configs.read().await.get(&id).cloned();
        let Some(config) = config else {
            return Err(DataPlaneError::TransitUnavailable(id.as_str().to_owned()));
        };
        if !adapter.supports_udp() || config.options.udp == Some(false) {
            status.capabilities.remove(&FlowProtocol::Udp);
        }
        if !adapter.supports_tcp() {
            status.capabilities.remove(&FlowProtocol::Tcp);
        }
        self.probes.lock().await.forget(&id);
        for slot in self.sessions.values() {
            slot.transit_history.lock().await.forget(&id);
        }
        self.transit_adapters
            .write()
            .await
            .insert(id.clone(), adapter);
        self.runtime.write().await.set_transit_proxy(id, status);
        Ok(())
    }

    pub async fn replace_compiled_policy(&self, compiled: CompiledPolicy) {
        let _configuration = self.configuration_gate.write().await;
        let generation = compiled.generation().get();
        let traffic_policies = compiled.traffic_policies();
        // Keep runtime admission budgets aligned with the atomically published
        // policy generation used for subsequent Streams and UDP Associations.
        // Existing Sessions retain their current actor state until the next
        // routed open applies the selected policy configuration.
        *self.traffic_policies.write().await = traffic_policies;
        *self.compiled.write().await = compiled;
        self.generation
            .store(generation, std::sync::atomic::Ordering::Release);
    }

    /// Builds and validates every changed adapter before publishing any part
    /// of the next static policy generation. New admissions hold the same
    /// gate while selecting both policy and adapter, so they cannot mix them.
    pub async fn prepare_static_snapshot<P>(
        &self,
        snapshot: &ValidatedPolicySnapshot,
        registry: &AdapterRegistry<P>,
    ) -> Result<PreparedStaticReload, DataPlaneError>
    where
        P: TransitCredentialProvider + 'static,
    {
        let compiled = snapshot.compile()?;
        self.prepare_static_snapshot_with_compiled(snapshot, compiled, registry)
            .await
    }

    pub async fn prepare_static_snapshot_with_compiled<P>(
        &self,
        snapshot: &ValidatedPolicySnapshot,
        compiled: CompiledPolicy,
        registry: &AdapterRegistry<P>,
    ) -> Result<PreparedStaticReload, DataPlaneError>
    where
        P: TransitCredentialProvider + 'static,
    {
        if self
            .shutting_down
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(DataPlaneError::ShuttingDown);
        }
        if !compiled.matches_snapshot(snapshot) {
            return Err(DataPlaneError::PolicyGenerationMismatch);
        }
        let desired: BTreeMap<_, _> = snapshot
            .config()
            .transit_proxies
            .iter()
            .cloned()
            .map(|config| (config.id.clone(), config))
            .collect();
        let egresses: BTreeMap<_, _> = snapshot
            .config()
            .egresses
            .iter()
            .cloned()
            .map(|config| (config.id.clone(), config))
            .collect();
        if egresses != self.egresses {
            return Err(DataPlaneError::StaticReloadRequiresRestart);
        }
        let current_policies = self.traffic_policies.read().await.clone();
        let next_policies = compiled.traffic_policies();
        if egresses.values().any(|egress| {
            egress
                .traffic_policy
                .as_ref()
                .is_some_and(|id| current_policies.get(id) != next_policies.get(id))
        }) {
            return Err(DataPlaneError::StaticReloadRequiresRestart);
        }
        let (generation, previous, previous_adapters) = {
            let _configuration = self.configuration_gate.read().await;
            (
                self.generation.load(std::sync::atomic::Ordering::Acquire),
                self.transit_configs.read().await.clone(),
                self.transit_adapters.read().await.clone(),
            )
        };
        if snapshot.generation().get() <= generation {
            return Err(DataPlaneError::StaticReloadConflict);
        }
        let mut outcome = StaticReloadOutcome {
            generation: snapshot.generation().get(),
            added: Vec::new(),
            changed: Vec::new(),
            removed: previous
                .keys()
                .filter(|id| !desired.contains_key(*id))
                .cloned()
                .collect(),
        };
        let mut prepared = BTreeMap::new();
        for (id, config) in &desired {
            let adapter = if previous.get(id) == Some(config) && previous_adapters.contains_key(id)
            {
                Arc::clone(&previous_adapters[id])
            } else {
                let adapter = registry.prepare_static(config).await?;
                if previous.contains_key(id) {
                    outcome.changed.push(id.clone());
                } else {
                    outcome.added.push(id.clone());
                }
                adapter
            };
            prepared.insert(id.clone(), adapter);
        }
        Ok(PreparedStaticReload {
            probe: crate::TransitProbeConfig::from_policy(snapshot.config().node_probe.as_ref())?,
            base_generation: generation,
            compiled,
            configs: desired,
            adapters: prepared,
            outcome,
        })
    }

    pub async fn apply_static_snapshot<P>(
        &self,
        snapshot: &ValidatedPolicySnapshot,
        registry: &AdapterRegistry<P>,
    ) -> Result<StaticReloadOutcome, DataPlaneError>
    where
        P: TransitCredentialProvider + 'static,
    {
        let prepared = self.prepare_static_snapshot(snapshot, registry).await?;
        self.commit_static_snapshot(prepared, || Ok(())).await
    }

    /// Acquires every runtime publication guard before calling the synchronous
    /// durable hook. No await separates a successful hook from publication.
    pub async fn commit_static_snapshot<F>(
        &self,
        prepared: PreparedStaticReload,
        before_commit: F,
    ) -> Result<StaticReloadOutcome, DataPlaneError>
    where
        F: FnOnce() -> Result<(), DataPlaneError> + Send,
    {
        self.commit_static_snapshot_inner(prepared, || before_commit().map(|()| None))
            .await
    }

    /// Publishes the control transaction, platform update, and forwarding policy
    /// under one barrier. Superseded or rejected candidates never run the hook.
    pub(crate) async fn commit_policy_reload(
        &self,
        prepared: PreparedStaticReload,
        handle: &crate::ConfigReloadHandle,
        control: &mut crate::IngressControlService,
        publish_platform: impl FnOnce() + Send,
    ) -> Result<StaticReloadOutcome, DataPlaneError> {
        let generation = prepared.outcome.generation;
        self.commit_static_snapshot_inner(prepared, || {
            let visibility = handle
                .commit_runtime_candidate(generation, |policy| {
                    control
                        .reconcile_policy_visibility(generation, policy)
                        .map_err(|_| crate::ReloadError::ControlCommit)
                })
                .map_err(|_| DataPlaneError::ControlCommitRejected)?
                .ok_or(DataPlaneError::ControlCommitRejected)?;
            publish_platform();
            Ok(Some(visibility))
        })
        .await
    }

    async fn commit_static_snapshot_inner<F>(
        &self,
        prepared: PreparedStaticReload,
        before_commit: F,
    ) -> Result<StaticReloadOutcome, DataPlaneError>
    where
        F: FnOnce() -> Result<
                Option<BTreeMap<String, crate::control::SubscriptionVisibility>>,
                DataPlaneError,
            > + Send,
    {
        let _configuration = self.configuration_gate.write().await;
        if self
            .shutting_down
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(DataPlaneError::ShuttingDown);
        }
        if self.generation.load(std::sync::atomic::Ordering::Acquire) != prepared.base_generation {
            return Err(DataPlaneError::StaticReloadConflict);
        }
        let dynamic = self.dynamic_transit_configs.read().await;
        if prepared.configs.keys().any(|id| dynamic.contains_key(id)) {
            return Err(DataPlaneError::StaticDynamicConflict);
        }
        let mut configs = self.transit_configs.write().await;
        let mut adapters = self.transit_adapters.write().await;
        let mut runtime = self.runtime.write().await;
        let mut policies = self.traffic_policies.write().await;
        let mut compiled = self.compiled.write().await;
        let mut probes = self.probes.lock().await;
        let mut retirement = self.retired_paths.lock().await;
        let mut next_adapters = adapters.clone();
        let mut next_runtime = runtime.clone();
        let mut blocked_subscriptions = self.blocked_subscriptions.write().await;
        for id in configs.keys() {
            if !prepared.configs.contains_key(id) {
                next_adapters.remove(id);
                next_runtime.remove_dynamic_transit_proxy(id);
            }
        }
        for (id, adapter) in &prepared.adapters {
            let mut status = next_runtime.transit_proxy(id).cloned().unwrap_or_default();
            status.state = if prepared.configs[id]
                .source
                .as_ref()
                .is_some_and(|source| blocked_subscriptions.contains(&source.subscription))
            {
                RuntimeNodeState::Draining
            } else {
                RuntimeNodeState::Ready
            };
            status.capabilities = adapter_capabilities(adapter.as_ref(), &prepared.configs[id]);
            status.selection_score = status.selection_score.max(1);
            next_runtime.set_transit_proxy(id.clone(), status);
            next_adapters.insert(id.clone(), Arc::clone(adapter));
        }
        let next_policies = prepared.compiled.traffic_policies();
        let retired: BTreeSet<_> = prepared
            .outcome
            .changed
            .iter()
            .chain(prepared.outcome.removed.iter())
            .cloned()
            .collect();
        let mut guarded_paths = Vec::new();
        if !retired.is_empty() {
            for slot in self.sessions.values() {
                let session = slot.session_handle().await;
                guarded_paths.push((
                    session,
                    slot.transit_paths.lock().await,
                    slot.draining_paths.lock().await,
                    slot.eligible_transits.lock().await,
                ));
            }
        }
        if let Some(visibility) = before_commit()? {
            // An absent source is deleted. Mark it unavailable before the
            // new graph is published; a concurrent old worker cannot revive it.
            for (id, state) in &visibility {
                if !state.enabled || state.source_changed {
                    blocked_subscriptions.insert(id.clone());
                }
            }
            for config in prepared.configs.values().chain(dynamic.values()) {
                let Some(source) = config
                    .source
                    .as_ref()
                    .filter(|source| source.source_type != "static")
                else {
                    continue;
                };
                let enabled = visibility
                    .get(&source.subscription)
                    .is_some_and(|state| state.enabled)
                    && !blocked_subscriptions.contains(&source.subscription);
                if !enabled {
                    blocked_subscriptions.insert(source.subscription.clone());
                    probes.cancel(&config.id);
                }
                if let Some(mut status) = next_runtime.transit_proxy(&config.id).cloned() {
                    if !enabled {
                        status.state = RuntimeNodeState::Draining;
                    } else if prepared.adapters.contains_key(&config.id) {
                        status.state = RuntimeNodeState::Ready;
                    }
                    next_runtime.set_transit_proxy(config.id.clone(), status);
                }
            }
        }
        probes.configure(prepared.probe);
        *configs = prepared.configs;
        *adapters = next_adapters;
        *runtime = next_runtime;
        *policies = next_policies;
        *compiled = prepared.compiled;
        self.generation.store(
            prepared.outcome.generation,
            std::sync::atomic::Ordering::Release,
        );
        for id in &retired {
            probes.forget(id);
        }
        while retirement.try_join_next().is_some() {}
        if !retired.is_empty() {
            for slot in self.sessions.values() {
                let mut history = slot.transit_history.lock().await;
                for id in &retired {
                    history.forget(id);
                }
            }
        }
        for (session, mut paths, mut draining, mut eligible) in guarded_paths {
            for id in &retired {
                let path_ids = paths.remove(id).unwrap_or_default();
                eligible.remove(id);
                for path_id in path_ids {
                    draining.remove(&path_id);
                    if let Some(session) = session.as_ref() {
                        let session = Arc::clone(session);
                        retirement.spawn(async move {
                            let _ =
                                timeout(Duration::from_secs(1), session.drain_path(path_id)).await;
                            tokio::time::sleep(STATIC_PATH_DRAIN_TIMEOUT).await;
                            let _ =
                                timeout(Duration::from_secs(1), session.close_path(path_id)).await;
                        });
                    }
                }
            }
        }
        Ok(prepared.outcome)
    }

    pub fn policy_generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Acquire)
    }

    pub async fn configure_node_probe(
        &self,
        config: Option<crate::TransitProbeConfig>,
    ) -> Result<(), DataPlaneError> {
        if config.as_ref().is_some_and(|config| !config.valid()) {
            return Err(DataPlaneError::InvalidProbeConfig);
        }
        self.probes.lock().await.configure(config);
        Ok(())
    }

    /// Runs scheduled probes until the caller drops this future at shutdown.
    pub async fn run_node_probes(&self) {
        let mut policies = self.probes.lock().await.config.subscribe();
        loop {
            let interval = policies
                .borrow_and_update()
                .as_ref()
                .map(|policy| policy.interval);
            let Some(interval) = interval else {
                if policies.changed().await.is_err() {
                    return;
                }
                continue;
            };
            tokio::select! {
                biased;
                _ = policies.changed() => {},
                () = self.probe_on_interval(interval, outbound::network_changes()) => return,
            }
        }
    }

    async fn probe_on_interval(
        &self,
        interval: Duration,
        mut networks: Option<tokio::sync::watch::Receiver<NetworkPlan>>,
    ) {
        // Keep one schedule across outages. A missed interval permits one
        // batch on recovery, never a burst or a reset on every plan update.
        let mut timer = tokio::time::interval(interval);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let online = async {
                loop {
                    tokio::select! {_ = timer.tick()=>{}, _ = self.probe_request.notified()=>{}}
                    self.probe_transits().await;
                }
            };
            let Some(link) = networks.as_mut() else {
                return online.await;
            };
            if link.wait_for(|plan| plan.primary.is_some()).await.is_err() {
                return;
            }
            tokio::select! {
                biased;
                offline = link.wait_for(|plan| plan.primary.is_none()) => {
                    if offline.is_err() {
                        return;
                    }
                }
                () = online => return,
            }
        }
    }

    pub async fn probe_transits(&self) {
        let Ok(_running) = self.probe_running.try_lock() else {
            return;
        };
        let (config, candidates) = {
            let _configuration = self.configuration_gate.read().await;
            let mut probes = self.probes.lock().await;
            let Some(config) = probes.config.borrow().clone() else {
                return;
            };
            let adapters: Vec<_> = self
                .transit_adapters
                .read()
                .await
                .iter()
                .map(|(id, adapter)| (id.clone(), Arc::clone(adapter)))
                .collect();
            let runtime = self.runtime.read().await;
            let adapters: Vec<_> = adapters
                .into_iter()
                .filter(|(id, _)| {
                    runtime.transit_proxy(id).is_some_and(|status| {
                        matches!(
                            status.state,
                            RuntimeNodeState::Ready | RuntimeNodeState::Degraded
                        )
                    })
                })
                .collect();
            drop(runtime);
            if adapters.is_empty() {
                return;
            }
            let start = probes.cursor % adapters.len();
            let admissions = self.dynamic_admissions.read().await;
            let candidates: Vec<_> = adapters
                .iter()
                .cycle()
                .skip(start)
                .take(config.max_nodes_per_batch.min(adapters.len()))
                .map(|(id, adapter)| crate::node_probe::ProbeCandidate {
                    id: id.clone(),
                    adapter: Arc::clone(adapter),
                    admission: admissions.get(id).map(|admission| admission.revocation()),
                    cancelled: probes.arm(id),
                })
                .collect();
            probes.cursor = (start + candidates.len()) % adapters.len();
            (config, candidates)
        };
        let expected: BTreeMap<_, _> = candidates
            .iter()
            .map(|candidate| {
                (
                    candidate.id.clone(),
                    (Arc::clone(&candidate.adapter), candidate.admission.clone()),
                )
            })
            .collect();
        let results = crate::node_probe::probe_batch(config.clone(), candidates).await;
        let _configuration = self.configuration_gate.read().await;
        let current = self.transit_adapters.read().await;
        let runtime = self.runtime.read().await;
        let mut probes = self.probes.lock().await;
        probes.finish_batch();
        if probes.config.borrow().as_ref() != Some(&config) {
            return;
        }
        for (id, outcome) in results {
            if current.get(&id).zip(expected.get(&id)).is_some_and(
                |(current, (expected, admission))| {
                    Arc::ptr_eq(current, expected)
                        && admission.as_ref().is_none_or(|token| token.is_valid())
                },
            ) && runtime.transit_proxy(&id).is_some_and(|status| {
                matches!(
                    status.state,
                    RuntimeNodeState::Ready | RuntimeNodeState::Degraded
                )
            }) {
                probes.record(id, outcome, config.window_size);
            }
        }
    }

    pub async fn transit_observations(
        &self,
    ) -> BTreeMap<TransitProxyId, crate::TransitProbeObservation> {
        let _configuration = self.configuration_gate.read().await;
        let runtime = self.runtime.read().await;
        let static_configs = self.transit_configs.read().await;
        let dynamic_configs = self.dynamic_transit_configs.read().await;
        let adapters = self.transit_adapters.read().await;
        let nodes = static_configs
            .keys()
            .chain(dynamic_configs.keys())
            .map(|id| {
                (
                    id.clone(),
                    adapters.contains_key(id)
                        && runtime.transit_proxy(id).is_some_and(|status| {
                            matches!(
                                status.state,
                                RuntimeNodeState::Ready | RuntimeNodeState::Degraded
                            )
                        }),
                )
            })
            .collect::<Vec<_>>();
        self.probes.lock().await.observations(nodes)
    }

    #[cfg(test)]
    pub(crate) async fn register_dynamic_transit_adapter(
        &self,
        config: TransitProxyConfig,
        adapter: Arc<dyn TransitAdapter>,
        status: TransitProxyRuntimeStatus,
    ) -> DynamicTransitRegistration {
        let _configuration = self.configuration_gate.write().await;
        self.register_dynamic_transit_inner(config, adapter, status, None)
            .await
    }

    pub async fn register_verified_dynamic_transit_adapter(
        &self,
        config: TransitProxyConfig,
        admission: ValidatedTransitAdapter,
        status: TransitProxyRuntimeStatus,
    ) -> DynamicTransitRegistration {
        let _configuration = self.configuration_gate.write().await;
        let adapter = admission.adapter();
        self.register_dynamic_transit_inner(config, adapter, status, Some(admission))
            .await
    }

    async fn register_dynamic_transit_inner(
        &self,
        config: TransitProxyConfig,
        adapter: Arc<dyn TransitAdapter>,
        mut status: TransitProxyRuntimeStatus,
        admission: Option<ValidatedTransitAdapter>,
    ) -> DynamicTransitRegistration {
        if self.transit_configs.read().await.contains_key(&config.id) {
            return DynamicTransitRegistration::StaticConflict;
        }
        if admission
            .as_ref()
            .is_some_and(|value| !value.matches_config(&config))
        {
            return DynamicTransitRegistration::StaleAdmission;
        }
        if !adapter.supports_udp() || config.options.udp == Some(false) {
            status.capabilities.remove(&FlowProtocol::Udp);
        }
        if !adapter.supports_tcp() {
            status.capabilities.remove(&FlowProtocol::Tcp);
        }
        let previous = self
            .dynamic_admissions
            .read()
            .await
            .get(&config.id)
            .cloned();
        let identity_changed = previous.as_ref().is_some_and(|old| {
            admission
                .as_ref()
                .is_none_or(|next| !old.same_connection(next))
        });
        let same_admission = previous
            .as_ref()
            .zip(admission.as_ref())
            .is_some_and(|(old, next)| old.revocation().same(&next.revocation()));
        let mut path_draining = false;
        for slot in self.sessions.values() {
            if slot
                .draining_paths
                .lock()
                .await
                .values()
                .any(|(id, _)| id == &config.id)
            {
                path_draining = true;
                break;
            }
        }
        if identity_changed || path_draining {
            self.retire_replaced_transit_paths_inner(std::slice::from_ref(&config.id))
                .await;
        }
        let blocked = self.subscription_is_blocked(&config).await;
        if blocked {
            status.state = RuntimeNodeState::Draining;
            if let Some(admission) = &admission {
                admission.revocation().revoke();
            }
        }
        let id = config.id.clone();
        if !same_admission || blocked {
            self.probes.lock().await.forget(&id);
        }
        let mut configs = self.dynamic_transit_configs.write().await;
        let mut adapters = self.transit_adapters.write().await;
        let mut admissions = self.dynamic_admissions.write().await;
        let mut runtime = self.runtime.write().await;
        if let Some(current) = runtime.transit_proxy(&id) {
            status.labels.clone_from(&current.labels);
            status.tags.clone_from(&current.tags);
            if same_admission {
                status.selection_score = current.selection_score;
            }
        }
        if let Some(previous) = admissions.remove(&id)
            && admission
                .as_ref()
                .is_none_or(|next| !previous.revocation().same(&next.revocation()))
        {
            previous.revocation().revoke();
        }
        if let Some(admission) = admission {
            admissions.insert(id.clone(), admission);
        }
        configs.insert(id.clone(), config.clone());
        adapters.insert(id, adapter);
        runtime.set_dynamic_transit_proxy(config, status);
        if blocked {
            DynamicTransitRegistration::SourceBlocked
        } else {
            DynamicTransitRegistration::Registered
        }
    }

    pub async fn publish_dynamic_transit_status(
        &self,
        config: TransitProxyConfig,
        status: TransitProxyRuntimeStatus,
    ) {
        let _configuration = self.configuration_gate.write().await;
        self.publish_dynamic_status_inner(config, status).await;
    }

    async fn publish_dynamic_status_inner(
        &self,
        config: TransitProxyConfig,
        mut status: TransitProxyRuntimeStatus,
    ) {
        if self.transit_configs.read().await.contains_key(&config.id) {
            return;
        }
        // Status-only publication never admits a node; readiness requires a
        // validated adapter registration with its bound admission token.
        if matches!(
            status.state,
            RuntimeNodeState::Ready | RuntimeNodeState::Degraded
        ) {
            status.state = RuntimeNodeState::Down;
            status.capabilities.clear();
        }
        if self.subscription_is_blocked(&config).await {
            status.state = RuntimeNodeState::Draining;
        }
        if status.state != RuntimeNodeState::Ready
            && self
                .dynamic_admissions
                .read()
                .await
                .contains_key(&config.id)
        {
            self.retire_replaced_transit_paths_inner(std::slice::from_ref(&config.id))
                .await;
        }
        if status.state != RuntimeNodeState::Ready {
            self.probes.lock().await.cancel(&config.id);
        }
        let mut configs = self.dynamic_transit_configs.write().await;
        let admissions = self.dynamic_admissions.read().await;
        let mut runtime = self.runtime.write().await;
        if let Some(current) = runtime.transit_proxy(&config.id) {
            status.labels.clone_from(&current.labels);
            status.tags.clone_from(&current.tags);
        }
        if status.state != RuntimeNodeState::Ready
            && let Some(admission) = admissions.get(&config.id)
        {
            admission.revocation().revoke();
        }
        configs.insert(config.id.clone(), config.clone());
        runtime.set_dynamic_transit_proxy(config, status);
    }

    async fn subscription_is_blocked(&self, config: &TransitProxyConfig) -> bool {
        let blocked = self.blocked_subscriptions.read().await;
        config
            .source
            .as_ref()
            .is_some_and(|source| blocked.contains(&source.subscription))
    }

    /// Runs a durable control mutation while new flow selection and dynamic
    /// publication are fenced. All async locks are acquired before `commit`,
    /// so cancellation cannot interrupt a successful commit before its new
    /// visibility takes effect. The returned visibility must reflect current
    /// durable state, including on idempotent replays.
    pub(crate) async fn subscription_transaction<T>(
        &self,
        subscription: &str,
        commit: impl FnOnce() -> (T, Option<bool>) + Send,
    ) -> T {
        let _configuration = self.configuration_gate.write().await;
        let static_configs = self.transit_configs.read().await;
        let dynamic_configs = self.dynamic_transit_configs.read().await;
        let mut blocked = self.blocked_subscriptions.write().await;
        let admissions = self.dynamic_admissions.read().await;
        let mut runtime = self.runtime.write().await;
        let mut probes = self.probes.lock().await;
        let (result, enabled) = commit();
        if let Some(enabled) = enabled
            && !enabled
        {
            blocked.insert(subscription.to_owned());
            for config in static_configs.values().chain(dynamic_configs.values()) {
                if config
                    .source
                    .as_ref()
                    .is_some_and(|source| source.subscription == subscription)
                    && let Some(mut status) = runtime.transit_proxy(&config.id).cloned()
                {
                    if let Some(admission) = admissions.get(&config.id) {
                        admission.revocation().revoke();
                    }
                    probes.cancel(&config.id);
                    status.state = RuntimeNodeState::Draining;
                    runtime.set_transit_proxy(config.id.clone(), status);
                }
            }
        }
        result
    }

    /// Releases a previously blocked source only after a worker has verified
    /// and refreshed its current full specification while holding the control
    /// dispatcher lock. Existing draining nodes are republished by the worker.
    pub async fn allow_subscription_after_refresh(&self, subscription: &str) -> bool {
        let _configuration = self.configuration_gate.write().await;
        self.release_subscription_inner(subscription).await
    }

    async fn release_subscription_inner(&self, subscription: &str) -> bool {
        let was_blocked = self
            .blocked_subscriptions
            .write()
            .await
            .remove(subscription);
        let static_configs = self.transit_configs.read().await;
        let adapters = self.transit_adapters.read().await;
        let mut runtime = self.runtime.write().await;
        for config in static_configs.values() {
            if config
                .source
                .as_ref()
                .is_some_and(|source| source.subscription == subscription)
                && adapters.contains_key(&config.id)
                && let Some(mut status) = runtime.transit_proxy(&config.id).cloned()
                && status.state == RuntimeNodeState::Draining
            {
                status.state = RuntimeNodeState::Ready;
                runtime.set_transit_proxy(config.id.clone(), status);
            }
        }
        was_blocked
    }

    /// Initializes visibility from durable control state before any listener
    /// accepts business flows. Runtime control mutations use the transaction
    /// above, not this startup convenience method.
    pub async fn initialize_subscription_visibility(&self, subscription: &str, enabled: bool) {
        self.subscription_transaction(subscription, || ((), Some(enabled)))
            .await;
    }

    pub async fn apply_transit_admin_metadata(
        &self,
        id: &TransitProxyId,
        labels: BTreeMap<String, String>,
        tags: BTreeSet<String>,
    ) -> bool {
        let _configuration = self.configuration_gate.read().await;
        let mut runtime = self.runtime.write().await;
        let Some(mut status) = runtime.transit_proxy(id).cloned() else {
            return false;
        };
        status.labels = labels;
        status.tags = tags;
        runtime.set_transit_proxy(id.clone(), status);
        true
    }

    pub(crate) async fn node_admin_transaction<T>(
        &self,
        id: &TransitProxyId,
        commit: impl FnOnce() -> (T, Option<crate::NodeAdminState>) + Send,
    ) -> T {
        let _configuration = self.configuration_gate.write().await;
        let mut runtime = self.runtime.write().await;
        let (result, admin) = commit();
        if let Some(admin) = admin
            && let Some(mut status) = runtime.transit_proxy(id).cloned()
        {
            status.labels = admin.labels;
            status.tags = admin.tags;
            runtime.set_transit_proxy(id.clone(), status);
        }
        result
    }

    pub async fn drain_transit(&self, id: &TransitProxyId) {
        let _configuration = self.configuration_gate.read().await;
        if !self
            .runtime
            .read()
            .await
            .transit_proxy(id)
            .is_some_and(|status| status.state == RuntimeNodeState::Draining)
        {
            return;
        }
        for slot in self.sessions.values() {
            let session = slot.session_handle().await;
            let path_ids = slot
                .transit_paths
                .lock()
                .await
                .get(id)
                .cloned()
                .unwrap_or_default();
            if let Some(session) = session {
                for path_id in path_ids {
                    if session.drain_path(path_id).await.is_ok() {
                        slot.draining_paths
                            .lock()
                            .await
                            .insert(path_id, (id.clone(), Instant::now()));
                    }
                }
            }
        }
    }

    /// Remove old Paths from future route eligibility before replacing the
    /// adapter behind an existing dynamic node identity.
    pub async fn retire_replaced_transit_paths(&self, ids: &[TransitProxyId]) {
        let _configuration = self.configuration_gate.write().await;
        self.retire_replaced_transit_paths_inner(ids).await;
    }

    /// Withdraw only identities affected by this refresh before replacing
    /// their cache and adapters. Other nodes keep their live admissions.
    pub async fn suspend_dynamic_transit(&self, ids: &[TransitProxyId]) {
        let _configuration = self.configuration_gate.write().await;
        {
            let admissions = self.dynamic_admissions.read().await;
            let mut runtime = self.runtime.write().await;
            let mut probes = self.probes.lock().await;
            for id in ids {
                if let Some(admission) = admissions.get(id) {
                    admission.revocation().revoke();
                    probes.forget(id);
                    if let Some(mut status) = runtime.transit_proxy(id).cloned() {
                        status.state = RuntimeNodeState::Draining;
                        runtime.set_transit_proxy(id.clone(), status);
                    }
                }
            }
        }
        self.retire_replaced_transit_paths_inner(ids).await;
    }

    async fn retire_replaced_transit_paths_inner(&self, ids: &[TransitProxyId]) {
        let mut retirement = self.retired_paths.lock().await;
        while retirement.try_join_next().is_some() {}
        for slot in self.sessions.values() {
            let mut session_guard = slot.session.lock().await;
            let session = session_guard
                .as_ref()
                .map(|session| Arc::clone(&session.handle));
            let mut paths = slot.transit_paths.lock().await;
            let mut draining = slot.draining_paths.lock().await;
            let mut eligible = slot.eligible_transits.lock().await;
            let mut history = slot.transit_history.lock().await;
            let mut removed_paths = BTreeSet::new();
            for id in ids {
                history.forget(id);
                let path_ids = paths.remove(id).unwrap_or_default();
                eligible.remove(id);
                for path_id in path_ids {
                    draining.remove(&path_id);
                    removed_paths.insert(path_id);
                }
            }
            drop(history);
            if let Some(session) = session {
                let ready = session.ready_path_ids();
                if !ready.is_empty() && ready.iter().all(|id| removed_paths.contains(id)) {
                    // The last drained Path cannot return its Session to
                    // Active; preserve the old actor for admitted flows and
                    // let the next open establish a fresh Session.
                    slot.retire(&mut session_guard);
                    self.admission_changes.mark(&slot.egress.id);
                    paths.clear();
                    draining.clear();
                    let requested = configured_path_baseline(&slot.egress);
                    let max_paths = slot.autoscaler.lock().await.config().max_paths;
                    let effective = requested.min(max_paths as u64) as usize;
                    *slot.path_target.lock().await = PathTargetState {
                        requested,
                        effective,
                        current: effective,
                    };
                    slot.reset_baseline_retry().await;
                    slot.autoscaler.lock().await.reset();
                }
                for path_id in removed_paths {
                    let session = Arc::clone(&session);
                    retirement.spawn(async move {
                        // The Path was removed from new-route eligibility
                        // above; existing admitted Streams may still use it
                        // until the grace period expires.
                        tokio::time::sleep(STATIC_PATH_DRAIN_TIMEOUT).await;
                        let _ = timeout(Duration::from_secs(1), session.drain_path(path_id)).await;
                        let _ = timeout(Duration::from_secs(1), session.close_path(path_id)).await;
                    });
                }
            }
        }
    }

    pub async fn transit_in_use(&self, id: &TransitProxyId) -> bool {
        for slot in self.sessions.values() {
            if slot.transit_paths.lock().await.contains_key(id)
                || slot
                    .draining_paths
                    .lock()
                    .await
                    .values()
                    .any(|(transit_id, _)| transit_id == id)
            {
                return true;
            }
        }
        false
    }

    pub async fn remove_dynamic_transit(&self, id: &TransitProxyId) {
        let _configuration = self.configuration_gate.write().await;
        let mut configs = self.dynamic_transit_configs.write().await;
        if !configs.contains_key(id) {
            return;
        }
        let mut adapters = self.transit_adapters.write().await;
        let mut admissions = self.dynamic_admissions.write().await;
        let mut runtime = self.runtime.write().await;
        let mut probes = self.probes.lock().await;
        configs.remove(id);
        adapters.remove(id);
        if let Some(admission) = admissions.remove(id) {
            admission.revocation().revoke();
        }
        runtime.remove_dynamic_transit_proxy(id);
        probes.forget(id);
        for slot in self.sessions.values() {
            slot.transit_history.lock().await.forget(id);
        }
    }

    pub fn dns_route_adapter(self: &Arc<Self>) -> Arc<dyn DnsRouteAdapter> {
        Arc::new(DataPlaneDnsAdapter {
            data_plane: Arc::clone(self),
        })
    }

    /// Establishes the configured Egress Path pool without synthesizing a
    /// business flow. Every Egress owns one common Transit binding and one
    /// minimum; route matches only decide which already-owned Session is used.
    pub async fn bootstrap_paths(&self) {
        let _configuration = self.configuration_gate.read().await;
        self.bootstrap_paths_inner().await;
    }

    async fn bootstrap_paths_inner(&self) {
        let sessions: Vec<_> = self
            .sessions
            .iter()
            .map(|(id, slot)| (id.clone(), Arc::clone(slot)))
            .collect();
        for (egress_id, slot) in sessions {
            if let Some(plan) = outbound::network_plan() {
                if slot.networks.lock().await.observe(plan) {
                    slot.reset_baseline_retry().await;
                }
                if plan.primary.is_none() {
                    outbound::report_network_state(egress_id.as_str(), "offline");
                    continue;
                }
            }
            let candidates = self.eligible_transits_for_egress(&slot.egress).await;
            {
                let mut eligible = slot.eligible_transits.lock().await;
                eligible.clear();
                eligible.extend(candidates.iter().cloned());
            }
            if !slot.baseline_attempt_due().await {
                continue;
            }
            if let Some(session) = slot.session_handle().await {
                if !session.admission_summary().closed {
                    continue;
                }
                // The last failed Path closes the Session before normal
                // maintenance can record it. Do this once before redial.
                let snapshot = session.snapshot();
                let mut paths = slot.transit_paths.lock().await;
                slot.transit_history.lock().await.observe(&paths, &snapshot);
                paths.retain(|_, ids| {
                    ids.retain(|id| {
                        snapshot.path_states.get(id) != Some(&pathchord_core::PathState::Failed)
                    });
                    !ids.is_empty()
                });
            }
            if candidates.is_empty() {
                slot.finish_baseline_attempt(false).await;
                continue;
            }
            let eligible = candidates.into_iter().collect();
            let plan = self.cold_candidates(&slot, &eligible, 1).await;
            let result = self
                .ensure_session_path(
                    &egress_id,
                    &plan[0],
                    BACKGROUND_PATH_CONNECT_TIMEOUT.min(self.path_connect_timeout),
                )
                .await;
            if result.is_err() && outbound::network_plan().is_some() {
                outbound::report_network_state(egress_id.as_str(), "unavailable");
            }
            slot.finish_baseline_attempt(result.is_ok()).await;
        }
    }

    pub async fn warmup(&self) {
        let _configuration = self.configuration_gate.read().await;
        self.bootstrap_paths_inner().await;
        // Existing Sessions still receive their low-frequency aggregate demand
        // sample and autoscaling decision after the unconditional bootstrap.
        for (egress_id, slot) in &self.sessions {
            let Some(owner) = slot.session.lock().await.clone() else {
                continue;
            };
            if let Some(plan) = outbound::network_plan()
                && !self.reconcile_networks(slot, plan).await
            {
                continue;
            }
            let summary = owner.handle.admission_summary();
            if summary.closed {
                continue;
            }
            // A long-lived single Path would otherwise lose all tickets after
            // the TLS lifetime. The store throttles replenishment requests.
            if summary.ready_paths > 0
                && owner.tls.capabilities & CAPABILITY_SESSION_SUSPEND != 0
                && owner.tls.tickets.needs_refill()
            {
                owner.handle.request_tls_tickets();
            }
            let snapshot = Some(owner.handle.snapshot());
            let total_bytes = snapshot.as_ref().map_or(0, |snapshot| {
                snapshot.bytes_sent.saturating_add(snapshot.bytes_received)
            });
            let now = Instant::now();
            let mut sample = slot.maintenance_sample.lock().await;
            let elapsed_ms = now
                .duration_since(sample.0)
                .as_millis()
                .max(1)
                .min(u128::from(u64::MAX)) as u64;
            let demand_bps = if elapsed_ms >= 1_000 {
                let demand_bps = total_bytes
                    .saturating_sub(sample.1)
                    .saturating_mul(8)
                    .saturating_mul(1_000)
                    / elapsed_ms;
                *sample = (now, total_bytes);
                demand_bps
            } else {
                0
            };
            drop(sample);
            let directional = snapshot.as_ref().and_then(|snapshot| {
                (!snapshot.path_quality.is_empty()).then(|| {
                    snapshot
                        .path_quality
                        .iter()
                        .filter(|(path_id, _)| snapshot.ready_path_ids.contains(path_id))
                        .map(|(_, quality)| quality)
                        .fold(
                            (0_u64, 0_u64, 0_u64, 0_u64),
                            |(up_demand, down_demand, up_capacity, down_capacity), path| {
                                (
                                    up_demand.saturating_add(path.upstream_throughput_bps),
                                    down_demand.saturating_add(path.downstream_throughput_bps),
                                    up_capacity.saturating_add(
                                        path.upstream_effective_capacity_bps
                                            .unwrap_or(path.effective_capacity_bps),
                                    ),
                                    down_capacity.saturating_add(
                                        path.downstream_effective_capacity_bps
                                            .unwrap_or(path.effective_capacity_bps),
                                    ),
                                )
                            },
                        )
                })
            });
            let input = AutoscaleInput {
                demand_bps,
                effective_capacity_bps: snapshot.as_ref().map_or(0, |snapshot| {
                    snapshot
                        .egress_status
                        .as_ref()
                        .map(|status| {
                            if status.report.effective_capacity_bps > 0 {
                                status.report.effective_capacity_bps
                            } else {
                                status.report.configured_capacity_bps
                            }
                        })
                        .unwrap_or(snapshot.egress_aggregate_capacity_bps)
                }),
                upstream_demand_bps: directional.map(|values| values.0),
                downstream_demand_bps: directional.map(|values| values.1),
                upstream_capacity_bps: directional.map(|values| values.2),
                downstream_capacity_bps: directional.map(|values| values.3),
                ready_paths: snapshot
                    .as_ref()
                    .map_or(0, |snapshot| snapshot.usable_paths),
                degraded_paths: snapshot
                    .as_ref()
                    .map_or(0, |snapshot| snapshot.degraded_paths),
                target_path_count: None,
                hard_available: snapshot.as_ref().is_none_or(|snapshot| {
                    snapshot.egress_status.as_ref().is_none_or(|status| {
                        !status.fresh
                            || (status.report.connected
                                && !matches!(
                                    status.report.service_state,
                                    pathchord_core::EgressServiceState::Down
                                ))
                    })
                }),
                admission_allowed: snapshot.as_ref().is_none_or(|snapshot| {
                    snapshot
                        .egress_status
                        .as_ref()
                        .is_none_or(|status| status.fresh && status.report.admission_allowed)
                }),
                quota_remaining: None,
                traffic_multiplier_basis_points: 10_000,
                incremental_capacity_bps: None,
                scheduling_overhead_bps: 0,
            };
            let now_ms = now
                .duration_since(slot.maintenance_epoch)
                .as_millis()
                .min(u128::from(u64::MAX)) as u64;
            let _ = self
                .maintain_egress_paths_inner(egress_id, input, now_ms)
                .await;
        }
    }

    pub async fn maintain_egress_paths(
        &self,
        egress_id: &EgressId,
        input: AutoscaleInput,
        now_ms: u64,
    ) -> Result<AutoscaleDecision, DataPlaneError> {
        let _configuration = self.configuration_gate.read().await;
        self.maintain_egress_paths_inner(egress_id, input, now_ms)
            .await
    }

    async fn maintain_egress_paths_inner(
        &self,
        egress_id: &EgressId,
        mut input: AutoscaleInput,
        now_ms: u64,
    ) -> Result<AutoscaleDecision, DataPlaneError> {
        let slot = self
            .sessions
            .get(egress_id)
            .ok_or(DataPlaneError::NoUsableRoute)?;
        let session = slot.session_handle().await;
        if let Some(session) = &session {
            let due: Vec<_> = slot
                .draining_paths
                .lock()
                .await
                .iter()
                .filter(|(_, (_, started))| started.elapsed() >= Duration::from_secs(5))
                .map(|(path_id, (transit_id, _))| (*path_id, transit_id.clone()))
                .collect();
            for (path_id, transit_id) in due {
                let _ = session.close_path(path_id).await;
                slot.draining_paths.lock().await.remove(&path_id);
                let mut transit_paths = slot.transit_paths.lock().await;
                if let Some(paths) = transit_paths.get_mut(&transit_id) {
                    paths.remove(&path_id);
                    if paths.is_empty() {
                        transit_paths.remove(&transit_id);
                    }
                }
            }
            // A transport failure removes the Path from the Session actor
            // immediately, while the Ingress ownership index is intentionally
            // updated asynchronously. Reconcile that index before publishing
            // economics or planning a replacement; otherwise a stale Path ID
            // makes maintenance return PathClosed and skips the replacement.
            let observed = session.snapshot();
            let known_paths: BTreeSet<_> = observed
                .path_states
                .iter()
                .filter_map(|(path_id, state)| {
                    matches!(
                        state,
                        pathchord_core::PathState::Active
                            | pathchord_core::PathState::Degraded
                            | pathchord_core::PathState::Draining
                    )
                    .then_some(*path_id)
                })
                .collect();
            slot.draining_paths
                .lock()
                .await
                .retain(|path_id, _| known_paths.contains(path_id));
            let mut transit_paths = slot.transit_paths.lock().await;
            slot.transit_history
                .lock()
                .await
                .observe(&transit_paths, &observed);
            transit_paths.retain(|_, path_ids| {
                path_ids.retain(|path_id| known_paths.contains(path_id));
                !path_ids.is_empty()
            });
            drop(transit_paths);
            slot.path_endpoints
                .lock()
                .await
                .retain(|path_id, _| observed.path_lifecycles.contains_key(path_id));
            let snapshot = session.snapshot();
            if snapshot.state == SessionState::Suspended {
                // Status from a dead Path will age out. A join revalidates the
                // Session, it is not business admission. Keep terminal hard
                // failures disallowed and defer all capacity adjustments.
                let added = if input.hard_available {
                    self.refill_session_paths(slot, 1).await
                } else {
                    0
                };
                return Ok(if added == 0 {
                    AutoscaleDecision::Hold
                } else {
                    AutoscaleDecision::Add { count: added }
                });
            }
            let usable_paths = snapshot.usable_paths;
            input.ready_paths = usable_paths;
            let max_paths = slot.autoscaler.lock().await.config().max_paths;
            let requested = configured_path_baseline(&slot.egress);
            let effective = requested.min(max_paths as u64) as usize;
            let demand_target = demand_required_path_count(input, usable_paths, max_paths);
            let aggregate_floor = if outbound::network_plan().is_some_and(network::aggregating) {
                2
            } else {
                1
            };
            let target = effective
                .max(demand_target)
                .max(aggregate_floor)
                .min(max_paths);
            input.target_path_count = Some(target);
            let mut target_state = slot.path_target.lock().await;
            target_state.requested = requested;
            target_state.effective = effective;
            target_state.current = target;
            drop(target_state);
            let paths = slot.transit_paths.lock().await.clone();
            let runtime = self.runtime.read().await;
            let economics: BTreeMap<_, _> = paths
                .keys()
                .filter_map(|id| {
                    runtime
                        .transit_proxy(id)
                        .cloned()
                        .map(|status| (id.clone(), status))
                })
                .collect();
            drop(runtime);
            for (transit_id, path_ids) in &paths {
                let observed = economics.get(transit_id);
                let quota_remaining = match (
                    input.quota_remaining,
                    observed.and_then(|status| status.quota_remaining),
                ) {
                    (Some(egress), Some(provider)) => Some(egress.min(provider)),
                    (egress, provider) => egress.or(provider),
                };
                let multiplier = observed
                    .and_then(|status| status.traffic_multiplier_basis_points)
                    .unwrap_or(10_000);
                let traffic_multiplier_basis_points =
                    (u64::from(input.traffic_multiplier_basis_points)
                        .saturating_mul(u64::from(multiplier))
                        / 10_000)
                        .clamp(1, u64::from(u32::MAX)) as u32;
                for path_id in path_ids {
                    if let Err(error) = session
                        .update_path_economic_status(
                            *path_id,
                            PathEconomicStatus {
                                hard_available: input.hard_available,
                                quota_remaining,
                                traffic_multiplier_basis_points,
                            },
                        )
                        .await
                    {
                        if matches!(
                            &error,
                            SessionRuntimeError::PathClosed
                                | SessionRuntimeError::Multipath(
                                    pathchord_path::MultipathError::UnknownPath(_)
                                )
                        ) {
                            continue;
                        }
                        return Err(error.into());
                    }
                }
            }
        }
        let minimum = configured_minimum_paths(&slot.egress);
        let effective = slot.path_target.lock().await.effective;
        let target = input.target_path_count.unwrap_or(effective).max(effective);
        let deficit = effective.saturating_sub(input.ready_paths);
        let below_overhead = input
            .incremental_capacity_bps
            .is_some_and(|capacity| capacity < input.scheduling_overhead_bps);
        let can_add = input.hard_available && input.admission_allowed && !below_overhead;
        if deficit > 0 && can_add {
            let added = self.refill_session_paths(slot, effective).await;
            return Ok(if added == 0 {
                AutoscaleDecision::Hold
            } else {
                AutoscaleDecision::Add { count: added }
            });
        }
        // Losing one relationship can leave the full target on a single
        // survivor. Repair that loss without waiting for a numeric deficit.
        if can_add && target >= 2 && input.ready_paths == target {
            let added = self.refill_session_paths(slot, target).await;
            if added > 0 {
                return Ok(AutoscaleDecision::Add { count: added });
            }
        }
        {
            let mut last = slot.last_autoscale_decision.lock().await;
            if last.elapsed() < AUTOSCALE_DECISION_INTERVAL {
                return Ok(AutoscaleDecision::Hold);
            }
            *last = Instant::now();
        }
        let decision = slot.autoscaler.lock().await.evaluate(input, now_ms);
        match decision {
            AutoscaleDecision::Add { count } => {
                let added = self
                    .refill_session_paths(slot, input.ready_paths.saturating_add(count))
                    .await;
                return Ok(if added == 0 {
                    AutoscaleDecision::Hold
                } else {
                    AutoscaleDecision::Add { count: added }
                });
            }
            AutoscaleDecision::Drain { count } => {
                if let Some(session) = session {
                    let transit_paths = slot.transit_paths.lock().await.clone();
                    let draining_paths = slot.draining_paths.lock().await.clone();
                    let snapshot = session.snapshot();
                    let ready_paths: BTreeSet<_> =
                        snapshot.ready_path_ids.iter().copied().collect();
                    let preserve = slot.networks.lock().await.required_carriers(&ready_paths);
                    let minimum = if input.hard_available {
                        minimum.max(effective).max(target)
                    } else {
                        0
                    };
                    let mut remaining: BTreeSet<_> = ready_paths
                        .into_iter()
                        .filter(|id| !draining_paths.contains_key(id))
                        .collect();
                    let mut candidates = Vec::new();
                    let sources = self.transit_sources(&transit_paths).await;
                    for (id, transit_id) in drain_order(
                        &transit_paths,
                        &remaining,
                        minimum,
                        &sources,
                        &quality::drain_ranks(&remaining, &snapshot),
                    ) {
                        if candidates.len() == count || remaining.len() <= minimum {
                            break;
                        }
                        if preserve.contains(&id) || !remaining.remove(&id) {
                            continue;
                        }
                        if input.hard_available
                            && !remaining_capacity_suffices(
                                remaining
                                    .iter()
                                    .filter_map(|id| snapshot.path_quality.get(id))
                                    .filter(|path| path.exclusion_reason.is_none())
                                    .map(|path| {
                                        (
                                            path.upstream_effective_capacity_bps
                                                .unwrap_or(path.effective_capacity_bps),
                                            path.downstream_effective_capacity_bps
                                                .unwrap_or(path.effective_capacity_bps),
                                        )
                                    }),
                                input,
                            )
                        {
                            remaining.insert(id);
                            continue;
                        }
                        candidates.push((id, transit_id));
                    }
                    let count = candidates.len();
                    for (path_id, transit_id) in candidates {
                        session.drain_path(path_id).await?;
                        slot.transit_history
                            .lock()
                            .await
                            .drained(&transit_id, Instant::now());
                        slot.draining_paths
                            .lock()
                            .await
                            .insert(path_id, (transit_id, Instant::now()));
                    }
                    return Ok(if count == 0 {
                        AutoscaleDecision::Hold
                    } else {
                        AutoscaleDecision::Drain { count }
                    });
                }
                return Ok(AutoscaleDecision::Hold);
            }
            AutoscaleDecision::Hold => {}
        }
        Ok(decision)
    }

    async fn multipath_config_for(&self, policy_id: &TrafficPolicyId) -> MultipathConfig {
        let default = MultipathConfig::default();
        let policies = self.traffic_policies.read().await;
        let Some(policy) = policies.get(policy_id) else {
            return default;
        };
        // One fixed window lasts one second. Round down so a sub-byte budget
        // cannot accidentally permit more bits than the configured limit.
        let bits_to_bytes = |bits_per_second: u64| bits_per_second / 8;
        let configured_budget = bits_to_bytes(policy.session_replication_budget_bps);
        let replication_enabled = configured_budget > 0
            && matches!(
                policy.retransmission_replication,
                pathchord_policy::RetransmissionReplication::Allowed
            );
        let session_budget = if replication_enabled {
            configured_budget
        } else {
            0
        };
        MultipathConfig {
            traffic_class: None,
            session_replication_budget_bytes: session_budget,
            default_stream_replication_budget_bytes: session_budget,
            class_replication_budget_bytes: BTreeMap::new(),
            retransmission_replication_enabled: replication_enabled,
            require_fresh_status_report: true,
            ..default
        }
    }

    async fn session_replication_budget_bytes(&self, slot: &SessionSlot) -> u64 {
        if let Some(budget) = *slot.replication_budget_bytes.lock().await {
            return budget;
        }
        if let Some(config) = slot.session_policy.lock().await.clone() {
            let budget = config.session_replication_budget_bytes;
            *slot.replication_budget_bytes.lock().await = Some(budget);
            return budget;
        }
        let configured = match slot.egress.traffic_policy.as_ref() {
            Some(id) => self.traffic_policies.read().await.get(id).cloned(),
            None => None,
        };
        let budget = configured.map_or(
            pathchord_path::DEFAULT_SESSION_REPLICATION_BUDGET_BYTES_PER_SECOND,
            |policy| {
                if matches!(
                    policy.retransmission_replication,
                    pathchord_policy::RetransmissionReplication::Allowed
                ) {
                    policy.session_replication_budget_bps / 8
                } else {
                    0
                }
            },
        );
        *slot.replication_budget_bytes.lock().await = Some(budget);
        budget
    }

    async fn session_multipath_config(&self, slot: &SessionSlot) -> MultipathConfig {
        if let Some(config) = slot.session_policy.lock().await.clone() {
            return config;
        }
        let mut config = match slot.egress.traffic_policy.as_ref() {
            Some(policy_id) => self.multipath_config_for(policy_id).await,
            None => MultipathConfig::default(),
        };
        config.minimum_usable_paths = configured_minimum_paths(&slot.egress);
        config.max_paths = slot.autoscaler.lock().await.config().max_paths;
        config.demand_key = None;
        *slot.session_policy.lock().await = Some(config.clone());
        config
    }

    async fn transit_sources<T: Sync>(
        &self,
        eligible: &BTreeMap<TransitProxyId, T>,
    ) -> TransitSources {
        let local = self.transit_configs.read().await;
        let dynamic = self.dynamic_transit_configs.read().await;
        eligible
            .keys()
            .filter_map(|id| {
                let config = local.get(id).or_else(|| dynamic.get(id))?;
                let source = config.source.as_ref()?;
                Some((id.clone(), source.subscription.clone()))
            })
            .collect()
    }

    async fn cold_candidates(
        &self,
        slot: &SessionSlot,
        eligible: &BTreeMap<TransitProxyId, u32>,
        count: usize,
    ) -> Vec<TransitProxyId> {
        let sources = self.transit_sources(eligible).await;
        let cursor = slot.warmup_cursor.fetch_add(1, Ordering::Relaxed);
        let ranks = self.transit_ranks(slot, eligible).await;
        plan_transit_candidates(
            eligible,
            &BTreeMap::new(),
            &sources,
            &ranks,
            count,
            cursor,
            false,
        )
    }

    async fn eligible_transits_for_egress(
        &self,
        egress: &EgressConfig,
    ) -> Vec<(TransitProxyId, u32)> {
        let runtime = self.runtime.read().await;
        let static_configs = self.transit_configs.read().await;
        let dynamic_configs = self.dynamic_transit_configs.read().await;
        let adapters = self.transit_adapters.read().await;
        static_configs
            .iter()
            .chain(dynamic_configs.iter())
            .filter_map(|(id, config)| {
                if id.namespace() != egress.id.namespace() {
                    return None;
                }
                let status = runtime.transit_proxy(id)?;
                if !matches!(
                    status.state,
                    RuntimeNodeState::Ready | RuntimeNodeState::Degraded
                ) {
                    return None;
                }
                let adapter = adapters.get(id)?;
                if !adapter_capabilities(adapter.as_ref(), config).contains(&FlowProtocol::Tcp)
                    || !selector_matches_transit(&egress.transit.require, config, status)
                    || egress
                        .transit
                        .reject_tags
                        .iter()
                        .any(|tag| config.tags.contains(tag) || status.tags.contains(tag))
                {
                    return None;
                }
                Some((id.clone(), config.weight))
            })
            .collect()
    }

    async fn existing_candidate_paths(
        &self,
        slot: &SessionSlot,
        candidate: &EgressRouteCandidate,
    ) -> Option<(Arc<IngressSessionHandle>, BTreeMap<PathId, u32>)> {
        let admitted = slot.session.lock().await.clone()?;
        if !self.egress_authorized(slot.egress.id.as_str(), admitted.fingerprint) {
            return None;
        }
        let session = admitted.handle;
        let ready = session.ready_path_ids();
        if ready.is_empty() {
            return None;
        }
        let paths = slot.transit_paths.lock().await;
        let mut eligible = BTreeMap::new();
        for transit in &candidate.transit_proxies {
            if let Some(path_ids) = paths.get(&transit.id) {
                for path_id in path_ids {
                    if ready.contains(path_id) {
                        eligible.insert(*path_id, transit.relationship_weight);
                    }
                }
            }
        }
        (!eligible.is_empty()).then_some((session, eligible))
    }

    async fn candidate_paths(
        &self,
        slot: &SessionSlot,
        candidate: &EgressRouteCandidate,
    ) -> Result<(Arc<IngressSessionHandle>, BTreeMap<PathId, u32>), DataPlaneError> {
        // Do not dial every provider node on the business request's critical
        // path. Existing eligible Paths can carry the request immediately;
        // background maintenance owns reserve and capacity adjustments.
        if let Some(paths) = self.existing_candidate_paths(slot, candidate).await {
            return Ok(paths);
        }
        let count = candidate
            .transit_proxies
            .len()
            .min(MAX_EGRESS_DIAL_ATTEMPTS);
        let deadline = Instant::now() + self.path_connect_timeout;
        let mut last_error = DataPlaneError::NoUsableRoute;
        let eligible = candidate
            .transit_proxies
            .iter()
            .map(|t| (t.id.clone(), t.relationship_weight))
            .collect();
        let plan = self.cold_candidates(slot, &eligible, count).await;
        for (index, transit) in plan.iter().enumerate() {
            let budget =
                deadline.saturating_duration_since(Instant::now()) / (count - index) as u32;
            if budget.is_zero() {
                break;
            }
            match timeout(budget, self.ensure_session(&candidate.egress_id, transit)).await {
                Ok(Ok(_)) => {
                    if let Some(paths) = self.existing_candidate_paths(slot, candidate).await {
                        return Ok(paths);
                    }
                }
                Ok(Err(error)) => last_error = error,
                Err(_) => {
                    last_error =
                        TransitError::Connection("Egress Path connection timed out".into()).into();
                }
            }
        }
        Err(last_error)
    }

    /// An embedded host may prefer one admitted ordinary Proxy candidate.
    /// Evaluation still owns route admission, exclusions and failover limits.
    pub fn connection_provenance(&self) -> BTreeMap<String, ConnectionProvenance> {
        self.connection_provenance
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn record_connection_provenance(&self, context: &ConnectionContext, evaluation: &Evaluation) {
        let Some(id) = context.connection_id.as_ref() else {
            return;
        };
        let value = match evaluation {
            Evaluation::Direct { .. } => {
                ("direct".to_owned(), "fallback".to_owned(), None, Vec::new())
            }
            Evaluation::Reject { reason, .. } => {
                ("reject".to_owned(), format!("{reason:?}"), None, Vec::new())
            }
            Evaluation::Route(RoutePlan::Proxy(route)) => (
                "proxy".to_owned(),
                route.proxy_rule_id.as_str().to_owned(),
                Some(route.transit_proxy_id.as_str().to_owned()),
                Vec::new(),
            ),
            Evaluation::Route(RoutePlan::Egress(route)) => (
                "egress".to_owned(),
                route.egress_rule_id.as_str().to_owned(),
                route
                    .candidates
                    .first()
                    .and_then(|c| c.transit_proxies.first())
                    .map(|p| p.id.as_str().to_owned()),
                Vec::new(),
            ),
        };
        let mut values = self
            .connection_provenance
            .write()
            .unwrap_or_else(|e| e.into_inner());
        values.insert(id.clone(), value);
        while values.len() > 1024 {
            if let Some(first) = values.keys().next().cloned() {
                values.remove(&first);
            } else {
                break;
            }
        }
    }

    async fn update_provenance_paths(&self, context: &ConnectionContext) {
        let Some(id) = context.connection_id.as_ref() else {
            return;
        };
        let Some(selected) = self
            .connection_provenance
            .read()
            .ok()
            .and_then(|m| m.get(id).and_then(|v| v.2.clone()))
        else {
            return;
        };
        let mut path_ids = Vec::new();
        for session in self.session_snapshots().await {
            for (path_id, transit) in session.path_transit {
                if transit == selected {
                    path_ids.push(path_id.to_string());
                }
            }
        }
        if let Ok(mut values) = self.connection_provenance.write()
            && let Some(value) = values.get_mut(id)
        {
            value.3 = path_ids;
        }
    }

    pub fn set_preferred_proxy(&self, id: Option<TransitProxyId>) {
        *self
            .preferred_proxy
            .write()
            .unwrap_or_else(|e| e.into_inner()) = id;
    }

    /// Sets a temporary override for one ordinary Proxy rule. The override is
    /// held only by the running data plane and is cleared on restart.
    pub fn proxy_rule_runtime_snapshot(&self) -> Option<Vec<ProxyRuleRuntimeRow>> {
        let compiled = self.compiled.try_read().ok()?;
        let runtime = self.runtime.try_read().ok()?;
        Some(
            compiled
                .proxy_rule_ids()
                .into_iter()
                .map(|rule| {
                    let selected = runtime
                        .proxy_rule_override(&rule)
                        .map(|node| node.as_str().to_owned());
                    let candidates = compiled
                        .proxy_rule_candidates(&rule, &runtime, pathchord_policy::FlowProtocol::Tcp)
                        .into_iter()
                        .map(|id| id.as_str().to_owned())
                        .collect();
                    (rule.as_str().to_owned(), selected, candidates)
                })
                .collect(),
        )
    }

    pub fn set_proxy_rule_override(
        &self,
        rule_id: pathchord_policy::RuleId,
        node_id: Option<TransitProxyId>,
    ) -> bool {
        let Ok(mut runtime) = self.runtime.try_write() else {
            return false;
        };
        match node_id {
            Some(node) => runtime.set_proxy_rule_override(rule_id, node),
            None => runtime.clear_proxy_rule_override(&rule_id),
        }
        true
    }

    pub(crate) fn request_probe(&self) -> bool {
        if self
            .probes
            .try_lock()
            .is_ok_and(|p| p.config.borrow().is_some())
        {
            self.probe_request.notify_one();
            true
        } else {
            false
        }
    }
    pub(crate) fn preferred(&self) -> Option<TransitProxyId> {
        self.preferred_proxy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
    pub(crate) fn eligible(&self, id: &TransitProxyId) -> bool {
        self.transit_adapters
            .try_read()
            .is_ok_and(|a| a.contains_key(id))
            && self.runtime.try_read().is_ok_and(|runtime| {
                runtime.transit_proxy(id).is_some_and(|n| {
                    matches!(
                        n.state,
                        RuntimeNodeState::Ready | RuntimeNodeState::Degraded
                    )
                })
            })
    }
    pub fn set_device_routing(&mut self, routes: crate::DeviceRouting) {
        self.device_routing = Some(routes);
    }

    pub fn device_routing(&self) -> Option<&crate::DeviceRouting> {
        self.device_routing.as_ref()
    }

    async fn route_flow(&self, context: &PolicyContext) -> Evaluation {
        let matched = match &self.device_routing {
            Some(routes) => routes
                .match_flow(context)
                .await
                .map(|i| routes.rules.rule(i)),
            None => None,
        };
        let runtime = self.runtime.read().await;
        let compiled = self.compiled.read().await;
        let result = match matched {
            Some(rule) => compiled.evaluate_device(context, &runtime, rule),
            None => self.prefer_proxy(compiled.evaluate(context, &runtime)),
        };
        match &result {
            Evaluation::Route(RoutePlan::Egress(plan)) => self
                .payload
                .hit(format!("EgressRule/{}", plan.egress_rule_id.as_str())),
            Evaluation::Route(RoutePlan::Proxy(plan)) => self
                .payload
                .hit(format!("ProxyRule/{}", plan.proxy_rule_id.as_str())),
            _ => {}
        }
        result
    }

    fn prefer_proxy(&self, mut evaluation: Evaluation) -> Evaluation {
        if let Evaluation::Route(RoutePlan::Proxy(plan)) = &mut evaluation
            && let Some(id) = self
                .preferred_proxy
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            && let Some(index) = plan.candidates.iter().position(|candidate| candidate == id)
        {
            plan.candidates[..=index].rotate_right(1);
            plan.transit_proxy_id = id.clone();
        }
        evaluation
    }

    fn log_policy(&self, protocol: &'static str, evaluation: &Evaluation) {
        self.diagnostics.log(DiagnosticLevel::Debug, "flow_policy", || {
            let fields = match evaluation {
                Evaluation::Direct { generation } => serde_json::json!({
                    "route":"direct","generation":generation.get()
                }),
                Evaluation::Reject { generation, reason } => serde_json::json!({
                    "route":"reject","generation":generation.get(),"reason":format!("{reason:?}")
                }),
                Evaluation::Route(RoutePlan::Egress(route)) => serde_json::json!({
                    "route":"egress","generation":route.generation.get(),"rule":route.egress_rule_id.as_str(),
                    "eligible_egress_count":route.candidates.len()
                }),
                Evaluation::Route(RoutePlan::Proxy(route)) => serde_json::json!({
                    "route":"proxy","generation":route.generation.get(),"rule":route.proxy_rule_id.as_str(),
                    "transit_proxy_id":route.transit_proxy_id.as_str(),"eligible_transit_count":route.candidates.len()
                }),
            };
            serde_json::json!({"protocol":protocol,"decision":fields})
        });
    }

    pub async fn open_tcp(
        &self,
        context: &ConnectionContext,
    ) -> Result<BoxedLocalConnection, DataPlaneError> {
        let _configuration = self.configuration_gate.read().await;
        if self
            .shutting_down
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(DataPlaneError::ShuttingDown);
        }
        self.refresh_runtime().await;
        let policy_context = context.policy_context();
        let evaluation = self.route_flow(&policy_context).await;
        self.record_connection_provenance(context, &evaluation);
        self.log_policy("tcp", &evaluation);
        match evaluation {
            Evaluation::Direct { .. } => self.connect_direct(&policy_context).await.map(|stream| {
                self.payload
                    .tcp(stream, context.listener_id.as_str(), "direct".into())
            }),
            Evaluation::Reject { .. } => Err(DataPlaneError::PolicyRejected),
            Evaluation::Route(RoutePlan::Proxy(route)) => {
                let result = self.connect_proxy(&route, &policy_context).await;
                if result.is_ok() {
                    self.update_provenance_paths(context).await;
                }
                result
            }
            Evaluation::Route(RoutePlan::Egress(route)) => {
                let mut last_error = None;
                let mut route_error = None;
                for candidate in &route.candidates {
                    let Some(slot) = self.sessions.get(&candidate.egress_id) else {
                        continue;
                    };
                    {
                        let mut eligible = slot.eligible_transits.lock().await;
                        for transit in &candidate.transit_proxies {
                            eligible.insert(transit.id.clone(), transit.relationship_weight);
                        }
                    }
                    let (session, eligible) = match self.candidate_paths(slot, candidate).await {
                        Ok(paths) => paths,
                        Err(error) => {
                            route_error = Some(error);
                            continue;
                        }
                    };
                    let multipath_config = self.session_multipath_config(slot).await;
                    match session
                        .open_tcp_at_generation(
                            wire_target(&policy_context)?,
                            eligible,
                            multipath_config,
                            Some(self.policy_generation()),
                        )
                        .await
                    {
                        Ok(stream) => {
                            self.update_provenance_paths(context).await;
                            return Ok(self.payload.tcp(
                                Box::new(stream),
                                context.listener_id.as_str(),
                                format!("Egress/{}", candidate.egress_id.as_str()),
                            ));
                        }
                        Err(error) if retryable_pre_admission_stream_error(&error) => {
                            last_error = Some(error);
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                match last_error {
                    Some(error) => Err(DataPlaneError::Stream(error)),
                    None => Err(route_error.unwrap_or(DataPlaneError::NoUsableRoute)),
                }
            }
        }
    }

    pub async fn open_udp(
        &self,
        context: &ConnectionContext,
    ) -> Result<BoxedUdpFlowHandle, DataPlaneError> {
        let _configuration = self.configuration_gate.read().await;
        if self
            .shutting_down
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(DataPlaneError::ShuttingDown);
        }
        self.refresh_runtime().await;
        let mut policy_context = context.policy_context();
        policy_context.protocol = FlowProtocol::Udp;
        let evaluation = self.route_flow(&policy_context).await;
        self.record_connection_provenance(context, &evaluation);
        self.log_policy("udp", &evaluation);
        let route = match evaluation {
            Evaluation::Reject {
                reason: RejectReason::OrdinaryProxyCapability,
                ..
            } => return Err(DataPlaneError::NoUsableRoute),
            Evaluation::Reject { .. } => return Err(DataPlaneError::PolicyRejected),
            Evaluation::Direct { .. } => {
                let adapter =
                    DirectTransitAdapter::new("builtin-direct", self.path_connect_timeout);
                let datagram = adapter
                    .connect_udp(ConnectRequest {
                        destination: transit_target(&policy_context)?,
                    })
                    .await?;
                return Ok(self.payload.udp(
                    Box::new(crate::udp_flow::TransitUdpFlowHandle::new(datagram)),
                    context.listener_id.as_str(),
                    "direct".into(),
                ));
            }
            Evaluation::Route(RoutePlan::Proxy(route)) => {
                let result = self.connect_proxy_udp(&route, &policy_context).await;
                if result.is_ok() {
                    self.update_provenance_paths(context).await;
                }
                return result;
            }
            Evaluation::Route(RoutePlan::Egress(route)) => route,
        };
        let mut last_error = None;
        let mut route_error = None;
        for candidate in &route.candidates {
            let Some(slot) = self.sessions.get(&candidate.egress_id) else {
                continue;
            };
            {
                let mut eligible = slot.eligible_transits.lock().await;
                for transit in &candidate.transit_proxies {
                    eligible.insert(transit.id.clone(), transit.relationship_weight);
                }
            }
            let (session, eligible) = match self.candidate_paths(slot, candidate).await {
                Ok(paths) => paths,
                Err(error) => {
                    route_error = Some(error);
                    continue;
                }
            };
            let multipath_config = self.session_multipath_config(slot).await;
            match session
                .open_udp_routed_with_config(
                    wire_target(&policy_context)?,
                    eligible,
                    multipath_config,
                )
                .await
            {
                Ok(handle) => {
                    self.update_provenance_paths(context).await;
                    return Ok(self.payload.udp(
                        Box::new(handle),
                        context.listener_id.as_str(),
                        format!("Egress/{}", candidate.egress_id.as_str()),
                    ));
                }
                Err(error) if retryable_pre_admission_udp_error(&error) => {
                    last_error = Some(error);
                }
                Err(error) => return Err(error.into()),
            }
        }
        match last_error {
            Some(error) => Err(DataPlaneError::Udp(error)),
            None => Err(route_error.unwrap_or(DataPlaneError::NoUsableRoute)),
        }
    }

    pub async fn snapshot(&self) -> DataPlaneSnapshot {
        let mut snapshot = DataPlaneSnapshot {
            configured_egresses: self.sessions.len(),
            ..DataPlaneSnapshot::default()
        };
        for slot in self.sessions.values() {
            let session = slot.session_handle().await;
            let Some(session) = session else {
                continue;
            };
            let current = session.snapshot();
            if !current.closed {
                snapshot.sessions += 1;
                snapshot.ready_paths += current.ready_paths;
            }
            snapshot.streams += current.active_streams;
            snapshot.retained_outbound_bytes += current.retained_outbound_bytes;
            snapshot.bytes_sent = snapshot.bytes_sent.saturating_add(current.bytes_sent);
            snapshot.bytes_received = snapshot
                .bytes_received
                .saturating_add(current.bytes_received);
            snapshot.egress_aggregate_capacity_bps = snapshot
                .egress_aggregate_capacity_bps
                .max(current.egress_aggregate_capacity_bps);
            snapshot.path_quality.extend(current.path_quality);
        }
        snapshot
    }

    /// Per-Egress counters survive Session retirement but never store ticket identifiers.
    pub async fn suspension_totals(&self) -> BTreeMap<String, pathchord_path::SuspensionStats> {
        let mut totals = BTreeMap::new();
        for (id, slot) in &self.sessions {
            totals.insert(id.as_str().to_owned(), slot.suspension_totals().await);
        }
        totals
    }

    pub async fn session_snapshots(&self) -> Vec<DataPlaneSessionSnapshot> {
        let mut snapshots = Vec::new();
        for (egress_id, slot) in &self.sessions {
            let admitted = slot.session.lock().await.clone();
            if let Some(admitted) = admitted {
                let session_snapshot = admitted.handle.snapshot();
                if session_snapshot.closed {
                    continue;
                }
                let usable_paths = session_snapshot.usable_paths;
                let (requested, effective, current) = {
                    let target = slot.path_target.lock().await;
                    (target.requested, target.effective, target.current)
                };
                let shortfall = requested.saturating_sub(usable_paths as u64);
                let admission_blocked = session_snapshot
                    .egress_status
                    .as_ref()
                    .is_some_and(|status| status.fresh && !status.report.admission_allowed);
                let eligible_transit_count = slot.eligible_transits.lock().await.len();
                let path_transit = slot
                    .transit_paths
                    .lock()
                    .await
                    .iter()
                    .flat_map(|(transit, paths)| {
                        paths
                            .iter()
                            .map(move |path| (*path, transit.as_str().to_owned()))
                    })
                    .collect();
                let active_transit_count = active_transit_count(
                    &session_snapshot.path_states,
                    &path_transit,
                    &session_snapshot.standby_path_ids,
                );
                let connect_failed = slot.baseline_retry.lock().await.failures > 0;
                snapshots.push(DataPlaneSessionSnapshot {
                    admission_generation: admitted.generation,
                    reconnect_attempts: slot
                        .session_attempts
                        .load(Ordering::Relaxed)
                        .saturating_sub(1),
                    egress_id: egress_id.as_str().to_owned(),
                    session: session_snapshot,
                    minimum_usable_paths: configured_minimum_paths(&slot.egress),
                    requested_target_usable_paths: requested,
                    effective_target_usable_paths: effective,
                    target_path_count: current,
                    target_shortfall: shortfall,
                    target_shortfall_reason: baseline_shortfall_reason(
                        requested,
                        effective,
                        usable_paths,
                        admission_blocked,
                        eligible_transit_count == 0,
                        connect_failed,
                    ),
                    eligible_transit_count,
                    active_transit_count,
                    traffic_policy_id: slot
                        .egress
                        .traffic_policy
                        .as_ref()
                        .map(|id| id.as_str().to_owned()),
                    replication_cap_bps: (*slot.replication_budget_bytes.lock().await)
                        .map(|bytes| bytes.saturating_mul(8)),
                    path_transit,
                    path_endpoint: slot.path_endpoints.lock().await.clone(),
                    endpoint_states: slot.endpoint_states_snapshot().await,
                });
            }
        }
        snapshots
    }

    pub async fn shutdown(&self) -> Result<DataPlaneSnapshot, DataPlaneError> {
        self.shutting_down
            .store(true, std::sync::atomic::Ordering::Release);
        let mut retired = self.retired_paths.lock().await;
        retired.abort_all();
        while retired.join_next().await.is_some() {}
        drop(retired);
        for slot in self.sessions.values() {
            let session = slot.retire(&mut *slot.session.lock().await);
            if let Some(session) = session {
                shutdown_session(session.handle).await?;
            }
        }
        Ok(self.snapshot().await)
    }

    async fn connect_direct(
        &self,
        context: &PolicyContext,
    ) -> Result<BoxedLocalConnection, DataPlaneError> {
        let adapter = DirectTransitAdapter::new("builtin-direct", self.path_connect_timeout);
        let stream = adapter
            .connect(ConnectRequest {
                destination: transit_target(context)?,
            })
            .await?;
        Ok(Box::new(stream) as BoxedLocalConnection)
    }

    async fn connect_proxy(
        &self,
        route: &ProxyRoutePlan,
        context: &PolicyContext,
    ) -> Result<BoxedLocalConnection, DataPlaneError> {
        // `open_tcp` holds the configuration gate, so this ordered set and
        // its adapters belong to the same publication as the policy decision.
        // Only errors before connect returns are eligible for another attempt.
        let destination = transit_target(context)?;
        let candidates: Vec<_> = {
            let adapters = self.transit_adapters.read().await;
            route
                .candidates
                .iter()
                .take(MAX_ORDINARY_PROXY_ATTEMPTS)
                .map(|id| (id, adapters.get(id).cloned()))
                .collect()
        };
        let mut last_error = DataPlaneError::NoUsableRoute;
        let deadline = Instant::now() + self.path_connect_timeout;
        let total_candidates = candidates.len();
        for (index, (id, adapter)) in candidates.into_iter().enumerate() {
            let Some(adapter) = adapter else {
                last_error = DataPlaneError::TransitUnavailable(id.as_str().to_owned());
                continue;
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            let budget = remaining / (total_candidates - index) as u32;
            if budget.is_zero() {
                return Err(TransitError::Connection("connection timed out".into()).into());
            }
            match timeout(
                budget,
                adapter.connect(ConnectRequest {
                    destination: destination.clone(),
                }),
            )
            .await
            {
                Ok(Ok(stream)) => {
                    return Ok(self.payload.tcp(
                        Box::new(stream),
                        context.listener_id.as_str(),
                        format!("Proxy/{}", id.as_str()),
                    ));
                }
                Ok(Err(error)) => last_error = error.into(),
                Err(_) => {
                    last_error = TransitError::Connection("connection timed out".into()).into();
                }
            }
        }
        Err(last_error)
    }

    async fn connect_proxy_udp(
        &self,
        route: &ProxyRoutePlan,
        context: &PolicyContext,
    ) -> Result<BoxedUdpFlowHandle, DataPlaneError> {
        // Do not retry a datagram after an association has been returned: its
        // payload may already have reached the previous target.
        let destination = transit_target(context)?;
        let candidates: Vec<_> = {
            let configs = self.transit_configs.read().await;
            let dynamic = self.dynamic_transit_configs.read().await;
            let adapters = self.transit_adapters.read().await;
            route
                .candidates
                .iter()
                .take(MAX_ORDINARY_PROXY_ATTEMPTS)
                .map(|id| {
                    let disabled = configs
                        .get(id)
                        .or_else(|| dynamic.get(id))
                        .is_some_and(|config| config.options.udp == Some(false));
                    (id, disabled, adapters.get(id).cloned())
                })
                .collect()
        };
        let mut last_error = DataPlaneError::NoUsableRoute;
        let deadline = Instant::now() + self.path_connect_timeout;
        let total_candidates = candidates.len();
        for (index, (id, disabled, adapter)) in candidates.into_iter().enumerate() {
            if disabled {
                last_error = DataPlaneError::NoUsableRoute;
                continue;
            }
            let Some(adapter) = adapter else {
                last_error = DataPlaneError::TransitUnavailable(id.as_str().to_owned());
                continue;
            };
            if !adapter.supports_udp() {
                last_error = DataPlaneError::NoUsableRoute;
                continue;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let budget = remaining / (total_candidates - index) as u32;
            if budget.is_zero() {
                return Err(TransitError::Connection("connection timed out".into()).into());
            }
            match timeout(
                budget,
                adapter.connect_udp(ConnectRequest {
                    destination: destination.clone(),
                }),
            )
            .await
            {
                Ok(Ok(datagram)) => {
                    return Ok(self.payload.udp(
                        Box::new(crate::udp_flow::TransitUdpFlowHandle::new(datagram)),
                        context.listener_id.as_str(),
                        format!("Proxy/{}", id.as_str()),
                    ));
                }
                Ok(Err(error)) => last_error = error.into(),
                Err(_) => {
                    last_error = TransitError::Connection("connection timed out".into()).into();
                }
            }
        }
        Err(last_error)
    }

    async fn ensure_session(
        &self,
        egress_id: &EgressId,
        transit_id: &TransitProxyId,
    ) -> Result<Arc<IngressSessionHandle>, DataPlaneError> {
        self.ensure_session_path(egress_id, transit_id, self.path_connect_timeout)
            .await
            .map(|(session, _)| session)
    }

    async fn ensure_session_path(
        &self,
        egress_id: &EgressId,
        transit_id: &TransitProxyId,
        dial_timeout: Duration,
    ) -> Result<(Arc<IngressSessionHandle>, PathId), DataPlaneError> {
        if egress_id.namespace() != transit_id.namespace() {
            return Err(DataPlaneError::NoUsableRoute);
        }
        let slot = self
            .sessions
            .get(egress_id)
            .ok_or(DataPlaneError::NoUsableRoute)?;
        if !self
            .eligible_transits_for_egress(&slot.egress)
            .await
            .iter()
            .any(|(id, _)| id == transit_id)
        {
            return Err(DataPlaneError::TransitUnavailable(
                transit_id.as_str().to_owned(),
            ));
        }
        if !self
            .runtime
            .read()
            .await
            .transit_proxy(transit_id)
            .is_some_and(|status| {
                matches!(
                    status.state,
                    RuntimeNodeState::Ready | RuntimeNodeState::Degraded
                )
            })
        {
            return Err(DataPlaneError::TransitUnavailable(
                transit_id.as_str().to_owned(),
            ));
        }
        // Serialize attachment without holding the Session or Path-index
        // locks across a network dial. Observability and flows with an
        // existing eligible Path must remain responsive while a node stalls.
        let _dial = slot.dial_gate.lock().await;
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(DataPlaneError::ShuttingDown);
        }
        let existing = slot.session.lock().await.clone();
        if existing.as_ref().is_some_and(|s| {
            !s.handle.admission_summary().closed
                && !self.egress_authorized(egress_id.as_str(), s.fingerprint)
        }) {
            return Err(DataPlaneError::AdmissionRejected);
        }
        let now = Instant::now();
        let mut trust = slot.trust_failures.lock().await;
        if let Some(session) = existing.as_ref() {
            trust.observe(session.handle.admission_summary(), now);
        }
        if !trust.can_attempt(now) {
            return Err(DataPlaneError::NoUsableRoute);
        }
        drop(trust);
        if let Some(admitted) = existing.as_ref()
            && !admitted.handle.admission_summary().closed
        {
            let session = &admitted.handle;
            let session_snapshot = session.snapshot();
            if session_snapshot.state == SessionState::Suspended
                || (session_snapshot.usable_paths == 0
                    && !session_snapshot.standby_path_ids.is_empty())
            {
                // Only the maintenance owner may spend recovery tickets.
                return Err(DataPlaneError::NoUsableRoute);
            }
            let draining = slot.draining_paths.lock().await;
            let mut transit_paths = slot.transit_paths.lock().await;
            transit_paths.retain(|_, path_ids| {
                path_ids.retain(|path_id| {
                    session_snapshot.ready_path_ids.contains(path_id)
                        || session_snapshot.standby_path_ids.contains(path_id)
                        || draining.contains_key(path_id)
                });
                !path_ids.is_empty()
            });
            slot.path_endpoints
                .lock()
                .await
                .retain(|path_id, _| session_snapshot.path_lifecycles.contains_key(path_id));
            let ready_path = transit_paths.get(transit_id).and_then(|path_ids| {
                path_ids
                    .iter()
                    .find(|path_id| session_snapshot.ready_path_ids.contains(path_id))
                    .copied()
            });
            drop(transit_paths);
            drop(draining);
            if let Some(path_id) = ready_path {
                return Ok((Arc::clone(session), path_id));
            }
            if live_path_count(&session_snapshot) >= DEFAULT_MAX_SESSION_PATHS {
                return Err(
                    SessionRuntimeError::from(pathchord_path::MultipathError::PathLimit).into(),
                );
            }
            let path_id = PathId::new(random_u128()?);
            let (path, attribution) = self
                .dial_session_path(
                    slot,
                    transit_id,
                    PathIntent::Join(admitted),
                    path_id,
                    dial_timeout,
                )
                .await?;
            self.attach_session_path(slot, session, transit_id, path, attribution)
                .await?;
            return Ok((Arc::clone(session), path_id));
        }
        slot.retire(&mut *slot.session.lock().await);
        *slot.recovery_generation.lock().await = None;
        self.admission_changes.mark(egress_id);
        slot.transit_paths.lock().await.clear();
        slot.draining_paths.lock().await.clear();
        slot.path_endpoints.lock().await.clear();
        slot.networks.lock().await.clear_paths();
        let requested = configured_path_baseline(&slot.egress);
        let max_paths = slot.autoscaler.lock().await.config().max_paths;
        let effective = requested.min(max_paths as u64) as usize;
        *slot.path_target.lock().await = PathTargetState {
            requested,
            effective,
            current: effective,
        };
        *slot.replication_budget_bytes.lock().await = None;
        *slot.session_policy.lock().await = None;
        let _ = self.session_multipath_config(slot).await;
        slot.autoscaler.lock().await.reset();
        let now = Instant::now();
        *slot.maintenance_sample.lock().await = (now, 0);
        *slot.last_autoscale_decision.lock().await =
            now.checked_sub(AUTOSCALE_DECISION_INTERVAL).unwrap_or(now);
        slot.session_attempts.fetch_add(1, Ordering::Relaxed);
        let session_id = SessionId::new(random_u128()?);
        let path_id = PathId::new(random_u128()?);
        let pins = self.eligible_pins(&slot.egress)?;
        if pins.is_empty() {
            return Err(DataPlaneError::AdmissionRejected);
        }
        let (client, tickets) = self
            .identity
            .as_ref()
            .ok_or(DataPlaneError::InvalidIngressIdentity)?
            .client_config_with_tickets(
                Arc::new(PathTlsPins::from_fingerprints(pins.iter().copied())),
                false,
            )
            .map_err(|_| DataPlaneError::InvalidIngressIdentity)?;
        let mut tls = SessionTls {
            watcher: None,
            id: session_id,
            client,
            tickets,
            capabilities: TCP_CAPABILITY
                | UDP_CAPABILITY
                | CAPABILITY_SESSION_SUSPEND
                | if outbound::network_plan().is_some() {
                    CAPABILITY_PATH_USAGE
                } else {
                    0
                },
        };
        // The TLS dial carries the full handshake state. Keep it out of
        // the select tuple and the enclosing mobile recovery futures.
        let (path, attribution) = {
            let dial = Box::pin(self.dial_session_path(
                slot,
                transit_id,
                PathIntent::Bootstrap(&tls),
                path_id,
                dial_timeout,
            ));
            tokio::select! {
                biased;
                _ = self.wait_egress_withdrawal(egress_id.as_str(), &pins) =>
                    return Err(DataPlaneError::AdmissionRejected),
                result = dial => result?,
            }
        };
        let fingerprint = path.fingerprint;
        if !self.egress_authorized(egress_id.as_str(), fingerprint) {
            return Err(DataPlaneError::AdmissionRejected);
        }
        path.binding.check_current()?;
        tls.capabilities = path.admission.capabilities;
        // Keep the negotiated cap for subsequent joins, including a cellular
        // bootstrap that explicitly requested zero optional copies.
        *slot.replication_budget_bytes.lock().await =
            Some(path.admission.replication_budget_bytes_per_second);
        let endpoint = attribution.egress_endpoint_index;
        let changes = Arc::clone(&self.admission_changes);
        let changed_egress = egress_id.clone();
        let diagnostics = Some(SessionDiagnostics {
            history: Arc::clone(&self.diagnostics),
            egress_id: egress_id.as_str().to_owned(),
            attribution: Some(attribution),
        });
        let observer =
            Some(Box::new(move || changes.mark(&changed_egress)) as Box<dyn Fn() + Send + Sync>);
        let available = Arc::clone(&tls.tickets);
        let terminal = Arc::clone(&tls.tickets);
        let session = Arc::new(IngressSessionHandle::start_tls_with_recovery(
            path.stream,
            path.admission,
            diagnostics,
            observer,
            Arc::new(move || available.can_recover()),
            move || terminal.retire(),
        )?);
        let weight = slot
            .eligible_transits
            .lock()
            .await
            .get(transit_id)
            .copied()
            .unwrap_or(10_000)
            .clamp(1, 10_000) as u16;
        session
            .update_path_observation(
                path_id,
                MultipathPathObservation {
                    weight_basis_points: weight,
                    ..MultipathPathObservation::default()
                },
            )
            .await?;
        path.binding.check_current()?;
        slot.networks.lock().await.record(path_id, path.binding);
        let mut transit_paths = slot.transit_paths.lock().await;
        transit_paths.clear();
        transit_paths.insert(transit_id.clone(), BTreeSet::from([path_id]));
        drop(transit_paths);
        if let Some(endpoint) = endpoint {
            slot.record_path_endpoint(path_id, endpoint).await;
        }
        slot.reset_baseline_retry().await;
        {
            let mut owner = slot.session.lock().await;
            if self.shutting_down.load(Ordering::Acquire) {
                return Err(DataPlaneError::ShuttingDown);
            }
            tls.watcher =
                self.watch_egress(egress_id.as_str(), fingerprint, &session, &tls.tickets);
            if !self.egress_authorized(egress_id.as_str(), fingerprint) {
                tls.tickets.retire();
                return Err(DataPlaneError::AdmissionRejected);
            }
            *owner = Some(AdmittedSession {
                fingerprint,
                tls: Arc::new(tls),
                handle: Arc::clone(&session),
                generation: self.policy_generation(),
            });
        }
        self.admission_changes.mark(egress_id);
        self.mark_egress(egress_id, RuntimeNodeState::Ready, 1)
            .await;
        Ok((session, path_id))
    }

    async fn refill_session_paths(&self, slot: &SessionSlot, target: usize) -> usize {
        let _dial = slot.dial_gate.lock().await;
        if self.shutting_down.load(Ordering::Acquire) {
            return 0;
        }
        let Some(admitted) = slot.session.lock().await.clone() else {
            return 0;
        };
        if !self.egress_authorized(slot.egress.id.as_str(), admitted.fingerprint) {
            return 0;
        }
        let session = &admitted.handle;
        let snapshot = session.snapshot();
        let suspended = snapshot.state == SessionState::Suspended;
        if snapshot.closed
            || (!suspended
                && snapshot
                    .egress_status
                    .as_ref()
                    .is_some_and(|status| !status.fresh || !status.report.admission_allowed))
        {
            return 0;
        }
        if suspended {
            slot.begin_recovery(snapshot.session_id, snapshot.suspension.count)
                .await;
        }
        if !slot.baseline_attempt_due().await {
            return 0;
        }
        let deficit = target.saturating_sub(snapshot.usable_paths);
        let live = live_path_count(&snapshot);
        let slots = DEFAULT_MAX_SESSION_PATHS.saturating_sub(live);
        let restore_diversity = deficit == 0;
        if slots == 0 {
            return 0;
        }
        if restore_diversity
            && (target < 2
                || live != target
                || snapshot.egress_status.is_none()
                || Instant::now() < slot.diversity_retry.lock().await.next_attempt)
        {
            return 0;
        }
        let mut eligible: BTreeMap<_, _> = self
            .eligible_transits_for_egress(&slot.egress)
            .await
            .into_iter()
            .collect();
        if suspended && eligible.is_empty() {
            // No dial took place. A permitted network arriving during the
            // grace interval should not wait out a connection-failure timer.
            return 0;
        }
        let sources = self.transit_sources(&eligible).await;
        let ranks = self.transit_ranks(slot, &eligible).await;
        if restore_diversity {
            let runtime = self.runtime.read().await;
            let history = slot.transit_history.lock().await;
            let now = Instant::now();
            eligible.retain(|id, _| {
                history.can_probe_spare(id, now)
                    && runtime
                        .transit_proxy(id)
                        .is_some_and(|node| node.state == RuntimeNodeState::Ready)
            });
        }
        let retry_failed = !restore_diversity && slot.baseline_retry.lock().await.failures > 0;
        let current = slot.transit_paths.lock().await;
        let count = if suspended {
            // No refill until a Path commits. Avoid exhausting the inventory
            // on a simultaneous wave of speculative reconnects.
            1
        } else if restore_diversity {
            // At most one spare above the target. Never sacrifice a working
            // Path before a new relationship has authenticated.
            let represented: BTreeSet<_> = current.keys().map(|id| sources.get(id)).collect();
            let poor_carrier = current
                .keys()
                .any(|id| ranks.get(id).is_some_and(|rank| !rank.competitive()));
            eligible.retain(|id, _| {
                let rank = ranks[id];
                let quality_upgrade = poor_carrier && !rank.unknown;
                let diversity_probe = represented.len() < target
                    && (current.len() < target || !represented.contains(&sources.get(id)));
                rank.competitive()
                    && !current.contains_key(id)
                    && (quality_upgrade || diversity_probe)
            });
            if eligible.is_empty() {
                return 0;
            }
            1
        } else {
            refill_attempts(deficit, slots)
        };
        let start = slot.warmup_cursor.fetch_add(1, Ordering::Relaxed);
        // A source that is eligible but unreachable must not monopolize
        // repeated refill batches. After a failed pass, explore without
        // subscription priority until an authenticated Path is added.
        let candidates = plan_transit_candidates(
            &eligible,
            &current,
            &sources,
            &ranks,
            count,
            start,
            retry_failed,
        );
        drop(current);
        let mut dial_timeout = BACKGROUND_PATH_CONNECT_TIMEOUT.min(self.path_connect_timeout);
        if suspended {
            dial_timeout = dial_timeout.min(
                SESSION_SUSPEND_GRACE
                    .saturating_sub(Duration::from_millis(snapshot.suspension.duration_ms)),
            );
        }
        let admitted = &admitted;
        // Keep the original pass deadline. Starting every TLS handshake at
        // once can exhaust that deadline before the Session can service its Paths.
        let deadline = Instant::now() + dial_timeout;
        let mut pending = stream::iter(candidates.iter())
            .take_while(|_| std::future::ready(Instant::now() < deadline))
            .map(|transit| async move {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let path_id = PathId::new(random_u128()?);
                let (path, attribution) = self
                    .dial_session_path(
                        slot,
                        transit,
                        PathIntent::Join(admitted),
                        path_id,
                        remaining,
                    )
                    .await?;
                self.attach_session_path(slot, session, transit, path, attribution)
                    .await
            })
            .buffer_unordered(MAX_CONCURRENT_REFILL_HANDSHAKES);
        let mut added = 0;
        while let Some(result) = pending.next().await {
            if result.is_ok() {
                added += 1;
            }
        }
        if restore_diversity {
            // A failed optional join must never delay minimum-Path recovery.
            slot.diversity_retry.lock().await.finish(added > 0);
        } else {
            slot.finish_baseline_attempt(added > 0).await;
        }
        added
    }

    async fn attach_session_path(
        &self,
        slot: &SessionSlot,
        session: &IngressSessionHandle,
        transit: &TransitProxyId,
        path: DialedPath,
        attribution: PathAttribution,
    ) -> Result<(), DataPlaneError> {
        let path_id = path.admission.path_id;
        let endpoint = attribution.egress_endpoint_index;
        let weight = slot
            .eligible_transits
            .lock()
            .await
            .get(transit)
            .copied()
            .unwrap_or(10_000)
            .clamp(1, 10_000) as u16;
        let observation = MultipathPathObservation {
            weight_basis_points: weight,
            ..MultipathPathObservation::default()
        };
        if !self.egress_authorized(slot.egress.id.as_str(), path.fingerprint) {
            return Err(DataPlaneError::AdmissionRejected);
        }
        let claim = path.claim.ok_or(DataPlaneError::AdmissionRejected)?;
        let binding = path.binding;
        session
            .add_checked_tls_path_with_usage(
                path.stream,
                path.admission,
                observation,
                Some(attribution),
                binding.usage,
                move || claim.valid() && binding.check_current().is_ok(),
            )
            .await?;
        slot.networks.lock().await.record(path_id, binding);
        slot.transit_paths
            .lock()
            .await
            .entry(transit.clone())
            .or_default()
            .insert(path_id);
        if let Some(endpoint) = endpoint {
            slot.record_path_endpoint(path_id, endpoint).await;
        }
        self.mark_egress(
            &slot.egress.id,
            RuntimeNodeState::Ready,
            session.admission_summary().ready_paths as u32,
        )
        .await;
        Ok(())
    }

    async fn dial_session_path(
        &self,
        slot: &SessionSlot,
        transit_id: &TransitProxyId,
        intent: PathIntent<'_>,
        path_id: PathId,
        dial_timeout: Duration,
    ) -> Result<(DialedPath, PathAttribution), DataPlaneError> {
        let binding = PathBinding::primary()?;
        binding
            .run(self.dial_selected_path(slot, transit_id, intent, path_id, dial_timeout, binding))
            .await
    }

    async fn dial_selected_path(
        &self,
        slot: &SessionSlot,
        transit_id: &TransitProxyId,
        intent: PathIntent<'_>,
        path_id: PathId,
        dial_timeout: Duration,
        binding: PathBinding,
    ) -> Result<(DialedPath, PathAttribution), DataPlaneError> {
        let session_id = intent.tls().id;
        let (adapter, mut attribution) = {
            let configs = self.transit_configs.read().await;
            let dynamic = self.dynamic_transit_configs.read().await;
            let adapters = self.transit_adapters.read().await;
            let config = configs.get(transit_id).or_else(|| dynamic.get(transit_id));
            let label = |value: &str| {
                (!value.is_empty()
                    && value.len() <= 256
                    && !value.chars().any(char::is_control)
                    && !value.contains("://"))
                .then(|| value.to_owned())
            };
            let attribution = PathAttribution {
                transit_proxy_id: Some(transit_id.as_str().to_owned()),
                transit_proxy_name: config
                    .and_then(|c| c.labels.get("source.name"))
                    .and_then(|name| label(name))
                    .or_else(|| label(transit_id.resource_name())),
                transit_subscription_id: config
                    .and_then(|c| c.source.as_ref())
                    .and_then(|source| label(&source.subscription)),
                transit_protocol: config.and_then(|c| label(&c.protocol)),
                establishment_ms: None,
                egress_endpoint_index: None,
            };
            let adapter = adapters.get(transit_id).cloned().ok_or_else(|| {
                DataPlaneError::TransitUnavailable(transit_id.as_str().to_owned())
            })?;
            (adapter, attribution)
        };
        let deadline = Instant::now() + dial_timeout;
        let budget = self.session_replication_budget_bytes(slot).await;
        let (binding, replication_budget_bytes_per_second) = binding
            .negotiate(
                intent.tls().capabilities,
                matches!(intent, PathIntent::Bootstrap(_)),
                budget,
            )
            .map_err(|reason| {
                outbound::report_network_state(slot.egress.id.as_str(), reason);
                DataPlaneError::NoUsableRoute
            })?;
        let attach = TlsAttach {
            egress_id: slot.egress.id.resource_name().as_bytes().to_vec(),
            ingress_id: self.ingress_id.as_bytes().to_vec(),
            session_id,
            path_id,
            capabilities: intent.tls().capabilities,
            replication_budget_bytes_per_second,
        };
        let required_capabilities = if matches!(intent, PathIntent::Join(_)) {
            intent.tls().capabilities
        } else {
            (if slot.egress.capabilities.tcp {
                TCP_CAPABILITY
            } else {
                0
            }) | if slot.egress.capabilities.udp {
                UDP_CAPABILITY
            } else {
                0
            }
        };
        let mut last_error = None;
        for (endpoint_index, endpoint) in slot.endpoint_candidates() {
            binding.check_current()?;
            if let PathIntent::Join(admitted) = intent {
                let state = admitted.handle.admission_summary();
                if state.closed || !admitted.tls.tickets.has_ticket() {
                    if state.ready_paths > 0 {
                        admitted.handle.request_tls_tickets();
                    }
                    return Err(DataPlaneError::NoUsableRoute);
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let establishment_started = Instant::now();
            attribution.egress_endpoint_index = Some(endpoint_index);
            let observe = |stage, outcome, started: Instant| {
                self.diagnostics.log(if outcome == "success" { DiagnosticLevel::Debug } else { DiagnosticLevel::Warn }, "path_establishment", || serde_json::json!({
                    "stage": stage, "outcome": outcome, "elapsed_ms":started.elapsed().as_millis() as u64,
                    "session_id":session_id.to_string(),"path_id":path_id.to_string(),
                    "egress_id":slot.egress.id.as_str(),"transit":attribution.fields(),
                }));
            };
            let started = Instant::now();
            let io = match timeout(
                remaining,
                adapter.connect_path(ConnectRequest {
                    destination: TransitEndpoint {
                        host: endpoint.host.clone(),
                        port: endpoint.port,
                    },
                }),
            )
            .await
            {
                Ok(Ok(io)) => {
                    observe("transit_connect", "success", started);
                    io
                }
                Ok(Err(error)) => {
                    observe("transit_connect", "error", started);
                    slot.record_endpoint_attempt(endpoint_index, Some("connect_error"))
                        .await;
                    last_error = Some(DataPlaneError::Transit(error));
                    continue;
                }
                Err(_) => {
                    observe("transit_connect", "timeout", started);
                    slot.record_endpoint_attempt(endpoint_index, Some("connect_timeout"))
                        .await;
                    last_error = Some(DataPlaneError::Transit(TransitError::Connection(
                        "Egress Path connection timed out".into(),
                    )));
                    continue;
                }
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let started = Instant::now();
            binding.check_current()?;
            let outcome = match timeout(
                remaining,
                Box::pin(self.dial_admitted_path(
                    slot.egress.id.as_str(),
                    io,
                    intent,
                    &attach,
                    required_capabilities,
                    binding,
                )),
            )
            .await
            {
                Ok(Ok(outcome)) => outcome,
                Ok(Err(error)) => {
                    slot.record_endpoint_attempt(endpoint_index, Some("admission_error"))
                        .await;
                    observe("path_admission", "error", started);
                    if let PathIntent::Join(admitted) = intent
                        && matches!(
                            error,
                            PathAdmissionError::WrongPathIdentity
                                | PathAdmissionError::InvalidSessionAttach
                                | PathAdmissionError::InvalidCapabilities
                        )
                    {
                        admitted.handle.reject_recovery(true).await;
                        return Err(DataPlaneError::Admission(error));
                    }
                    last_error = Some(DataPlaneError::Admission(error));
                    continue;
                }
                Err(_) => {
                    slot.record_endpoint_attempt(endpoint_index, Some("admission_timeout"))
                        .await;
                    observe("path_admission", "timeout", started);
                    last_error = Some(DataPlaneError::Transit(TransitError::Connection(
                        "Egress Path admission timed out".into(),
                    )));
                    continue;
                }
            };
            match outcome {
                PathAdmissionOutcome::Ready(path) => {
                    binding.check_current()?;
                    observe("path_admission", "success", started);
                    slot.record_endpoint_attempt(endpoint_index, None).await;
                    slot.transit_history.lock().await.admitted(transit_id);
                    attribution.establishment_ms =
                        Some(establishment_started.elapsed().as_millis() as u64);
                    return Ok((path, attribution));
                }
                PathAdmissionOutcome::Rejected { error, .. } => {
                    observe("path_admission", "rejected", started);
                    slot.record_endpoint_attempt(endpoint_index, Some("admission_rejected"))
                        .await;
                    if let PathIntent::Join(admitted) = intent
                        && matches!(error, ErrorClass::EgressFailure | ErrorClass::LocalPolicy)
                    {
                        admitted.handle.reject_recovery(false).await;
                        return Err(DataPlaneError::AdmissionRejected);
                    }
                    last_error = Some(DataPlaneError::AdmissionRejected);
                }
            }
        }
        if last_error.is_some() {
            slot.transit_history
                .lock()
                .await
                .failed(transit_id, Instant::now());
        }
        Err(last_error.unwrap_or_else(|| {
            DataPlaneError::TransitUnavailable(slot.egress.id.as_str().to_owned())
        }))
    }

    async fn dial_admitted_path(
        &self,
        peer: &str,
        io: pathchord_transit::BoxedTransitConnection,
        intent: PathIntent<'_>,
        attach: &TlsAttach,
        required_capabilities: u64,
        binding: PathBinding,
    ) -> Result<PathAdmissionOutcome<DialedPath>, PathAdmissionError> {
        let limits = ProtocolLimits::default();
        let (mode, client, claim) = match intent {
            PathIntent::Join(session) => {
                let (client, claim) = session.tls.tickets.track_join(&session.tls.client);
                (PathTlsMode::Join, client, Some(claim))
            }
            PathIntent::Bootstrap(tls) => (PathTlsMode::Bootstrap, tls.client.clone(), None),
        };
        let result = connect_path_tls(Box::new(io) as BoxedSessionStream, &client, mode).await;
        if result.is_err()
            && let PathIntent::Join(session) = intent
            && session.handle.admission_summary().ready_paths > 0
        {
            session.handle.request_tls_tickets();
        }
        let stream = result?;
        let fingerprint = match intent {
            PathIntent::Bootstrap(_) => stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .and_then(|cert| PathTlsCredentials::peer_fingerprint(cert).ok())
                .ok_or(PathAdmissionError::InvalidIdentity)?,
            PathIntent::Join(admitted) => admitted.fingerprint,
        };
        if !self.egress_authorized(peer, fingerprint) {
            return Err(PathAdmissionError::InvalidIdentity);
        }
        let mut records = TlsRecordStream::new(stream, limits);
        let next_frame_seq = match intent {
            PathIntent::Bootstrap(_) => {
                attach
                    .send_with_retries(&mut records, limits, Vec::new())
                    .await?
            }
            PathIntent::Join(session) => {
                let retries = if binding.allow_pipelining()
                    && session.handle.admission_summary().ready_paths > 0
                {
                    session.handle.tls_join_retries().await
                } else {
                    Vec::new()
                };
                attach
                    .send_join_with_usage(&mut records, limits, retries, binding.usage)
                    .await?
            }
        };
        Ok(
            match attach
                .receive_ready(&mut records, limits, required_capabilities, next_frame_seq)
                .await?
            {
                PathAdmissionOutcome::Ready(admission) => PathAdmissionOutcome::Ready(DialedPath {
                    fingerprint,
                    binding,
                    stream: records.into_inner(),
                    admission,
                    claim,
                }),
                PathAdmissionOutcome::Rejected { error, reason } => {
                    PathAdmissionOutcome::Rejected { error, reason }
                }
            },
        )
    }

    async fn refresh_runtime(&self) {
        let _refresh = self.admission_refresh.lock().await;
        let changes = self
            .admission_changes
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        for (egress_id, version) in changes {
            let slot = &self.sessions[&egress_id];
            let session = slot.session_handle().await;
            let admission = session.as_ref().map(|session| session.admission_summary());
            let ready_paths = admission.map_or(0, |state| state.ready_paths as u32);
            let ready = ready_paths > 0;
            self.mark_egress(
                &egress_id,
                if ready {
                    RuntimeNodeState::Ready
                } else {
                    RuntimeNodeState::Down
                },
                ready_paths,
            )
            .await;
            let mut changes = self
                .admission_changes
                .0
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if changes.get(&egress_id) == Some(&version) {
                changes.remove(&egress_id);
            }
        }
    }

    async fn mark_egress(&self, id: &EgressId, state: RuntimeNodeState, usable_paths: u32) {
        let labels = self
            .egresses
            .get(id)
            .map(|egress| egress.labels.clone())
            .unwrap_or_default();
        self.runtime.write().await.set_egress(
            id.clone(),
            EgressRuntimeStatus {
                state,
                usable_paths,
                labels,
                tags: BTreeSet::new(),
            },
        );
    }
}

#[async_trait::async_trait]
impl TcpFlowOpener for IngressDataPlane {
    async fn connect(
        &self,
        context: ConnectionContext,
    ) -> Result<BoxedLocalConnection, FlowBridgeError> {
        self.open_tcp(&context).await.map_err(flow_error)
    }
}

#[async_trait::async_trait]
impl TcpFlowOpener for Arc<IngressDataPlane> {
    async fn connect(
        &self,
        context: ConnectionContext,
    ) -> Result<BoxedLocalConnection, FlowBridgeError> {
        self.open_tcp(&context).await.map_err(flow_error)
    }
}

struct DataPlaneDnsAdapter {
    data_plane: Arc<IngressDataPlane>,
}

impl std::fmt::Debug for DataPlaneDnsAdapter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DataPlaneDnsAdapter(..)")
    }
}

#[async_trait::async_trait]
impl DnsRouteAdapter for DataPlaneDnsAdapter {
    async fn exchange(&self, request: DnsRouteRequest) -> Result<Vec<u8>, DnsAdapterError> {
        let _configuration = self.data_plane.configuration_gate.read().await;
        match request.selection {
            DnsRouteSelection::Egress {
                namespace,
                egress_selector,
                servers,
            } => {
                self.data_plane.refresh_runtime().await;
                let egress_id = self
                    .select_egress(&namespace, &egress_selector)
                    .await
                    .ok_or(DnsAdapterError::Unavailable)?;
                let slot = self
                    .data_plane
                    .sessions
                    .get(&egress_id)
                    .ok_or(DnsAdapterError::Unavailable)?;
                let candidates = self
                    .data_plane
                    .eligible_transits_for_egress(&slot.egress)
                    .await;
                {
                    let mut eligible = slot.eligible_transits.lock().await;
                    eligible.clear();
                    eligible.extend(candidates.iter().cloned());
                }
                let candidate = EgressRouteCandidate {
                    egress_id,
                    transit_proxies: candidates
                        .into_iter()
                        .map(|(id, relationship_weight)| TransitCandidate {
                            id,
                            relationship_weight,
                            selection_score: 0,
                        })
                        .collect(),
                };
                let (session, eligible) = self
                    .data_plane
                    .candidate_paths(slot, &candidate)
                    .await
                    .map_err(|_| DnsAdapterError::Unavailable)?;
                let target = dns_target(servers.first().ok_or(DnsAdapterError::Unavailable)?);
                let multipath_config = self.data_plane.session_multipath_config(slot).await;
                let mut association = session
                    .open_udp_routed_with_config(target, eligible, multipath_config)
                    .await
                    .map_err(|_| DnsAdapterError::Unavailable)?;
                association
                    .send(request.wire_query)
                    .await
                    .map_err(|_| DnsAdapterError::Unavailable)?;
                let response = association
                    .receive()
                    .await
                    .ok_or(DnsAdapterError::Unavailable)?;
                let _ = association.close().await;
                if response.len() > MAX_DNS_MESSAGE_BYTES {
                    return Err(DnsAdapterError::ResponseTooLarge);
                }
                Ok(response)
            }
            DnsRouteSelection::Transit {
                namespace,
                proxy_selector,
                servers,
            } => {
                let proxy_id = self
                    .select_transit(&namespace, &proxy_selector)
                    .await
                    .ok_or(DnsAdapterError::Unavailable)?;
                let adapter = self
                    .data_plane
                    .transit_adapters
                    .read()
                    .await
                    .get(&proxy_id)
                    .cloned()
                    .ok_or(DnsAdapterError::Unavailable)?;
                let server = servers.first().ok_or(DnsAdapterError::Unavailable)?;
                let mut stream = adapter
                    .connect(ConnectRequest {
                        destination: TransitEndpoint {
                            host: server.host.clone(),
                            port: server.port,
                        },
                    })
                    .await
                    .map_err(|_| DnsAdapterError::Unavailable)?;
                let length = u16::try_from(request.wire_query.len())
                    .map_err(|_| DnsAdapterError::ResponseTooLarge)?;
                stream
                    .write_all(&length.to_be_bytes())
                    .await
                    .map_err(|_| DnsAdapterError::Unavailable)?;
                stream
                    .write_all(&request.wire_query)
                    .await
                    .map_err(|_| DnsAdapterError::Unavailable)?;
                stream
                    .flush()
                    .await
                    .map_err(|_| DnsAdapterError::Unavailable)?;
                let response_len = stream
                    .read_u16()
                    .await
                    .map_err(|_| DnsAdapterError::Unavailable)?
                    as usize;
                if response_len > MAX_DNS_MESSAGE_BYTES {
                    return Err(DnsAdapterError::ResponseTooLarge);
                }
                let mut response = vec![0_u8; response_len];
                stream
                    .read_exact(&mut response)
                    .await
                    .map_err(|_| DnsAdapterError::Protocol)?;
                Ok(response)
            }
            DnsRouteSelection::Local => Err(DnsAdapterError::Unavailable),
        }
    }
}

impl DataPlaneDnsAdapter {
    async fn select_egress(&self, namespace: &str, selector: &Selector) -> Option<EgressId> {
        let runtime = self.data_plane.runtime.read().await;
        self.data_plane
            .egresses
            .iter()
            .find(|(id, config)| {
                id.namespace() == namespace
                    && config.capabilities.udp
                    && runtime.egress(id).is_some_and(|status| {
                        matches!(
                            status.state,
                            RuntimeNodeState::Ready | RuntimeNodeState::Degraded
                        ) && status.usable_paths >= config.path_pool.min_usable_paths
                            && selector_matches_egress(selector, config, status)
                    })
            })
            .map(|(id, _)| id.clone())
    }

    async fn select_transit(&self, namespace: &str, selector: &Selector) -> Option<TransitProxyId> {
        let runtime = self.data_plane.runtime.read().await;
        let dynamic = self.data_plane.dynamic_transit_configs.read().await;
        let static_configs = self.data_plane.transit_configs.read().await;
        static_configs
            .iter()
            .chain(dynamic.iter())
            .find(|(id, config)| {
                id.namespace() == namespace
                    && runtime.transit_proxy(id).is_some_and(|status| {
                        matches!(
                            status.state,
                            RuntimeNodeState::Ready | RuntimeNodeState::Degraded
                        ) && selector_matches_transit(selector, config, status)
                    })
            })
            .map(|(id, _)| id.clone())
    }
}

pub fn adapter_capabilities(
    adapter: &dyn TransitAdapter,
    config: &TransitProxyConfig,
) -> BTreeSet<FlowProtocol> {
    let mut capabilities = BTreeSet::new();
    if adapter.supports_tcp() {
        capabilities.insert(FlowProtocol::Tcp);
    }
    if adapter.supports_udp() && config.options.udp != Some(false) {
        capabilities.insert(FlowProtocol::Udp);
    }
    capabilities
}

fn selector_matches_egress(
    selector: &Selector,
    config: &EgressConfig,
    status: &EgressRuntimeStatus,
) -> bool {
    selector.labels.iter().all(|(key, expected)| {
        status.labels.get(key).or_else(|| config.labels.get(key)) == Some(expected)
    }) && selector.tags.is_subset(&status.tags)
        && selector
            .capabilities
            .iter()
            .all(|capability| match capability {
                FlowProtocol::Tcp => config.capabilities.tcp,
                FlowProtocol::Udp => config.capabilities.udp,
            })
}

fn selector_matches_transit(
    selector: &Selector,
    config: &TransitProxyConfig,
    status: &TransitProxyRuntimeStatus,
) -> bool {
    selector.labels.iter().all(|(key, expected)| {
        status.labels.get(key).or_else(|| config.labels.get(key)) == Some(expected)
    }) && selector
        .tags
        .iter()
        .all(|tag| config.tags.contains(tag) || status.tags.contains(tag))
        && selector.capabilities.is_subset(&status.capabilities)
}

fn dns_target(endpoint: &pathchord_policy::Endpoint) -> WireTargetEndpoint {
    match endpoint.host.parse() {
        Ok(address) => WireTargetEndpoint {
            hostname: Vec::new(),
            port: endpoint.port,
            resolved_addresses: vec![address],
        },
        Err(_) => WireTargetEndpoint {
            hostname: endpoint.host.as_bytes().to_vec(),
            port: endpoint.port,
            resolved_addresses: Vec::new(),
        },
    }
}

fn retryable_pre_admission_stream_error(error: &OpenStreamError) -> bool {
    match error {
        OpenStreamError::ResourceLimit | OpenStreamError::SessionClosed => true,
        OpenStreamError::Rejected { error, .. } => matches!(
            error,
            pathchord_core::ErrorClass::PathFailure
                | pathchord_core::ErrorClass::EgressFailure
                | pathchord_core::ErrorClass::ResourceLimit
        ),
    }
}

fn configured_minimum_paths(egress: &EgressConfig) -> usize {
    egress.path_pool.min_usable_paths.max(1) as usize
}

fn configured_path_baseline(egress: &EgressConfig) -> u64 {
    egress.path_pool.requested_target_usable_paths()
}

fn live_path_count(snapshot: &SessionSnapshot) -> usize {
    snapshot
        .path_states
        .values()
        .filter(|state| {
            matches!(
                state,
                pathchord_core::PathState::Active
                    | pathchord_core::PathState::Degraded
                    | pathchord_core::PathState::Draining
            )
        })
        .count()
}

fn refill_attempts(deficit: usize, slots: usize) -> usize {
    if deficit == 0 {
        0
    } else {
        deficit.saturating_add(1).min(slots)
    }
}

// Drain poorer Paths first. Within a quality band, prefer duplicate
// carriers followed by surplus relationships on the same source.
fn drain_order(
    paths: &BTreeMap<TransitProxyId, BTreeSet<PathId>>,
    ready: &BTreeSet<PathId>,
    minimum: usize,
    sources: &TransitSources,
    ranks: &BTreeMap<PathId, QualityBand>,
) -> Vec<(PathId, TransitProxyId)> {
    let mut duplicates = Vec::new();
    let mut singletons = Vec::new();
    for (transit, ids) in paths.iter().rev() {
        let mut active: Vec<_> = ids.intersection(ready).collect();
        active.sort_by_key(|id| ranks.get(id).copied().unwrap_or_default());
        let mut active = active.into_iter();
        if let Some(id) = active.next() {
            singletons.push((*id, transit.clone()));
            duplicates.extend(active.map(|id| (*id, transit.clone())));
        }
    }
    // Within the singleton tier, drain surplus relationships of a source
    // before its last one. Keep the same ordering for a single subscription.
    let limit = ready.len().saturating_sub(minimum);
    let mut counts = BTreeMap::new();
    let mut ranked: Vec<_> = singletons
        .into_iter()
        .rev()
        .map(|(id, transit)| {
            let rank = counts.entry(sources.get(&transit)).or_insert(0usize);
            *rank += 1;
            (*rank, id, transit)
        })
        .collect();
    ranked.sort_by_key(|(rank, _, _)| *rank);
    duplicates.extend(
        ranked
            .into_iter()
            .rev()
            .map(|(_, id, transit)| (id, transit)),
    );
    // Keep the existing relationship/source tie order within a quality band.
    duplicates.sort_by_key(|(id, _)| std::cmp::Reverse(ranks.get(id).copied().unwrap_or_default()));
    duplicates.truncate(limit);
    duplicates
}

fn remaining_capacity_suffices(
    capacities: impl Iterator<Item = (u64, u64)>,
    demand: AutoscaleInput,
) -> bool {
    let (up, down) = capacities.fold((0_u64, 0_u64), |(up, down), (path_up, path_down)| {
        (up.saturating_add(path_up), down.saturating_add(path_down))
    });
    up >= demand.upstream_demand_bps.unwrap_or(demand.demand_bps)
        && down >= demand.downstream_demand_bps.unwrap_or(demand.demand_bps)
}

fn demand_required_path_count(
    input: AutoscaleInput,
    usable_paths: usize,
    max_paths: usize,
) -> usize {
    let required_for = |demand: u64, capacity: u64| {
        if demand == 0 {
            return 0;
        }
        if capacity == 0 {
            return max_paths;
        }
        let capacity_per_path = capacity
            .checked_div(usable_paths.max(1) as u64)
            .unwrap_or(0)
            .max(1);
        demand.div_ceil(capacity_per_path).min(max_paths as u64) as usize
    };
    let directional = input
        .upstream_demand_bps
        .zip(input.downstream_demand_bps)
        .zip(
            input
                .upstream_capacity_bps
                .zip(input.downstream_capacity_bps),
        );
    let required = directional.map_or_else(
        || required_for(input.demand_bps, input.effective_capacity_bps),
        |((up_demand, down_demand), (up_capacity, down_capacity))| {
            required_for(up_demand, up_capacity).max(required_for(down_demand, down_capacity))
        },
    );
    required.min(max_paths)
}

fn baseline_shortfall_reason(
    requested: u64,
    effective: usize,
    usable_paths: usize,
    admission_blocked: bool,
    no_eligible_transit: bool,
    connect_failed: bool,
) -> Option<PathTargetShortfallReason> {
    if requested <= usable_paths as u64 {
        return None;
    }
    if (effective as u64) < requested {
        Some(PathTargetShortfallReason::RuntimeLimit)
    } else if admission_blocked {
        Some(PathTargetShortfallReason::AdmissionBlocked)
    } else if no_eligible_transit {
        Some(PathTargetShortfallReason::NoEligibleTransit)
    } else if connect_failed {
        Some(PathTargetShortfallReason::ConnectFailed)
    } else {
        Some(PathTargetShortfallReason::Recovering)
    }
}

// A newly admitted Path can be observed before the owning Transit has
// been published. Report unknown until all active Paths are attributed.
fn active_transit_count(
    states: &BTreeMap<PathId, pathchord_core::PathState>,
    transit: &BTreeMap<PathId, String>,
    standby: &[PathId],
) -> Option<usize> {
    let mut active = BTreeSet::new();
    for (id, state) in states {
        if state.can_admit_business() && !standby.contains(id) {
            active.insert(transit.get(id)?);
        }
    }
    Some(active.len())
}

type TransitSources = BTreeMap<TransitProxyId, String>;

fn plan_transit_candidates(
    eligible: &BTreeMap<TransitProxyId, u32>,
    current: &BTreeMap<TransitProxyId, BTreeSet<PathId>>,
    sources: &TransitSources,
    ranks: &TransitRanks,
    count: usize,
    start: usize,
    explore: bool,
) -> Vec<TransitProxyId> {
    // Material differences in observed quality precede both relationship
    // occupancy and source diversity. Unmeasured alternatives get a trial
    // before reusing a busy carrier, after similarly occupied proven nodes.
    // Each Egress is already scoped to a single namespace. Static nodes
    // without a subscription share the None bucket.
    let mut loads = BTreeMap::new();
    if !explore {
        for (id, paths) in current {
            *loads.entry(sources.get(id)).or_insert(0usize) += paths.len();
        }
    }
    let mut by_count = BTreeMap::<_, Vec<_>>::new();
    for id in eligible.keys() {
        let rank = ranks.get(id).copied().unwrap_or_default();
        let load = current.get(id).map_or(0, BTreeSet::len);
        by_count
            .entry((rank.impaired, rank.tier, load, rank.unknown))
            .or_default()
            .push(id);
    }
    let mut planned = Vec::with_capacity(count);
    while planned.len() < count
        && let Some(((impaired, tier, active, unknown), tied)) = by_count.pop_first()
    {
        let mut groups = BTreeMap::<_, VecDeque<_>>::new();
        for id in &tied {
            groups.entry(sources.get(*id)).or_default().push_back(*id);
        }
        let mut groups: Vec<_> = groups.into_iter().collect();
        // Shift source order after every full round. With two sources and
        // two endpoint families, simple alternation otherwise pins each
        // source to the same first endpoint on every bootstrap attempt.
        let round = start / groups.len();
        let rotation = start.wrapping_add(round) % groups.len();
        groups.rotate_left(rotation);
        for (_, nodes) in &mut groups {
            nodes.rotate_left(round % nodes.len());
        }
        while planned.len() < count {
            let Some((source, nodes)) = groups
                .iter_mut()
                .filter(|(_, nodes)| !nodes.is_empty())
                .min_by_key(|(source, _)| loads.get(source).copied().unwrap_or(0))
            else {
                break;
            };
            let id = nodes.pop_front().expect("selected nonempty source");
            planned.push(id.clone());
            *loads.entry(*source).or_default() += 1;
        }
        // Foreground cold attempts must be distinct to preserve fallback.
        if planned.len() < count && !current.is_empty() {
            by_count
                .entry((impaired, tier, active + 1, unknown))
                .or_default()
                .extend(tied);
        }
    }
    planned
}

fn retryable_pre_admission_udp_error(error: &OpenUdpError) -> bool {
    match error {
        OpenUdpError::ResourceLimit | OpenUdpError::SessionClosed => true,
        OpenUdpError::Rejected { error, .. } => matches!(
            error,
            pathchord_core::ErrorClass::PathFailure
                | pathchord_core::ErrorClass::EgressFailure
                | pathchord_core::ErrorClass::ResourceLimit
        ),
    }
}

fn flow_error(error: DataPlaneError) -> FlowBridgeError {
    match error {
        DataPlaneError::PolicyRejected => FlowBridgeError::PolicyRejected,
        DataPlaneError::NoUsableRoute | DataPlaneError::TransitUnavailable(_) => {
            FlowBridgeError::NoUsableRoute
        }
        DataPlaneError::AdmissionRejected => FlowBridgeError::EgressRejected {
            error: pathchord_core::ErrorClass::EgressFailure,
            reason: b"Path admission rejected".to_vec(),
        },
        DataPlaneError::Stream(OpenStreamError::Rejected { error, reason }) => {
            if error == pathchord_core::ErrorClass::ResourceLimit {
                FlowBridgeError::ResourceLimit
            } else {
                FlowBridgeError::EgressRejected { error, reason }
            }
        }
        DataPlaneError::Udp(OpenUdpError::Rejected { error, reason }) => {
            if error == pathchord_core::ErrorClass::ResourceLimit {
                FlowBridgeError::ResourceLimit
            } else {
                FlowBridgeError::EgressRejected { error, reason }
            }
        }
        DataPlaneError::Stream(OpenStreamError::ResourceLimit) => FlowBridgeError::ResourceLimit,
        DataPlaneError::Udp(OpenUdpError::ResourceLimit) => FlowBridgeError::ResourceLimit,
        DataPlaneError::ShuttingDown => FlowBridgeError::ShuttingDown,
        DataPlaneError::Transit(source) => FlowBridgeError::Dial(source.to_string()),
        DataPlaneError::InvalidIngressIdentity
        | DataPlaneError::EgressTrust(_)
        | DataPlaneError::InvalidEgressKey
        | DataPlaneError::PolicyCompile(_)
        | DataPlaneError::PolicyGenerationMismatch
        | DataPlaneError::Admission(_)
        | DataPlaneError::Session(_)
        | DataPlaneError::Stream(OpenStreamError::SessionClosed)
        | DataPlaneError::Udp(_)
        | DataPlaneError::StaticReloadConflict
        | DataPlaneError::StaticReloadRequiresRestart
        | DataPlaneError::StaticDynamicConflict
        | DataPlaneError::InvalidProbeConfig
        | DataPlaneError::ControlCommitRejected
        | DataPlaneError::IdentifierGeneration => FlowBridgeError::SessionUnavailable,
    }
}

#[cfg(test)]
#[path = "data_plane_reload_tests.rs"]
mod reload_tests;

#[path = "data_plane_publication.rs"]
mod publication;

#[cfg(test)]
#[path = "data_plane_subscription_tests.rs"]
mod subscription_tests;

async fn shutdown_session(session: Arc<IngressSessionHandle>) -> Result<(), DataPlaneError> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut session = session;
    loop {
        match Arc::try_unwrap(session) {
            Ok(owner) => {
                // A peer restart or authorization revoke may already have
                // closed the actor and its command channel. That terminal
                // Path is normal during service shutdown; other failures
                // still need to reach the caller.
                return match owner.shutdown().await {
                    Ok(_) | Err(SessionRuntimeError::PathClosed) => Ok(()),
                    Err(error) => Err(error.into()),
                };
            }
            Err(shared) if Instant::now() < deadline => {
                session = shared;
                tokio::task::yield_now().await;
            }
            Err(_) => return Err(DataPlaneError::ShuttingDown),
        }
    }
}

fn decode_key(value: &str) -> Result<[u8; 32], DataPlaneError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| DataPlaneError::InvalidEgressKey)?;
    decoded
        .try_into()
        .map_err(|_| DataPlaneError::InvalidEgressKey)
}

fn random_u128() -> Result<u128, DataPlaneError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| DataPlaneError::IdentifierGeneration)?;
    Ok(u128::from_be_bytes(bytes))
}

fn wire_target(context: &PolicyContext) -> Result<WireTargetEndpoint, DataPlaneError> {
    let (hostname, resolved_addresses) = match &context.target.host {
        pathchord_policy::TargetHost::Hostname(host) => (host.as_bytes().to_vec(), Vec::new()),
        pathchord_policy::TargetHost::Ip(address) => (Vec::new(), vec![*address]),
    };
    if context.target.port == 0 || (hostname.is_empty() && resolved_addresses.is_empty()) {
        return Err(DataPlaneError::NoUsableRoute);
    }
    Ok(WireTargetEndpoint {
        hostname,
        port: context.target.port,
        resolved_addresses,
    })
}

fn transit_target(context: &PolicyContext) -> Result<TransitEndpoint, DataPlaneError> {
    let host = match &context.target.host {
        pathchord_policy::TargetHost::Hostname(host) => host.clone(),
        pathchord_policy::TargetHost::Ip(address) => address.to_string(),
    };
    if host.is_empty() || context.target.port == 0 {
        return Err(DataPlaneError::NoUsableRoute);
    }
    Ok(TransitEndpoint {
        host,
        port: context.target.port,
    })
}

fn valid_identifier(value: &[u8]) -> bool {
    value.len() <= ProtocolLimits::HARD_MAX_TARGET_NAME
        && value.first().is_some_and(u8::is_ascii_alphanumeric)
        && value
            .iter()
            .skip(1)
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b'-'))
}

#[cfg(test)]
fn test_identity() -> PathTlsCredentials {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
    let certificate = rcgen::CertificateParams::new(Vec::new())
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let pem = zeroize::Zeroizing::new(certificate.pem() + &key.serialize_pem());
    PathTlsCredentials::from_pem(pem.as_bytes()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pathchord_policy::{
        FallbackAction, FlowMatch, Generation, PolicyConfig, ProxyRule, ProxySelection,
        RetransmissionReplication, RuleId, Scheduler, Selector, TrafficPolicy, TrafficPolicyId,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn data_plane(fallback: FallbackAction) -> IngressDataPlane {
        let policy = ValidatedPolicySnapshot::new(
            Generation::new(1),
            PolicyConfig {
                fallback: Some(fallback),
                ..PolicyConfig::default()
            },
        )
        .expect("policy");
        IngressDataPlane::new(IngressDataPlaneConfig::new("ingress-a", None, policy))
            .expect("data plane")
    }

    fn context(address: std::net::SocketAddr) -> ConnectionContext {
        ConnectionContext {
            flow_tags: BTreeSet::new(),
            listener_id: crate::ListenerId::new("local-http"),
            source: "127.0.0.1:2345".parse().expect("source"),
            authentication_identity: None,
            process: None,
            protocol: FlowProtocol::Tcp,
            connection_id: None,
            target: crate::TargetAddress {
                host: crate::TargetHost::Ip(address.ip()),
                port: address.port(),
            },
        }
    }

    fn test_egress(id: &str) -> EgressConfig {
        EgressConfig {
            id: EgressId::new(id),
            endpoints: vec![pathchord_policy::Endpoint {
                host: "127.0.0.1".into(),
                port: 7443,
            }],
            public_key: URL_SAFE_NO_PAD.encode([1; 32]),
            next_public_key: None,
            labels: BTreeMap::new(),
            capabilities: pathchord_policy::Capabilities {
                tcp: true,
                udp: true,
            },
            path_pool: pathchord_policy::EgressPathPoolConfig::default(),
            admission: pathchord_policy::EgressAdmission::default(),
            transit: pathchord_policy::EgressTransitBinding::default(),
            traffic_policy: None,
        }
    }

    #[tokio::test]
    async fn short_flows_do_not_scan_unchanged_egress_sessions() {
        let mut plane = data_plane(FallbackAction::Reject);
        for index in 0..128 {
            let config = test_egress(&format!("edge-{index}"));
            plane
                .sessions
                .insert(config.id.clone(), Arc::new(SessionSlot::new(config)));
        }
        let active = EgressId::new("edge-0");
        plane.admission_changes.mark(&active);
        // Hold an unrelated slot for the whole burst. A scan on any admission
        // would deadlock until the timeout; the changed slot still publishes.
        let _held = plane.sessions[&EgressId::new("edge-127")]
            .session
            .lock()
            .await;
        let request = context("127.0.0.1:12345".parse().unwrap());
        tokio::time::timeout(Duration::from_secs(2), async {
            for _ in 0..256 {
                assert!(matches!(
                    plane.open_tcp(&request).await,
                    Err(DataPlaneError::PolicyRejected)
                ));
                assert!(matches!(
                    plane.open_udp(&request).await,
                    Err(DataPlaneError::PolicyRejected)
                ));
            }
        })
        .await
        .unwrap();
        assert_eq!(
            plane.runtime.read().await.egress(&active).unwrap().state,
            RuntimeNodeState::Down
        );
    }

    #[tokio::test]
    async fn one_transit_relationship_tracks_independent_path_instances() {
        let slot = SessionSlot::new(test_egress("edge"));
        assert!(
            slot.endpoint_states_snapshot()
                .await
                .iter()
                .all(|state| state.state == "configured")
        );
        let relationship = TransitProxyId::new("transit");
        let first = PathId::new(1);
        let second = PathId::new(2);
        {
            let mut paths = slot.transit_paths.lock().await;
            paths
                .entry(relationship.clone())
                .or_default()
                .extend([first, second]);
        }
        let mut paths = slot.transit_paths.lock().await;
        assert_eq!(paths[&relationship], BTreeSet::from([first, second]));
        paths
            .get_mut(&relationship)
            .expect("relationship")
            .remove(&first);
        assert_eq!(paths[&relationship], BTreeSet::from([second]));
    }

    #[tokio::test]
    async fn session_slot_rotates_endpoint_candidates_and_tracks_path_endpoint() {
        let slot = SessionSlot::new(EgressConfig {
            id: EgressId::new("edge"),
            endpoints: vec![
                pathchord_policy::Endpoint {
                    host: "egress-v4.example.test".into(),
                    port: 7443,
                },
                pathchord_policy::Endpoint {
                    host: "2001:db8::10".into(),
                    port: 8443,
                },
            ],
            public_key: URL_SAFE_NO_PAD.encode([1; 32]),
            next_public_key: None,
            labels: BTreeMap::new(),
            capabilities: pathchord_policy::Capabilities {
                tcp: true,
                udp: true,
            },
            path_pool: pathchord_policy::EgressPathPoolConfig::default(),
            admission: pathchord_policy::EgressAdmission::default(),
            transit: pathchord_policy::EgressTransitBinding::default(),
            traffic_policy: None,
        });
        assert!(
            slot.endpoint_states_snapshot()
                .await
                .iter()
                .all(|state| state.state == "configured")
        );
        assert_eq!(
            slot.endpoint_candidates()
                .into_iter()
                .map(|(index, _)| index)
                .collect::<Vec<_>>(),
            vec![0, 1]
        );
        assert_eq!(
            slot.endpoint_candidates()
                .into_iter()
                .map(|(index, _)| index)
                .collect::<Vec<_>>(),
            vec![1, 0]
        );
        slot.record_endpoint_attempt(0, Some("connect_error")).await;
        slot.record_endpoint_attempt(1, None).await;
        slot.record_path_endpoint(PathId::new(7), 1).await;
        assert_eq!(
            slot.path_endpoints.lock().await.get(&PathId::new(7)),
            Some(&1)
        );
        assert_eq!(slot.endpoint_states_snapshot().await[0].state, "failed");
        assert_eq!(slot.endpoint_states_snapshot().await[1].state, "available");
    }

    #[test]
    fn requested_path_baseline_defaults_to_one_spare_but_explicit_target_does_not_add_one() {
        let mut egress = EgressConfig {
            id: EgressId::new("edge"),
            endpoints: vec![],
            public_key: URL_SAFE_NO_PAD.encode([1; 32]),
            next_public_key: None,
            labels: BTreeMap::new(),
            capabilities: pathchord_policy::Capabilities {
                tcp: true,
                udp: true,
            },
            path_pool: pathchord_policy::EgressPathPoolConfig::default(),
            admission: pathchord_policy::EgressAdmission::default(),
            transit: pathchord_policy::EgressTransitBinding::default(),
            traffic_policy: None,
        };
        assert_eq!(configured_path_baseline(&egress), 2);
        egress.path_pool.min_usable_paths = 3;
        assert_eq!(configured_path_baseline(&egress), 4);
        egress.path_pool.target_usable_paths = Some(3);
        assert_eq!(configured_path_baseline(&egress), 3);
    }

    #[test]
    fn current_path_target_uses_the_larger_direction_and_stays_bounded() {
        let mut input = AutoscaleInput {
            demand_bps: 0,
            effective_capacity_bps: 0,
            upstream_demand_bps: Some(100),
            downstream_demand_bps: Some(250),
            upstream_capacity_bps: Some(200),
            downstream_capacity_bps: Some(200),
            ready_paths: 2,
            degraded_paths: 0,
            target_path_count: None,
            hard_available: true,
            admission_allowed: true,
            quota_remaining: None,
            traffic_multiplier_basis_points: 10_000,
            incremental_capacity_bps: None,
            scheduling_overhead_bps: 0,
        };
        let mut asymmetric = input;
        asymmetric.upstream_demand_bps = Some(10);
        asymmetric.downstream_demand_bps = Some(8);
        assert!(!remaining_capacity_suffices(
            [(1, 99)].into_iter(),
            asymmetric
        ));
        assert!(!remaining_capacity_suffices(
            [(99, 1)].into_iter(),
            asymmetric
        ));
        assert!(remaining_capacity_suffices(
            [(20, 10)].into_iter(),
            asymmetric
        ));
        assert_eq!(demand_required_path_count(input, 2, 8), 3);
        input.downstream_demand_bps = Some(10);
        assert_eq!(demand_required_path_count(input, 2, 8), 1);
        input.upstream_demand_bps = Some(10_000);
        assert_eq!(demand_required_path_count(input, 2, 4), 4);
    }

    #[test]
    fn baseline_shortfall_reasons_follow_the_registered_precedence() {
        assert_eq!(
            baseline_shortfall_reason(6, 4, 4, true, true, true),
            Some(PathTargetShortfallReason::RuntimeLimit)
        );
        assert_eq!(
            baseline_shortfall_reason(3, 3, 2, true, true, true),
            Some(PathTargetShortfallReason::AdmissionBlocked)
        );
        assert_eq!(
            baseline_shortfall_reason(3, 3, 2, false, true, true),
            Some(PathTargetShortfallReason::NoEligibleTransit)
        );
        assert_eq!(
            baseline_shortfall_reason(3, 3, 2, false, false, true),
            Some(PathTargetShortfallReason::ConnectFailed)
        );
        assert_eq!(
            baseline_shortfall_reason(3, 3, 2, false, false, false),
            Some(PathTargetShortfallReason::Recovering)
        );
        assert_eq!(
            baseline_shortfall_reason(3, 3, 3, false, false, false),
            None
        );
    }

    #[test]
    fn refill_adds_a_single_spare_within_remaining_slots() {
        assert_eq!(refill_attempts(0, 256), 0);
        assert_eq!(refill_attempts(3, 256), 4);
        assert_eq!(refill_attempts(3, 3), 3);
        assert_eq!(refill_attempts(3, 1), 1);
        assert_eq!(refill_attempts(3, 0), 0);
    }

    #[test]
    fn active_relationships_exclude_drained_paths_and_count_shared_transits_once() {
        use pathchord_core::PathState;
        let mut states = BTreeMap::from([
            (PathId::new(1), PathState::Active),
            (PathId::new(2), PathState::Degraded),
            (PathId::new(3), PathState::Draining),
            (PathId::new(4), PathState::Closed),
        ]);
        let ownership = BTreeMap::from([
            (PathId::new(1), "shared".into()),
            (PathId::new(2), "shared".into()),
            (PathId::new(3), "other".into()),
        ]);
        assert_eq!(active_transit_count(&states, &ownership, &[]), Some(1));
        states.insert(PathId::new(3), PathState::Active);
        assert_eq!(active_transit_count(&states, &ownership, &[]), Some(2));
        assert_eq!(
            active_transit_count(&states, &ownership, &[PathId::new(3)]),
            Some(1)
        );
        states.insert(PathId::new(5), PathState::Active);
        assert_eq!(active_transit_count(&states, &ownership, &[]), None);
        states.clear();
        assert_eq!(active_transit_count(&states, &ownership, &[]), Some(0));
    }

    #[test]
    fn scale_in_prefers_duplicate_carriers_and_keeps_distinct_relationships() {
        let first = TransitProxyId::new("a");
        let second = TransitProxyId::new("b");
        let paths = BTreeMap::from([
            (
                first.clone(),
                BTreeSet::from([PathId::new(1), PathId::new(2)]),
            ),
            (
                second.clone(),
                BTreeSet::from([PathId::new(3), PathId::new(4)]),
            ),
        ]);
        let ready = BTreeSet::from([PathId::new(1), PathId::new(2), PathId::new(3)]);
        // Path 4 is already draining, so 3 is the only independent survivor.
        let candidates = drain_order(&paths, &ready, 2, &TransitSources::new(), &BTreeMap::new());
        assert_eq!(candidates, [(PathId::new(2), first)]);
        assert_eq!(
            drain_order(&paths, &ready, 1, &TransitSources::new(), &BTreeMap::new()).len(),
            2
        );
        assert_eq!(
            drain_order(&paths, &ready, 0, &TransitSources::new(), &BTreeMap::new()).len(),
            3
        );
    }

    #[tokio::test(start_paused = true)]
    async fn suspension_bypasses_stale_baseline_backoff_only_once_per_generation() {
        let slot = SessionSlot::new(test_egress("edge"));
        for _ in 0..10 {
            slot.finish_baseline_attempt(false).await;
        }
        assert!(!slot.baseline_attempt_due().await);
        let session = SessionId::new(12);
        slot.begin_recovery(session, 1).await;
        assert!(slot.baseline_attempt_due().await);
        slot.finish_baseline_attempt(false).await;
        slot.begin_recovery(session, 1).await;
        assert!(!slot.baseline_attempt_due().await);
        tokio::time::advance(BASELINE_RETRY_BASE).await;
        assert!(slot.baseline_attempt_due().await);
        slot.finish_baseline_attempt(false).await;
        slot.begin_recovery(session, 2).await;
        assert!(slot.baseline_attempt_due().await);
        slot.finish_baseline_attempt(false).await;
        slot.begin_recovery(SessionId::new(13), 1).await;
        assert!(slot.baseline_attempt_due().await);
    }

    #[test]
    fn a_new_session_cannot_erase_the_previous_terminal_suspension_reason() {
        let mut total = pathchord_path::SuspensionStats::default();
        let expiry = pathchord_path::SuspensionStats {
            count: 1,
            expired: 1,
            udp_drops: 4,
            last_reason: Some("expired"),
            duration_ms: SESSION_SUSPEND_GRACE.as_millis() as u64,
            ..Default::default()
        };
        add_suspension(&mut total, &expiry);
        add_suspension(&mut total, &Default::default());
        assert_eq!(total, expiry);
        add_suspension(
            &mut total,
            &pathchord_path::SuspensionStats {
                count: 1,
                recoveries: 1,
                udp_drops: 2,
                duration_ms: 342,
                last_reason: Some("resumed"),
                ..Default::default()
            },
        );
        assert_eq!(total.count, 2);
        assert_eq!(total.expired, 1);
        assert_eq!(total.recoveries, 1);
        assert_eq!(total.udp_drops, 6);
        assert_eq!(total.duration_ms, 342);
        assert_eq!(total.last_reason, Some("resumed"));
    }

    #[tokio::test(start_paused = true)]
    async fn optional_relationship_retry_is_bounded_and_independent_of_path_recovery() {
        let slot = SessionSlot::new(test_egress("edge"));
        for seconds in [5, 10, 20, 40, 80, 160, 300, 300] {
            let now = Instant::now();
            let mut retry = slot.diversity_retry.lock().await;
            retry.finish(false);
            assert_eq!(retry.next_attempt - now, Duration::from_secs(seconds));
            drop(retry);
            assert!(slot.baseline_attempt_due().await);
            tokio::time::advance(Duration::from_secs(seconds)).await;
        }
        slot.reset_baseline_retry().await;
        let retry = slot.diversity_retry.lock().await;
        assert_eq!(retry.failures, 0);
        assert_eq!(retry.next_attempt, Instant::now());
    }

    #[test]
    fn cold_paths_interleave_sources_and_rotate_nodes_across_equal_endpoint_counts() {
        let ids = ["aa", "ab", "ac", "za", "zb", "zc"].map(TransitProxyId::new);
        let eligible = ids.iter().cloned().map(|id| (id, 100)).collect();
        let sources: BTreeMap<_, _> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| {
                (
                    id.clone(),
                    if i < 3 {
                        "second".to_string()
                    } else {
                        "first".to_string()
                    },
                )
            })
            .collect();
        let current = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for cursor in 0..6 {
            let plan = plan_transit_candidates(
                &eligible,
                &current,
                &sources,
                &TransitRanks::new(),
                2,
                cursor,
                false,
            );
            assert_ne!(sources[&plan[0]], sources[&plan[1]]);
            seen.insert(plan[0].clone());
        }
        assert_eq!(seen.len(), 6);
        let firsts: Vec<_> = (0..4)
            .map(|cursor| {
                sources[&plan_transit_candidates(
                    &eligible,
                    &current,
                    &sources,
                    &TransitRanks::new(),
                    1,
                    cursor,
                    false,
                )[0]]
                    .clone()
            })
            .collect();
        assert_ne!(
            firsts[0], firsts[2],
            "avoid locking one subscription to IPv4"
        );
        let current = BTreeMap::from([(ids[0].clone(), BTreeSet::from([PathId::new(1)]))]);
        let plan = plan_transit_candidates(
            &eligible,
            &current,
            &sources,
            &TransitRanks::new(),
            3,
            0,
            false,
        );
        assert_eq!(sources[&plan[0]], "first");
        assert_eq!(plan.iter().filter(|id| sources[*id] == "first").count(), 2);
        assert!(!plan.contains(&ids[0]));
    }

    #[test]
    fn a_failed_source_cannot_monopolize_a_refill_or_displace_the_last_other_source() {
        let [a, b, c, y, z] = ["a", "b", "c", "y", "z"].map(TransitProxyId::new);
        let sources =
            TransitSources::from([(y.clone(), "import".into()), (z.clone(), "import".into())]);
        let mut current = BTreeMap::from([
            (a.clone(), BTreeSet::from([PathId::new(1)])),
            (b.clone(), BTreeSet::from([PathId::new(2)])),
        ]);
        let eligible = [a, b, c.clone(), y, z.clone()]
            .into_iter()
            .map(|id| (id, 100))
            .collect();
        let plan = plan_transit_candidates(
            &eligible,
            &current,
            &sources,
            &TransitRanks::new(),
            2,
            0,
            true,
        );
        assert!(plan.contains(&c));
        current.insert(z.clone(), BTreeSet::from([PathId::new(3)]));
        let ready = (1..=3).map(PathId::new).collect();
        let candidates = drain_order(&current, &ready, 2, &sources, &BTreeMap::new());
        assert_eq!(candidates.len(), 1);
        assert_ne!(candidates[0].1, z);
    }

    #[test]
    fn replacement_candidates_prefer_a_different_transit_and_rotate_after_failure() {
        let a = TransitProxyId::new("a");
        let b = TransitProxyId::new("b");
        let c = TransitProxyId::new("c");
        let eligible = BTreeMap::from([(a.clone(), 100), (b.clone(), 100), (c.clone(), 100)]);
        let current = BTreeMap::from([(a.clone(), BTreeSet::from([PathId::new(1)]))]);
        let first = plan_transit_candidates(
            &eligible,
            &current,
            &BTreeMap::new(),
            &TransitRanks::new(),
            1,
            0,
            false,
        );
        let next = plan_transit_candidates(
            &eligible,
            &current,
            &BTreeMap::new(),
            &TransitRanks::new(),
            1,
            1,
            false,
        );
        assert_eq!(first, vec![b.clone()]);
        assert_eq!(next, vec![c.clone()]);
        for cursor in [2, 3, 4, 5, usize::MAX] {
            let plan = plan_transit_candidates(
                &eligible,
                &current,
                &BTreeMap::new(),
                &TransitRanks::new(),
                2,
                cursor,
                false,
            );
            assert_eq!(
                plan.iter().collect::<BTreeSet<_>>(),
                BTreeSet::from([&b, &c])
            );
        }
    }

    #[test]
    fn refill_accounts_for_planned_paths_before_reusing_a_busy_relationship() {
        let busy = TransitProxyId::new("busy");
        let idle = TransitProxyId::new("idle");
        let current = BTreeMap::from([(
            busy.clone(),
            BTreeSet::from([PathId::new(1), PathId::new(2)]),
        )]);
        let eligible = BTreeMap::from([(busy.clone(), 100), (idle.clone(), 100)]);
        for cursor in 0..4 {
            let plan = plan_transit_candidates(
                &eligible,
                &current,
                &BTreeMap::new(),
                &TransitRanks::new(),
                4,
                cursor,
                false,
            );
            assert_eq!(plan[..2], [idle.clone(), idle.clone()]);
            assert!(plan[2..].contains(&busy));
            assert!(plan[2..].contains(&idle));
        }
        // A single relationship can still carry every requested Path.
        let single = BTreeMap::from([(busy.clone(), 100)]);
        assert_eq!(
            plan_transit_candidates(
                &single,
                &current,
                &BTreeMap::new(),
                &TransitRanks::new(),
                3,
                1,
                false
            ),
            vec![busy; 3]
        );
        assert!(
            plan_transit_candidates(
                &BTreeMap::new(),
                &current,
                &BTreeMap::new(),
                &TransitRanks::new(),
                3,
                1,
                false
            )
            .is_empty()
        );
    }

    #[test]
    fn pre_admission_failover_does_not_retry_after_target_admission() {
        assert!(retryable_pre_admission_stream_error(
            &OpenStreamError::ResourceLimit
        ));
        assert!(retryable_pre_admission_stream_error(
            &OpenStreamError::Rejected {
                error: pathchord_core::ErrorClass::PathFailure,
                reason: Vec::new(),
            }
        ));
        assert!(retryable_pre_admission_stream_error(
            &OpenStreamError::Rejected {
                error: pathchord_core::ErrorClass::ResourceLimit,
                reason: Vec::new(),
            }
        ));
        assert!(!retryable_pre_admission_stream_error(
            &OpenStreamError::Rejected {
                error: pathchord_core::ErrorClass::TargetFailure,
                reason: Vec::new(),
            }
        ));
        assert!(retryable_pre_admission_udp_error(
            &OpenUdpError::ResourceLimit
        ));
        assert!(!retryable_pre_admission_udp_error(
            &OpenUdpError::Rejected {
                error: pathchord_core::ErrorClass::TargetFailure,
                reason: Vec::new(),
            }
        ));
    }

    #[tokio::test]
    async fn dns_selectors_and_session_bootstrap_stay_in_the_owners_namespace() {
        let identity = test_identity();
        let mut config = PolicyConfig {
            fallback: Some(FallbackAction::Reject),
            ..Default::default()
        };
        for namespace in ["alpha", "beta"] {
            config.egresses.push(EgressConfig {
                id: EgressId::in_namespace(namespace, "edge"),
                endpoints: vec![pathchord_policy::Endpoint {
                    host: "127.0.0.1".into(),
                    port: 9,
                }],
                public_key: base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(identity.fingerprint().unwrap()),
                next_public_key: None,
                labels: BTreeMap::from([("region".into(), "jp".into())]),
                capabilities: pathchord_policy::Capabilities {
                    tcp: true,
                    udp: true,
                },
                path_pool: pathchord_policy::EgressPathPoolConfig::default(),
                admission: pathchord_policy::EgressAdmission::default(),
                transit: pathchord_policy::EgressTransitBinding::default(),
                traffic_policy: None,
            });
            config.transit_proxies.push(TransitProxyConfig {
                id: TransitProxyId::in_namespace(namespace, "node"),
                source: None,
                protocol: "direct".into(),
                endpoint: pathchord_policy::Endpoint {
                    host: String::new(),
                    port: 1,
                },
                credentials_ref: None,
                labels: BTreeMap::from([("region".into(), "jp".into())]),
                tags: BTreeSet::new(),
                weight: 100,
                options: Default::default(),
            });
        }
        let policy = ValidatedPolicySnapshot::new(Generation::new(1), config).unwrap();
        let plane = Arc::new(
            IngressDataPlane::new(IngressDataPlaneConfig::new("ingress", identity, policy))
                .unwrap(),
        );
        for namespace in ["alpha", "beta"] {
            plane
                .mark_egress(
                    &EgressId::in_namespace(namespace, "edge"),
                    RuntimeNodeState::Ready,
                    1,
                )
                .await;
        }
        let adapter = DataPlaneDnsAdapter {
            data_plane: Arc::clone(&plane),
        };
        let selector = Selector {
            labels: BTreeMap::from([("region".into(), "jp".into())]),
            ..Default::default()
        };
        assert_eq!(
            adapter.select_egress("beta", &selector).await,
            Some(EgressId::in_namespace("beta", "edge"))
        );
        assert_eq!(
            adapter.select_transit("beta", &selector).await,
            Some(TransitProxyId::in_namespace("beta", "node"))
        );
        assert!(matches!(
            plane
                .ensure_session(
                    &EgressId::in_namespace("alpha", "edge"),
                    &TransitProxyId::in_namespace("beta", "node")
                )
                .await,
            Err(DataPlaneError::NoUsableRoute)
        ));
        plane.runtime.write().await.set_transit_proxy(
            TransitProxyId::in_namespace("alpha", "node"),
            TransitProxyRuntimeStatus::default(),
        );
        plane
            .mark_egress(
                &EgressId::in_namespace("alpha", "edge"),
                RuntimeNodeState::Down,
                0,
            )
            .await;
        assert_eq!(adapter.select_transit("alpha", &selector).await, None);
        assert_eq!(adapter.select_egress("alpha", &selector).await, None);
        let alpha_slot = plane
            .sessions
            .get(&EgressId::in_namespace("alpha", "edge"))
            .expect("alpha session slot");
        assert!(
            plane
                .eligible_transits_for_egress(&alpha_slot.egress)
                .await
                .is_empty()
        );
        let beta_slot = plane
            .sessions
            .get(&EgressId::in_namespace("beta", "edge"))
            .expect("beta session slot");
        assert_eq!(
            plane
                .eligible_transits_for_egress(&beta_slot.egress)
                .await
                .first()
                .map(|(id, _)| id.clone()),
            Some(TransitProxyId::in_namespace("beta", "node"))
        );
    }

    #[tokio::test]
    async fn only_a_negotiated_session_retains_a_pending_open_across_final_path_loss() {
        use pathchord_core::{FrameType, PathReady};
        use pathchord_path::{CompleteFrameTransport, SessionTicketStore, accept_path_tls};

        for supported in [false, true] {
            let ingress = test_identity();
            let egress = test_identity();
            let address = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let profile = include_str!("../../../examples/ingress-egress.yaml").replace(
                "REPLACE_WITH_EGRESS_PUBLIC_KEY",
                &URL_SAFE_NO_PAD.encode(egress.fingerprint().unwrap()),
            );
            let mut config = pathchord_policy::KubeConfig::from_documents([profile.as_str()])
                .unwrap()
                .into_policy_config()
                .unwrap();
            config.egresses[0].endpoints.truncate(1);
            config.egresses[0].endpoints[0].port = address.local_addr().unwrap().port();
            let id = config.egresses[0].id.clone();
            let transit = config.transit_proxies[0].id.clone();
            let tickets = Arc::new(SessionTicketStore::new(1));
            let pins = Arc::new(PathTlsPins::from_fingerprints([ingress
                .fingerprint()
                .unwrap()]));
            let server = Arc::new(
                egress
                    .server_config(pins, tickets.clone(), false, PathTlsMode::Bootstrap)
                    .unwrap(),
            );
            let policy = ValidatedPolicySnapshot::new(Generation::new(1), config).unwrap();
            let plane =
                IngressDataPlane::new(IngressDataPlaneConfig::new("mobile", ingress, policy))
                    .unwrap();
            let peer = async {
                let (stream, _) = address.accept().await.unwrap();
                let (mode, stream) = accept_path_tls(stream, server.clone(), server)
                    .await
                    .unwrap();
                assert_eq!(mode, PathTlsMode::Bootstrap);
                let limits = ProtocolLimits::default();
                let mut records = TlsRecordStream::new(stream, limits);
                let request = TlsAttach::receive(&mut records, limits, None)
                    .await
                    .unwrap();
                assert_ne!(request.capabilities & CAPABILITY_SESSION_SUSPEND, 0);
                assert!(tickets.open_session(request.session_id));
                let mut stream = records.into_inner();
                let tls = &mut stream.get_mut().1;
                tls.set_resumption_data(&request.session_id.to_be_bytes());
                assert!(tls.issue_tls13_ticket().unwrap());
                let mut records = TlsRecordStream::new(stream, limits);
                let admission = TlsPathAdmission {
                    session_id: request.session_id,
                    path_id: request.path_id,
                    capabilities: if supported {
                        request.capabilities
                    } else {
                        TCP_CAPABILITY | UDP_CAPABILITY
                    },
                    replication_budget_bytes_per_second: 0,
                    next_frame_seq: 2,
                    limits,
                    ready: PathReady {
                        max_frame_payload: 4096,
                        max_control_payload: 1024,
                        max_session_buffering: 65536,
                    },
                };
                request
                    .send_ready(&mut records, &admission, 1)
                    .await
                    .unwrap();
                records
            };
            let ((), mut peer) = timeout(Duration::from_secs(5), async {
                tokio::join!(plane.bootstrap_paths(), peer)
            })
            .await
            .unwrap();
            let slot = &plane.sessions[&id];
            let admitted = slot.session.lock().await.clone().unwrap();
            assert!(admitted.tls.tickets.can_recover());
            let session = Arc::clone(&admitted.handle);
            let open = tokio::spawn(async move {
                session
                    .open_tcp(WireTargetEndpoint {
                        hostname: b"example.test".to_vec(),
                        resolved_addresses: Vec::new(),
                        port: 443,
                    })
                    .await
                    .is_err()
            });
            timeout(Duration::from_secs(2), async {
                loop {
                    let frame = peer.receive_frame().await.unwrap().unwrap();
                    if frame.header().frame_type() == FrameType::SessionControl {
                        break;
                    }
                }
            })
            .await
            .unwrap();
            drop(peer);
            timeout(Duration::from_secs(2), async {
                while admitted.handle.snapshot().ready_paths != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let snapshot = admitted.handle.snapshot();
            if supported {
                assert_eq!(snapshot.state, SessionState::Suspended);
                assert!(!open.is_finished());
                assert!(matches!(
                    plane.ensure_session(&id, &transit).await,
                    Err(DataPlaneError::NoUsableRoute)
                ));
                plane.bootstrap_paths().await;
                assert_eq!(slot.session_attempts.load(Ordering::Relaxed), 1);
                assert!(admitted.handle.tls_join_retries().await.is_empty());
                admitted.handle.reject_recovery(true).await;
            } else {
                assert!(snapshot.closed);
                assert_eq!(snapshot.suspension.count, 0);
            }
            assert!(
                timeout(Duration::from_secs(2), open)
                    .await
                    .unwrap()
                    .unwrap()
            );
            assert!(admitted.handle.snapshot().closed);
            assert!(!admitted.tls.tickets.can_recover());
            assert_eq!(admitted.handle.snapshot().trust_failure, supported);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn egress_dns_requires_the_session_path_minimum_and_fresh_status() {
        use pathchord_core::{FrameType, Message, PathReady};
        use pathchord_path::{CompleteFrameTransport, SessionTicketStore, accept_path_tls};
        for minimum in [2, 1] {
            let egress_id = EgressId::new("edge");
            let transit_id = TransitProxyId::new("tcp-only");
            let ingress_key = test_identity();
            let egress_key = test_identity();
            let limits = ProtocolLimits::default();
            let session_id = SessionId::new(1);
            let path_id = PathId::new(2);
            let pins = |peer: &PathTlsCredentials| {
                Arc::new(PathTlsPins::from_fingerprints([peer
                    .fingerprint()
                    .unwrap()]))
            };
            let (client_config, tickets) = ingress_key
                .client_config_with_tickets(pins(&egress_key), false)
                .unwrap();
            let server_config = Arc::new(
                egress_key
                    .server_config(
                        pins(&ingress_key),
                        Arc::new(SessionTicketStore::new(1)),
                        false,
                        PathTlsMode::Bootstrap,
                    )
                    .unwrap(),
            );
            let (client, server) = tokio::io::duplex(32768);
            let (client, server) = tokio::join!(
                connect_path_tls(
                    Box::new(client) as BoxedSessionStream,
                    &client_config,
                    PathTlsMode::Bootstrap
                ),
                accept_path_tls(server, Arc::clone(&server_config), server_config),
            );
            let (_, server) = server.unwrap();
            let admission = TlsPathAdmission {
                session_id,
                path_id,
                capabilities: TCP_CAPABILITY | UDP_CAPABILITY,
                replication_budget_bytes_per_second: 0,
                limits,
                next_frame_seq: 2,
                ready: PathReady {
                    max_frame_payload: 4096,
                    max_control_payload: 1024,
                    max_session_buffering: 65536,
                },
            };
            let session = Arc::new(
                IngressSessionHandle::start_tls(client.unwrap(), admission, None, None).unwrap(),
            );
            let policy_id = TrafficPolicyId::new("edge-policy");
            let policy = ValidatedPolicySnapshot::new(
                Generation::new(1),
                PolicyConfig {
                    egresses: vec![EgressConfig {
                        id: egress_id.clone(),
                        endpoints: vec![pathchord_policy::Endpoint {
                            host: "127.0.0.1".into(),
                            port: 9,
                        }],
                        public_key: URL_SAFE_NO_PAD.encode(egress_key.fingerprint().unwrap()),
                        next_public_key: None,
                        labels: BTreeMap::new(),
                        capabilities: pathchord_policy::Capabilities {
                            tcp: true,
                            udp: true,
                        },
                        path_pool: pathchord_policy::EgressPathPoolConfig {
                            min_usable_paths: minimum,
                            target_usable_paths: None,
                        },
                        admission: Default::default(),
                        transit: Default::default(),
                        traffic_policy: Some(policy_id.clone()),
                    }],
                    transit_proxies: vec![TransitProxyConfig {
                        id: transit_id.clone(),
                        source: None,
                        protocol: "direct".into(),
                        endpoint: pathchord_policy::Endpoint {
                            host: String::new(),
                            port: 1,
                        },
                        credentials_ref: None,
                        labels: BTreeMap::new(),
                        tags: BTreeSet::new(),
                        weight: 100,
                        options: Default::default(),
                    }],
                    traffic_policies: vec![TrafficPolicy {
                        id: policy_id,
                        scheduler: Scheduler::EffectiveCapacityWeighted,
                        session_replication_budget_bps: 0,
                        class_replication_budget_bps: None,
                        retransmission_replication: RetransmissionReplication::Disabled,
                        classes: BTreeMap::new(),
                    }],
                    fallback: Some(FallbackAction::Reject),
                    ..Default::default()
                },
            )
            .unwrap();
            let plane = Arc::new(
                IngressDataPlane::new(IngressDataPlaneConfig::new(
                    "ingress-test",
                    ingress_key,
                    policy,
                ))
                .unwrap(),
            );
            let slot = &plane.sessions[&egress_id];
            *slot.session.lock().await = Some(AdmittedSession {
                fingerprint: egress_key.fingerprint().unwrap(),
                tls: Arc::new(SessionTls {
                    watcher: None,
                    id: session_id,
                    client: client_config,
                    tickets,
                    capabilities: TCP_CAPABILITY | UDP_CAPABILITY,
                }),
                handle: session,
                generation: plane.policy_generation(),
            });
            slot.transit_paths
                .lock()
                .await
                .insert(transit_id, BTreeSet::from([path_id]));
            plane
                .mark_egress(&egress_id, RuntimeNodeState::Ready, 1)
                .await;

            let adapter = plane.dns_route_adapter();
            let mut peer = TlsRecordStream::new(server, limits);
            let unexpected_open = async {
                loop {
                    let frame = peer.receive_frame().await.unwrap().unwrap();
                    if let Message::SessionControl(control) =
                        Message::decode(frame.header().frame_type(), frame.payload(), limits)
                            .unwrap()
                        && control.frame_type == FrameType::UdpOpen
                    {
                        panic!("UDP opened with minimum {minimum} and no fresh Egress status");
                    }
                }
            };
            tokio::select! {
                result = adapter.exchange(DnsRouteRequest {
                    selection: DnsRouteSelection::Egress {
                        namespace: egress_id.namespace().into(),
                        egress_selector: Selector::default(),
                        servers: vec![pathchord_policy::Endpoint {
                            host: "dns.test".into(),
                            port: 53,
                        }],
                    },
                    wire_query: b"query".to_vec(),
                }) => assert_eq!(result, Err(DnsAdapterError::Unavailable)),
                () = unexpected_open => unreachable!(),
            }
        }
    }

    #[tokio::test]
    async fn explicit_direct_fallback_connects_without_a_session() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("target");
        let address = listener.local_addr().expect("target address");
        let target = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut value = [0_u8; 4];
            stream.read_exact(&mut value).await.expect("read");
            stream.write_all(&value).await.expect("write");
        });
        let plane = data_plane(FallbackAction::Direct);
        let mut stream = plane.open_tcp(&context(address)).await.expect("open");
        stream.write_all(b"ping").await.expect("send");
        let mut echoed = [0_u8; 4];
        stream.read_exact(&mut echoed).await.expect("echo");
        assert_eq!(&echoed, b"ping");
        assert_eq!(
            plane.payload.snapshot(false),
            serde_json::json!({"up":4,"down":4})
        );
        assert_eq!(plane.payload.snapshot(true)["items"][0]["route"], "direct");
        target.await.expect("target task");
        assert_eq!(plane.snapshot().await.sessions, 0);
    }

    #[tokio::test]
    async fn explicit_direct_fallback_forwards_udp_without_a_session() {
        let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut bytes = [0; 128];
            for expected in [b"one".as_slice(), b"two-two".as_slice()] {
                let (length, peer) = target.recv_from(&mut bytes).await.unwrap();
                assert_eq!(&bytes[..length], expected);
                target.send_to(&bytes[..length], peer).await.unwrap();
            }
        });
        let plane = data_plane(FallbackAction::Direct);
        let mut handle = plane.open_udp(&context(address)).await.unwrap();
        for payload in [b"one".to_vec(), b"two-two".to_vec()] {
            handle.send(payload.clone()).await.unwrap();
            assert_eq!(
                timeout(Duration::from_secs(2), handle.receive())
                    .await
                    .unwrap(),
                Some(payload)
            );
        }
        handle.close().await.unwrap();
        task.await.unwrap();
        assert_eq!(
            plane.payload.snapshot(false),
            serde_json::json!({"up":10,"down":10})
        );
        assert_eq!(plane.payload.snapshot(true)["items"], serde_json::json!([]));
        assert_eq!(plane.snapshot().await.sessions, 0);
    }

    #[tokio::test]
    async fn udp_reject_fallback_never_contacts_the_target() {
        let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let plane = data_plane(FallbackAction::Reject);
        assert!(matches!(
            plane.open_udp(&context(target.local_addr().unwrap())).await,
            Err(DataPlaneError::PolicyRejected)
        ));
        let mut packet = [0; 16];
        assert!(
            timeout(Duration::from_millis(20), target.recv_from(&mut packet))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn explicitly_disabled_proxy_udp_never_uses_direct_fallback() {
        let id = TransitProxyId::new("tcp-only-direct");
        let policy = ValidatedPolicySnapshot::new(
            Generation::new(1),
            PolicyConfig {
                transit_proxies: vec![TransitProxyConfig {
                    id,
                    source: None,
                    protocol: "direct".into(),
                    endpoint: pathchord_policy::Endpoint {
                        host: String::new(),
                        port: 1,
                    },
                    credentials_ref: None,
                    labels: Default::default(),
                    tags: Default::default(),
                    weight: 100,
                    options: pathchord_policy::TransitOptions {
                        udp: Some(false),
                        ..Default::default()
                    },
                }],
                proxy_rules: vec![ProxyRule {
                    id: RuleId::new("selected-proxy"),
                    matches: FlowMatch::default(),
                    require: Selector::default(),
                    select: ProxySelection::Any,
                }],
                fallback: Some(FallbackAction::Direct),
                ..Default::default()
            },
        )
        .unwrap();
        let plane =
            IngressDataPlane::new(IngressDataPlaneConfig::new("ingress-a", None, policy)).unwrap();
        assert!(matches!(
            plane
                .open_udp(&context("127.0.0.1:9".parse().unwrap()))
                .await,
            Err(DataPlaneError::NoUsableRoute)
        ));
    }

    #[test]
    fn proxy_preference_reorders_only_policy_eligible_candidates() {
        let policy = ValidatedPolicySnapshot::new(
            Generation::new(1),
            PolicyConfig {
                fallback: Some(FallbackAction::Reject),
                ..Default::default()
            },
        )
        .unwrap();
        let plane =
            IngressDataPlane::new(IngressDataPlaneConfig::new("local", None, policy)).unwrap();
        let candidates = vec![
            TransitProxyId::new("a"),
            TransitProxyId::new("b"),
            TransitProxyId::new("c"),
        ];
        let route = Evaluation::Route(RoutePlan::Proxy(ProxyRoutePlan {
            generation: Generation::new(1),
            proxy_rule_id: RuleId::new("rule"),
            transit_proxy_id: candidates[0].clone(),
            selection_score: 1,
            candidates: candidates.clone(),
        }));
        plane.set_preferred_proxy(Some(TransitProxyId::new("excluded")));
        assert_eq!(plane.prefer_proxy(route.clone()), route);
        plane.set_preferred_proxy(Some(candidates[2].clone()));
        let Evaluation::Route(RoutePlan::Proxy(plan)) = plane.prefer_proxy(route) else {
            panic!()
        };
        assert_eq!(plan.transit_proxy_id, candidates[2]);
        assert_eq!(
            plan.candidates,
            [
                candidates[2].clone(),
                candidates[0].clone(),
                candidates[1].clone()
            ]
        );
    }

    #[tokio::test]
    async fn ordinary_proxy_rules_open_native_udp_on_the_selected_adapter() {
        #[derive(Debug)]
        struct CountingAdapter {
            sends: Arc<std::sync::atomic::AtomicU64>,
        }
        #[derive(Debug)]
        struct CountingDatagram {
            sends: Arc<std::sync::atomic::AtomicU64>,
            reply: Option<Vec<u8>>,
        }
        #[async_trait::async_trait]
        impl pathchord_transit::TransitDatagram for CountingDatagram {
            async fn send(&mut self, payload: &[u8]) -> Result<(), TransitError> {
                self.sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.reply = Some(payload.to_vec());
                Ok(())
            }
            async fn receive(&mut self) -> Result<Vec<u8>, TransitError> {
                Ok(self.reply.take().unwrap())
            }
        }
        #[async_trait::async_trait]
        impl TransitAdapter for CountingAdapter {
            fn metadata(&self) -> &pathchord_transit::TransitMetadata {
                panic!("metadata is not needed for routing")
            }
            fn supports_udp(&self) -> bool {
                true
            }
            async fn connect(
                &self,
                _: ConnectRequest,
            ) -> Result<pathchord_transit::BoxedTransitConnection, TransitError> {
                panic!("UDP must not use the TCP adapter")
            }
            async fn connect_udp(
                &self,
                request: ConnectRequest,
            ) -> Result<pathchord_transit::BoxedTransitDatagram, TransitError> {
                assert_eq!(request.destination.host, "unresolved.example.test");
                Ok(Box::new(CountingDatagram {
                    sends: Arc::clone(&self.sends),
                    reply: None,
                }))
            }
        }
        let id = TransitProxyId::new("native-udp");
        let config = TransitProxyConfig {
            id: id.clone(),
            source: None,
            protocol: "socks5".into(),
            endpoint: pathchord_policy::Endpoint {
                host: "127.0.0.1".into(),
                port: 1080,
            },
            credentials_ref: None,
            options: Default::default(),
            labels: Default::default(),
            tags: Default::default(),
            weight: 100,
        };
        let policy = ValidatedPolicySnapshot::new(
            Generation::new(1),
            PolicyConfig {
                transit_proxies: vec![config],
                proxy_rules: vec![ProxyRule {
                    id: RuleId::new("udp-proxy"),
                    matches: FlowMatch::default(),
                    require: Selector::default(),
                    select: ProxySelection::Any,
                }],
                fallback: Some(FallbackAction::Reject),
                ..PolicyConfig::default()
            },
        )
        .unwrap();
        let plane =
            IngressDataPlane::new(IngressDataPlaneConfig::new("ingress-a", None, policy)).unwrap();
        let sends = Arc::new(std::sync::atomic::AtomicU64::new(0));
        plane
            .register_transit_adapter(
                id,
                Arc::new(CountingAdapter {
                    sends: Arc::clone(&sends),
                }),
                TransitProxyRuntimeStatus {
                    state: RuntimeNodeState::Ready,
                    capabilities: BTreeSet::from([FlowProtocol::Tcp, FlowProtocol::Udp]),
                    selection_score: 1,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let mut ctx = context("127.0.0.1:53".parse().unwrap());
        ctx.target.host = crate::TargetHost::Hostname("unresolved.example.test".into());
        let mut handle = plane.open_udp(&ctx).await.unwrap();
        handle.send(b"native-udp".to_vec()).await.unwrap();
        assert_eq!(handle.receive().await, Some(b"native-udp".to_vec()));
        assert_eq!(sends.load(std::sync::atomic::Ordering::SeqCst), 1);
        handle.close().await.unwrap();
    }

    #[tokio::test]
    async fn disabled_replication_requests_zero_even_with_a_positive_policy_budget() {
        let policy = ValidatedPolicySnapshot::new(
            Generation::new(1),
            PolicyConfig {
                traffic_policies: vec![TrafficPolicy {
                    id: TrafficPolicyId::in_namespace("tenant-a", "latency"),
                    scheduler: Scheduler::EffectiveCapacityWeighted,
                    session_replication_budget_bps: 16_000,
                    class_replication_budget_bps: None,
                    retransmission_replication: RetransmissionReplication::Disabled,
                    classes: BTreeMap::new(),
                }],
                fallback: Some(FallbackAction::Reject),
                ..PolicyConfig::default()
            },
        )
        .expect("policy");
        let plane = IngressDataPlane::new(IngressDataPlaneConfig::new("ingress-a", None, policy))
            .expect("data plane");
        let config = plane
            .multipath_config_for(&TrafficPolicyId::in_namespace("tenant-a", "latency"))
            .await;
        assert_eq!(config.session_replication_budget_bytes, 0);
        assert_eq!(config.default_stream_replication_budget_bytes, 0);
        assert!(config.class_replication_budget_bytes.is_empty());
        assert!(!config.retransmission_replication_enabled);
    }

    #[tokio::test]
    async fn zero_replication_budget_remains_zero_even_when_replication_is_allowed() {
        let policy = ValidatedPolicySnapshot::new(
            Generation::new(1),
            PolicyConfig {
                traffic_policies: vec![TrafficPolicy {
                    id: TrafficPolicyId::new("none"),
                    scheduler: Scheduler::EffectiveCapacityWeighted,
                    session_replication_budget_bps: 0,
                    class_replication_budget_bps: None,
                    retransmission_replication: RetransmissionReplication::Allowed,
                    classes: BTreeMap::new(),
                }],
                fallback: Some(FallbackAction::Reject),
                ..PolicyConfig::default()
            },
        )
        .expect("policy");
        let plane = IngressDataPlane::new(IngressDataPlaneConfig::new("ingress-a", None, policy))
            .expect("data plane");
        let config = plane
            .multipath_config_for(&TrafficPolicyId::new("none"))
            .await;
        assert_eq!(config.session_replication_budget_bytes, 0);
        assert_eq!(config.default_stream_replication_budget_bytes, 0);
        assert!(!config.retransmission_replication_enabled);
    }

    #[tokio::test]
    async fn replication_budget_rounds_down_and_zero_class_is_never_bypassed() {
        let policy = ValidatedPolicySnapshot::new(
            Generation::new(1),
            PolicyConfig {
                traffic_policies: vec![
                    TrafficPolicy {
                        id: TrafficPolicyId::new("low-rate"),
                        scheduler: Scheduler::EffectiveCapacityWeighted,
                        session_replication_budget_bps: 7,
                        class_replication_budget_bps: None,
                        retransmission_replication: RetransmissionReplication::Allowed,
                        classes: BTreeMap::new(),
                    },
                    TrafficPolicy {
                        id: TrafficPolicyId::new("restricted"),
                        scheduler: Scheduler::EffectiveCapacityWeighted,
                        session_replication_budget_bps: 80,
                        class_replication_budget_bps: None,
                        retransmission_replication: RetransmissionReplication::Allowed,
                        classes: BTreeMap::new(),
                    },
                ],
                fallback: Some(FallbackAction::Reject),
                ..PolicyConfig::default()
            },
        )
        .unwrap();
        let plane =
            IngressDataPlane::new(IngressDataPlaneConfig::new("test", None, policy)).unwrap();
        let low = plane
            .multipath_config_for(&TrafficPolicyId::new("low-rate"))
            .await;
        assert_eq!(low.session_replication_budget_bytes, 0);
        assert!(!low.retransmission_replication_enabled);

        let config = plane
            .multipath_config_for(&TrafficPolicyId::new("restricted"))
            .await;
        assert_eq!(config.session_replication_budget_bytes, 10);
        let mut session =
            pathchord_path::MultipathSession::new(pathchord_core::SessionId::new(1), config)
                .unwrap();
        for path_id in [
            pathchord_core::PathId::new(1),
            pathchord_core::PathId::new(2),
        ] {
            session
                .add_path(path_id, MultipathPathObservation::default())
                .unwrap();
        }
        let stream_id = pathchord_core::StreamId::new(1).unwrap();
        session
            .retain_stream_data(
                pathchord_core::StreamData {
                    stream_id,
                    offset: 0,
                    flags: 0,
                    data: vec![1],
                },
                "default",
                pathchord_core::PathId::new(1),
            )
            .unwrap();
        assert!(matches!(
            session.replicate_range(
                stream_id,
                0,
                Some(pathchord_core::PathId::new(1)),
                pathchord_path::ScheduleDirection::Upstream,
                None
            ),
            Err(pathchord_path::MultipathError::ReplicationBudgetExhausted)
        ));
    }

    #[tokio::test]
    async fn reject_fallback_never_dials_the_target() {
        let plane = data_plane(FallbackAction::Reject);
        let address = "127.0.0.1:9".parse().expect("address");
        assert!(matches!(
            plane.open_tcp(&context(address)).await,
            Err(DataPlaneError::PolicyRejected)
        ));
    }

    #[tokio::test]
    async fn flow_tags_reach_the_compiled_data_plane_policy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let target = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut value = [0_u8; 4];
            stream.read_exact(&mut value).await.unwrap();
            stream.write_all(&value).await.unwrap();
        });
        let policy = ValidatedPolicySnapshot::new(
            Generation::new(1),
            PolicyConfig {
                proxy_rules: vec![ProxyRule {
                    id: RuleId::new("tagged-direct"),
                    matches: FlowMatch {
                        flow_tags: BTreeSet::from(["allow-direct".to_owned()]),
                        ..FlowMatch::default()
                    },
                    require: Selector::default(),
                    select: ProxySelection::Direct,
                }],
                fallback: Some(FallbackAction::Reject),
                ..PolicyConfig::default()
            },
        )
        .unwrap();
        let plane =
            IngressDataPlane::new(IngressDataPlaneConfig::new("ingress-a", None, policy)).unwrap();
        let mut untagged = context(address);
        assert!(matches!(
            plane.open_tcp(&untagged).await,
            Err(DataPlaneError::PolicyRejected)
        ));
        untagged.flow_tags.insert("allow-direct".to_owned());
        let mut stream = plane.open_tcp(&untagged).await.unwrap();
        stream.write_all(b"tags").await.unwrap();
        let mut echoed = [0_u8; 4];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"tags");
        target.await.unwrap();
    }

    #[test]
    fn trust_failures_back_off_and_open_a_circuit() {
        let start = Instant::now();
        let mut state = TrustFailureState::default();
        let first = SessionId::new(1);
        let second = SessionId::new(2);
        let third = SessionId::new(3);
        let summary = |session_id, closed| pathchord_path::SessionAdmissionSummary {
            session_id,
            closed,
            trust_failure: closed,
            fresh_status: !closed,
            ready_paths: usize::from(!closed),
        };
        state.observe(summary(first, true), start);
        assert!(!state.can_attempt(start));
        assert!(state.can_attempt(start + Duration::from_secs(1)));
        state.observe(summary(second, false), start + Duration::from_secs(1));
        state.observe(summary(second, true), start + Duration::from_secs(1));
        state.observe(summary(third, false), start + Duration::from_secs(3));
        state.observe(summary(third, true), start + Duration::from_secs(3));
        assert!(!state.can_attempt(start + Duration::from_secs(4)));
        assert!(state.can_attempt(start + TRUST_FAILURE_COOLDOWN + Duration::from_secs(4)));
    }
}

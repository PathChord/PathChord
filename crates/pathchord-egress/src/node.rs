use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use pathchord_core::{
    AdmissionReason, CAPABILITY_SESSION_SUSPEND, CapacityState, ErrorClass, PathReady,
    ProtocolLimits, SessionId, SessionState, TargetEndpoint,
};
use pathchord_path::diagnostics::{
    DiagnosticHistory, DiagnosticLevel, DiagnosticRole, DiagnosticSnapshot, PathAttribution,
};
use pathchord_path::{
    AuthorizationClose, BoxedSessionStream, BoxedUdpTargetSocket, EgressSessionController,
    EgressSessionHandle, EgressStatusConfig, EgressStatusProvider, EgressStatusSample,
    EgressStreamFactory, EgressStreamOpenError, MultipathPathObservation, PathTlsCredentials,
    PathTlsMode, PathTlsPins, SessionDiagnostics, SessionRuntimeError, SessionTicketStore,
    SuspensionStats, TicketClaim, TlsAttach, TlsPathAdmission, TlsRecordStream, UdpTargetError,
    UdpTargetFactory, UdpTargetSocket, WireBudget, WirePriority, accept_path_tls,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket, lookup_host};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::{AbortHandle, JoinSet};

use crate::{
    AuthorizationCleanup, AuthorizationDecision, AuthorizationStore, AuthorizationStoreError,
    BoxedTargetConnection, IngressId, TargetConnectError, TargetConnector, TargetRequest,
};

const DEFAULT_PATH_ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PATH_ADMISSION_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct EgressNodeConfig {
    pub binds: Vec<SocketAddr>,
    pub egress_id: String,
    pub identity: Arc<PathTlsCredentials>,
    pub authorizations: Arc<AuthorizationStore>,
    pub protocol_limits: ProtocolLimits,
    pub ready_limits: PathReady,
    pub required_capabilities: u64,
    pub supported_capabilities: u64,
    pub max_concurrent_paths: usize,
    pub capacity_bps: u64,
    pub max_inbound_target_connections: usize,
    pub remote_dns_only: bool,
    pub quota_remaining: Option<u64>,
    pub traffic_multiplier_basis_points: u32,
}

/// Bounded live resources projected from the same set of Egress Session snapshots.
pub struct EgressResourceSnapshot {
    pub paths: Vec<serde_json::Value>,
    pub streams: Vec<serde_json::Value>,
    pub sessions: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressNodeSnapshot {
    pub local_addr: SocketAddr,
    pub local_addrs: Vec<SocketAddr>,
    pub listeners: Vec<EgressListenerSnapshot>,
    pub authorization_generation: u64,
    pub accepted_paths: u64,
    pub admitted_paths: u64,
    pub rejected_paths: u64,
    pub failed_paths: u64,
    pub duplicate_sessions: u64,
    pub completed_sessions: u64,
    pub active_paths: usize,
    pub active_sessions: usize,
    /// Subset of live Sessions currently holding resources without a ready Path.
    pub suspended_sessions: usize,
    /// Counters cover live and retired Sessions. The duration and reason
    /// describe the latest retired Session that encountered a suspension.
    pub suspension: SuspensionStats,
    pub active_streams: usize,
    pub active_target_connections: u64,
    pub target_open_attempts: u64,
    pub target_open_successes: u64,
    pub target_open_failures: u64,
    pub last_target_open: Option<TargetOpenObservation>,
    pub last_session_end: Option<&'static str>,
    pub last_session_end_generation: Option<u64>,
    pub running: bool,
    pub quota_remaining: Option<u64>,
    pub traffic_multiplier_basis_points: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressListenerSnapshot {
    pub accepts: u64,
    pub failures: u64,
    pub endpoint_index: usize,
    pub state: &'static str,
    pub failure_reason: Option<&'static str>,
}

/// Bounded, credential-free observation of the latest Egress target-open
/// attempt. The hostname is the target supplied by Ingress and is retained
/// only to distinguish DNS/TCP failures for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetOpenObservation {
    pub hostname: String,
    pub port: u16,
    pub phase: &'static str,
    pub result: &'static str,
    pub error_kind: Option<&'static str>,
}

#[derive(Debug, Error)]
pub enum EgressNodeError {
    #[error("Egress listener failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("Egress authorization store failed: {0}")]
    Authorization(#[from] AuthorizationStoreError),
    #[error("Egress node configuration is invalid: {0}")]
    InvalidConfig(&'static str),
    #[error("all Egress listeners stopped accepting connections")]
    ListenersStopped,
    #[error("Egress node is already running")]
    AlreadyRunning,
    #[error("Egress runtime state lock is unavailable")]
    RuntimeStateLock,
    #[error("Egress Path task failed: {0}")]
    Task(String),
    #[error("Egress authorization cleanup is still pending")]
    CleanupPending,
    #[error("Egress authorization cleanup timed out")]
    CleanupTimeout,
    #[error("Egress diagnostic identity generation failed")]
    DiagnosticIdentity,
}

pub struct EgressNode<C> {
    listeners: Vec<Arc<TcpListener>>,
    local_addr: SocketAddr,
    local_addrs: Vec<SocketAddr>,
    listeners_state: Arc<Mutex<Vec<EgressListenerSnapshot>>>,
    config: Arc<EgressNodeConfig>,
    admission_timeout: Duration,
    tickets: Arc<SessionTicketStore>,
    tls_configs: Arc<TlsConfigCache>,
    connector: Arc<C>,
    runtime: Arc<Mutex<NodeRuntimeState>>,
    observations: Arc<NodeObservations>,
    running: AtomicBool,
    next_path_token: AtomicU64,
    session_status: EgressStatusConfig,
    status_provider: Arc<NodeStatusProvider>,
}

impl<C> std::fmt::Debug for EgressNode<C> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EgressNode")
            .field("local_addr", &self.local_addr)
            .field("config", &self.config)
            .field("running", &self.running.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl<C> EgressNode<C>
where
    C: TargetConnector + 'static,
{
    pub async fn bind(config: EgressNodeConfig, connector: C) -> Result<Self, EgressNodeError> {
        validate_config(&config)?;
        let snapshot = config.authorizations.snapshot()?;
        let public_key = config
            .identity
            .fingerprint()
            .map_err(|_| EgressNodeError::InvalidConfig("invalid TLS identity"))?;
        if snapshot.egress_id().as_str() != config.egress_id
            || *snapshot.egress_public_key() != public_key
        {
            return Err(EgressNodeError::InvalidConfig(
                "authorization store identity does not match the node key",
            ));
        }
        let mut listeners = Vec::with_capacity(config.binds.len());
        let mut local_addrs = Vec::with_capacity(config.binds.len());
        for bind in &config.binds {
            let listener = TcpListener::bind(*bind).await?;
            local_addrs.push(listener.local_addr()?);
            listeners.push(Arc::new(listener));
        }
        let local_addr = local_addrs[0];
        let listeners_state = Arc::new(Mutex::new(
            local_addrs
                .iter()
                .enumerate()
                .map(|(endpoint_index, _)| EgressListenerSnapshot {
                    accepts: 0,
                    failures: 0,
                    endpoint_index,
                    state: "configured",
                    failure_reason: None,
                })
                .collect(),
        ));
        let session_status = EgressStatusConfig {
            capacity_bps: config.capacity_bps,
            max_inbound_target_connections: config.max_inbound_target_connections,
            quota_remaining: config.quota_remaining,
            traffic_multiplier_basis_points: config.traffic_multiplier_basis_points,
        };
        let runtime = Arc::new(Mutex::new(NodeRuntimeState::default()));
        let observations = Arc::new(NodeObservations {
            diagnostics: Some(Arc::new(
                DiagnosticHistory::new(DiagnosticRole::Egress)
                    .map_err(|_| EgressNodeError::DiagnosticIdentity)?,
            )),
            ..NodeObservations::default()
        });
        let wire_budget = Arc::new(WireBudget::new(config.capacity_bps).ok_or(
            EgressNodeError::InvalidConfig("capacity is below one byte per second"),
        )?);
        let now = Instant::now();
        let status_provider = Arc::new(NodeStatusProvider {
            runtime: Arc::clone(&runtime),
            observations: Arc::clone(&observations),
            status: session_status,
            target_slots: Arc::new(Semaphore::new(config.max_inbound_target_connections)),
            wire_budget,
            estimator: Mutex::new(CapacityEstimator::new(now)),
        });
        let tickets = Arc::new(SessionTicketStore::new(path_safety_ceiling(&config)));
        Ok(Self {
            listeners,
            local_addr,
            local_addrs,
            listeners_state,
            config: Arc::new(config),
            admission_timeout: DEFAULT_PATH_ADMISSION_TIMEOUT,
            tickets,
            tls_configs: Arc::new(TlsConfigCache::default()),
            connector: Arc::new(connector),
            runtime,
            observations,
            running: AtomicBool::new(false),
            next_path_token: AtomicU64::new(1),
            session_status,
            status_provider,
        })
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Bounds the complete TLS handshake and ATTACH exchange before a Path
    /// can retain a live Session. Cancellation also releases its Path permit.
    pub fn with_admission_timeout(mut self, timeout: Duration) -> Result<Self, EgressNodeError> {
        if timeout.is_zero() || timeout > MAX_PATH_ADMISSION_TIMEOUT {
            return Err(EgressNodeError::InvalidConfig(
                "Path admission timeout must be positive and at most 60 seconds",
            ));
        }
        self.admission_timeout = timeout;
        Ok(self)
    }

    pub fn with_status_config(
        mut self,
        status: EgressStatusConfig,
    ) -> Result<Self, EgressNodeError> {
        if status.capacity_bps == 0
            || !(1..=Semaphore::MAX_PERMITS).contains(&status.max_inbound_target_connections)
        {
            return Err(EgressNodeError::InvalidConfig(
                "status capacity or target-connection limit is out of range",
            ));
        }
        self.session_status = status;
        let provider = Arc::get_mut(&mut self.status_provider)
            .expect("status provider is not shared before starting the node");
        provider.status = status;
        provider.target_slots = Arc::new(Semaphore::new(status.max_inbound_target_connections));
        Ok(self)
    }

    pub fn diagnostic_snapshot(&self) -> Option<DiagnosticSnapshot> {
        self.observations
            .diagnostics
            .as_ref()
            .map(|history| history.snapshot())
    }

    /// Reads the same node-wide capacity and admission producer used by authenticated STATUS_REPORTs.
    pub fn status_sample(&self) -> EgressStatusSample {
        self.status_provider.sample()
    }

    pub fn snapshot(&self) -> Result<EgressNodeSnapshot, EgressNodeError> {
        let generation = self.config.authorizations.snapshot()?.generation();
        let runtime = self
            .runtime
            .lock()
            .map_err(|_| EgressNodeError::RuntimeStateLock)?;
        let last_end = *self
            .observations
            .last_session_end
            .lock()
            .map_err(|_| EgressNodeError::RuntimeStateLock)?;
        // Sample each controller once so connectivity cannot combine a closed
        // Session's remaining Paths with another Session's live count.
        let mut suspension = runtime.retired_suspension;
        let (mut active_paths, mut active_sessions, mut suspended_sessions, mut active_streams) =
            (0, 0, 0, 0);
        for controller in runtime
            .sessions
            .values()
            .filter_map(|session| session.controller.as_ref())
        {
            let snapshot = controller.snapshot();
            add_suspension_counters(&mut suspension, &snapshot.suspension);
            if !snapshot.closed {
                active_paths += snapshot.ready_paths;
                active_sessions += 1;
                suspended_sessions += usize::from(snapshot.state == SessionState::Suspended);
                active_streams += snapshot.active_streams;
            }
        }
        Ok(EgressNodeSnapshot {
            local_addr: self.local_addr,
            local_addrs: self.local_addrs.clone(),
            listeners: self
                .listeners_state
                .lock()
                .map_err(|_| EgressNodeError::RuntimeStateLock)?
                .clone(),
            authorization_generation: generation,
            accepted_paths: self.observations.accepted.load(Ordering::Relaxed),
            admitted_paths: self.observations.admitted.load(Ordering::Relaxed),
            rejected_paths: self.observations.rejected.load(Ordering::Relaxed),
            failed_paths: self.observations.failed.load(Ordering::Relaxed),
            duplicate_sessions: self.observations.duplicates.load(Ordering::Relaxed),
            completed_sessions: self.observations.completed.load(Ordering::Relaxed),
            active_paths,
            active_sessions,
            suspended_sessions,
            suspension,
            active_streams,
            active_target_connections: self.observations.active_targets.load(Ordering::Relaxed),
            target_open_attempts: self
                .observations
                .target_open_attempts
                .load(Ordering::Relaxed),
            target_open_successes: self
                .observations
                .target_open_successes
                .load(Ordering::Relaxed),
            target_open_failures: self
                .observations
                .target_open_failures
                .load(Ordering::Relaxed),
            last_target_open: self
                .observations
                .last_target_open
                .lock()
                .map_err(|_| EgressNodeError::RuntimeStateLock)?
                .clone(),
            last_session_end: last_end.map(|end| end.reason),
            last_session_end_generation: last_end.and_then(|end| end.generation),
            running: self.running.load(Ordering::Relaxed),
            quota_remaining: self.config.quota_remaining,
            traffic_multiplier_basis_points: self.config.traffic_multiplier_basis_points,
        })
    }

    /// Return live Path and Session counts by enrolled Ingress identity.
    pub fn authorization_activity(
        &self,
    ) -> Result<BTreeMap<String, (usize, usize)>, EgressNodeError> {
        Ok(self.authorization_activity_snapshot()?.totals)
    }

    pub fn authorization_activity_snapshot(
        &self,
    ) -> Result<AuthorizationActivity, EgressNodeError> {
        let runtime = self
            .runtime
            .lock()
            .map_err(|_| EgressNodeError::RuntimeStateLock)?;
        let mut activity = AuthorizationActivity::default();
        for ((ingress_id, _), session) in &runtime.sessions {
            if let Some(controller) = &session.controller {
                let snapshot = controller.snapshot();
                if !snapshot.closed {
                    // Joined Paths must use the bootstrap identity, even when two
                    // fingerprints are authorized for the same logical device.
                    let key = URL_SAFE_NO_PAD.encode(session.ingress_public_key);
                    let counts = activity
                        .by_fingerprint
                        .entry(ingress_id.clone())
                        .or_default()
                        .entry(key)
                        .or_default();
                    counts.0 += snapshot.ready_paths;
                    counts.1 += 1;
                    let entry = activity.totals.entry(ingress_id.clone()).or_default();
                    entry.0 += snapshot.ready_paths;
                    entry.1 += 1;
                }
            }
        }
        Ok(activity)
    }

    /// Snapshot live Session resources for the Egress management adapter.
    pub fn management_resources(
        &self,
    ) -> Result<(Vec<serde_json::Value>, Vec<serde_json::Value>), EgressNodeError> {
        let snapshot = self.management_resource_snapshot()?;
        Ok((snapshot.paths, snapshot.streams))
    }

    pub fn management_resource_snapshot(&self) -> Result<EgressResourceSnapshot, EgressNodeError> {
        let runtime = self
            .runtime
            .lock()
            .map_err(|_| EgressNodeError::RuntimeStateLock)?;
        let endpoint_by_path = runtime
            .paths
            .values()
            .filter_map(|control| {
                control
                    .metadata
                    .as_ref()
                    .map(|metadata| (metadata.path_id, metadata.endpoint_index))
            })
            .collect::<HashMap<_, _>>();
        let mut paths = Vec::new();
        let mut streams = Vec::new();
        let mut sessions = Vec::new();
        for ((ingress_id, session_id), session) in &runtime.sessions {
            let Some(controller) = &session.controller else {
                continue;
            };
            let snapshot = controller.snapshot();
            sessions.push(serde_json::json!({
                "session_id": session_id.to_string(), "ingress_id": ingress_id,
                "egress_id": self.config.egress_id,
                "state": format!("{:?}", snapshot.state).to_ascii_lowercase(),
                "suspension_count": snapshot.suspension.count,
                "suspension_recoveries": snapshot.suspension.recoveries,
                "suspension_expired": snapshot.suspension.expired,
                "suspension_rejected": snapshot.suspension.rejected,
                "suspension_udp_drops": snapshot.suspension.udp_drops,
                "suspension_duration_ms": snapshot.suspension.duration_ms,
                "suspension_last_reason": snapshot.suspension.last_reason,
                "retained_outbound_bytes": snapshot.retained_outbound_bytes,
                "ready_path_count": snapshot.ready_paths,
                "usable_path_count": snapshot.usable_paths,
                "replication_downstream_used_bps": snapshot.local_replication_used_bps,
                "replication_upstream_used_bps": serde_json::Value::Null,
            }));
            for (path_id, quality) in snapshot.path_quality {
                paths.push(serde_json::json!({
                    "path_id": path_id.to_string(), "session_id": session_id.to_string(),
                    "egress_id": self.config.egress_id,
                    "endpoint_index": endpoint_by_path.get(&path_id).copied(),
                    "state": snapshot.path_states.get(&path_id)
                        .map(|state| format!("{state:?}").to_ascii_lowercase()),
                    "rtt_ms": quality.sampled_rtt.then_some(quality.rtt_ms), "jitter_ms": quality.sampled_rtt.then_some(quality.jitter_ms),
                    "frame_sent": quality.frame_sent, "frame_received": quality.frame_received,
                    "frame_lost": quality.frame_lost, "frame_duplicate": quality.frame_duplicate,
                    "congestion_window": quality.congestion_window_bytes,
                    "loss_ppm": quality.sampled_rtt.then_some(quality.loss_ppm), "throughput_bps": quality.sampled_throughput.then_some(quality.throughput_bps),
                    "reordering_events": quality.reordering_events,
                    "exclusion_reason": quality.exclusion_reason.map(|value| format!("{value:?}").to_ascii_lowercase()),
                }));
            }
            for stream in snapshot.streams.values() {
                streams.push(serde_json::json!({
                    "stream_id": stream.stream_id.to_string(), "session_id": session_id.to_string(),
                    "egress_id": self.config.egress_id, "state": format!("{:?}", stream.state).to_ascii_lowercase(),
                    "bytes_sent": stream.bytes_sent, "bytes_received": stream.bytes_received,
                    "bytes_acked": stream.bytes_acked, "retransmissions": stream.retransmissions,
                    "reorder_buffer_bytes": stream.reorder_buffer_bytes, "receive_window": stream.receive_window,
                    "opened_at_ms": stream.opened_at_ms, "closed_at_ms": stream.closed_at_ms,
                    "close_reason": stream.close_reason,
                    "traffic_class": stream.traffic_class.as_ref().map(|class| &class.name),
                }));
            }
        }
        Ok(EgressResourceSnapshot {
            paths,
            streams,
            sessions,
        })
    }

    /// Apply only an already approved, target-bound directory entry. The
    /// admission fence and cleanup receipt use the same mutation gate as
    /// local control requests. Repeating a lost response resumes cleanup.
    pub async fn apply_sync(
        &self,
        approved: &pathchord_peer_trust::Approved,
        expected_generation: u64,
        actor: &str,
        request_id: &str,
        deadline: Duration,
    ) -> Result<crate::AuthorizationMutationResult, EgressNodeError> {
        let store = &self.config.authorizations;
        let _gate = store.lock_mutations().await;
        let result = store.apply_sync(approved, expected_generation, actor, request_id)?;
        self.finish_mutation(actor, request_id, result, deadline)
            .await
    }

    pub async fn mutate_authorization(
        &self,
        request: crate::AuthorizationMutationRequest,
        deadline: Duration,
    ) -> Result<crate::AuthorizationMutationResult, EgressNodeError> {
        let store = &self.config.authorizations;
        let _gate = store.lock_mutations().await;
        let result = store.mutate(request.clone())?;
        self.finish_mutation(&request.actor_id, &request.request_id, result, deadline)
            .await
    }

    async fn finish_mutation(
        &self,
        actor: &str,
        id: &str,
        mut result: crate::AuthorizationMutationResult,
        deadline: Duration,
    ) -> Result<crate::AuthorizationMutationResult, EgressNodeError> {
        if !result.cleanup_complete {
            result.cleanup = self.reconcile_authorizations_until(deadline).await?;
            self.config
                .authorizations
                .record_cleanup(actor, id, result.cleanup)?;
            result.cleanup_complete = true;
        }
        Ok(result)
    }

    pub fn reconcile_authorizations(&self) -> Result<AuthorizationCleanup, EgressNodeError> {
        let CleanupBarrier {
            cleanup,
            tokens,
            targets,
        } = self.begin_authorization_cleanup()?;
        if tokens.is_empty()
            && targets
                .iter()
                .all(|targets| targets.load(Ordering::Relaxed) == 0)
        {
            return Ok(cleanup);
        }
        Err(EgressNodeError::CleanupPending)
    }

    pub async fn reconcile_authorizations_until(
        &self,
        deadline: Duration,
    ) -> Result<AuthorizationCleanup, EgressNodeError> {
        let CleanupBarrier {
            cleanup,
            tokens,
            targets,
        } = self.begin_authorization_cleanup()?;
        if tokens.is_empty() && targets.is_empty() {
            return Ok(cleanup);
        }
        let wait = async {
            loop {
                let paths_closed = self.runtime.lock().is_ok_and(|runtime| {
                    tokens
                        .iter()
                        .all(|token| !runtime.paths.contains_key(token))
                });
                let targets_closed = targets
                    .iter()
                    .all(|targets| targets.load(Ordering::Relaxed) == 0);
                if paths_closed && targets_closed {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(deadline, wait)
            .await
            .map_err(|_| EgressNodeError::CleanupTimeout)?;
        Ok(cleanup)
    }

    fn begin_authorization_cleanup(&self) -> Result<CleanupBarrier, EgressNodeError> {
        let runtime = self
            .runtime
            .lock()
            .map_err(|_| EgressNodeError::RuntimeStateLock)?;
        // Claim registration takes the same lock before reading authorization.
        // A mutation has committed before this cleanup begins; holding the lock
        // across the snapshot fences both already-registered and pending Paths.
        let snapshot = self.config.authorizations.snapshot()?;
        let mut cleanup = AuthorizationCleanup::default();
        let mut tokens = HashSet::new();
        let mut targets = Vec::new();
        let mut revoked_sessions = Vec::new();
        for (token, control) in &runtime.paths {
            let Some(metadata) = &control.metadata else {
                // Its identity is not known yet. Abort and join the pending
                // handshake so it cannot claim an authorization observed
                // before this mutation committed.
                tokens.insert(*token);
                control.abort.abort();
                continue;
            };
            let ingress = IngressId::new(metadata.ingress_id.clone());
            let decision = snapshot.authorize(&ingress, &metadata.ingress_public_key);
            if let AuthorizationDecision::Denied(denial) = decision {
                tokens.insert(*token);
                // The owner alone holds the Session's target counter and
                // remains part of the barrier after bootstrap retirement.
                let owns_session = runtime
                    .sessions
                    .get(&(metadata.ingress_id.clone(), metadata.session_id))
                    .is_some_and(|session| session.owner_token == *token);
                if owns_session {
                    self.tickets.retire_session(metadata.session_id);
                    cleanup.sessions += 1;
                    if let Some(controller) = &metadata.controller {
                        cleanup.paths += controller.attached_path_count() as u64;
                        cleanup.streams += controller.active_stream_count() as u64;
                        let generation = snapshot
                            .records
                            .get(&ingress)
                            .map_or(snapshot.generation(), |record| record.record_generation);
                        let cause = match denial {
                            crate::DenialReason::Disabled => {
                                AuthorizationClose::Disabled { generation }
                            }
                            crate::DenialReason::Revoked
                            | crate::DenialReason::KeyMismatch
                            | crate::DenialReason::NotEnrolled => {
                                AuthorizationClose::Revoked { generation }
                            }
                        };
                        revoked_sessions.push((controller, cause));
                    }
                    // The Session counter also includes UDP target sockets.
                    cleanup.target_connections += metadata.active_targets.load(Ordering::Relaxed);
                    targets.push(Arc::clone(&metadata.active_targets));
                }
                if metadata.controller.is_none() {
                    // Bootstrap admission has not registered its actor yet.
                    control.abort.abort();
                }
            }
        }
        // Count before waking any actor. Terminate each Session once, even
        // if its bootstrap Path retired or the Path command queue is full.
        // Pending joins unwind when the actor drops its command receiver.
        for (controller, cause) in revoked_sessions {
            controller.revoke_authorization(cause);
        }
        Ok(CleanupBarrier {
            cleanup,
            tokens,
            targets,
        })
    }

    pub async fn run_until_shutdown<F>(
        &self,
        shutdown: F,
    ) -> Result<EgressNodeSnapshot, EgressNodeError>
    where
        F: Future<Output = ()> + Send,
    {
        if self
            .running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(EgressNodeError::AlreadyRunning);
        }
        let _guard = RunGuard {
            running: &self.running,
            runtime: Arc::clone(&self.runtime),
        };
        let semaphore = Arc::new(Semaphore::new(path_safety_ceiling(&self.config)));
        let (events_sender, mut events) = mpsc::channel(1024);
        let events_tx = NodeEventSender(events_sender);
        let mut tasks = JoinSet::new();
        let (accepted_sender, mut accepted) = mpsc::channel(1024);
        let mut acceptors = JoinSet::new();
        for (endpoint_index, listener) in self.listeners.iter().cloned().enumerate() {
            let accepted_sender = accepted_sender.clone();
            acceptors.spawn(async move {
                accept_connections(endpoint_index, accepted_sender, || listener.accept()).await;
            });
        }
        drop(accepted_sender);
        let mut shutdown = Box::pin(shutdown);
        let mut expiry = Box::pin(self.config.authorizations.expiry_due());

        loop {
            tokio::select! {
                () = shutdown.as_mut() => break,
                result = expiry.as_mut()=>{
                    result?;
                    if self.config.authorizations.expire_grants()?{
                        // Awaiting a cleanup barrier in this loop would block
                        // pending claims. Signal actors and keep draining events.
                        self.begin_authorization_cleanup()?;
                    }
                    expiry.set(self.config.authorizations.expiry_due());
                }
                event = accepted.recv() => {
                    let event = event.ok_or(EgressNodeError::ListenersStopped)?;
                    let (endpoint_index, stream) = match event {
                        ListenerEvent::Accepted {
                            endpoint_index,
                            stream,
                        } => {
                            self.record_accept(endpoint_index, true)?;
                            (endpoint_index, stream)
                        },
                        ListenerEvent::Failed {
                            endpoint_index,
                        } => {
                            self.record_accept(endpoint_index, false)?;
                            continue;
                        }
                    };
                    self.observations.accepted.fetch_add(1, Ordering::Relaxed);
                    // Retained targets can occupy every slot. The TLS mode is
                    // unknown here, so leave room for bounded recovery handshakes
                    // and recheck admission after authentication.
                    let status = self.status_provider.sample();
                    if !status.admission_allowed
                        && (status.active_sessions == 0
                            || self.config.supported_capabilities & CAPABILITY_SESSION_SUSPEND == 0)
                    {
                        self.observations.rejected.fetch_add(1, Ordering::Relaxed);
                        drop(stream);
                        continue;
                    }
                    let permit = match Arc::clone(&semaphore).try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            self.observations.rejected.fetch_add(1, Ordering::Relaxed);
                            drop(stream);
                            continue;
                        }
                    };
                    let token = self.next_path_token.fetch_add(1, Ordering::Relaxed);
                    let active_targets = Arc::new(AtomicU64::new(0));
                    let mut runtime = self.runtime.lock()
                        .map_err(|_| EgressNodeError::RuntimeStateLock)?;
                    // Construct the guard before spawning so cancellation
                    // before the task's first poll still removes its registration.
                    let guard = PathTaskGuard {
                        token,
                        runtime: Arc::clone(&self.runtime),
                    };
                    let task = tasks.spawn(run_path_task(
                        guard,
                        permit,
                        endpoint_index,
                        stream,
                        Arc::clone(&self.config),
                        Arc::clone(&self.tickets),
                        Arc::clone(&self.tls_configs),
                        self.admission_timeout,
                        Arc::clone(&self.connector),
                        Arc::clone(&self.observations),
                        Arc::clone(&active_targets),
                        self.session_status,
                        Arc::clone(&self.status_provider),
                        events_tx.clone(),
                    ));
                    runtime.paths.insert(token, PathControl {
                            abort: task,
                            endpoint_index,
                            metadata: None,
                        });
                }
                event = events.recv() => {
                    if let Some(event) = event {
                        self.handle_event(event)?;
                    }
                }
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(error)) = joined
                        && !error.is_cancelled()
                    {
                        self.observations.failed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }

        {
            let runtime = self
                .runtime
                .lock()
                .map_err(|_| EgressNodeError::RuntimeStateLock)?;
            for control in runtime.paths.values() {
                control.abort.abort();
            }
        }
        tasks.abort_all();
        while let Some(result) = tasks.join_next().await {
            if let Err(error) = result
                && !error.is_cancelled()
            {
                self.observations.failed.fetch_add(1, Ordering::Relaxed);
            }
        }
        acceptors.abort_all();
        while let Some(result) = acceptors.join_next().await {
            if let Err(error) = result
                && !error.is_cancelled()
            {
                self.observations.failed.fetch_add(1, Ordering::Relaxed);
            }
        }
        let mut runtime = self
            .runtime
            .lock()
            .map_err(|_| EgressNodeError::RuntimeStateLock)?;
        runtime.paths.clear();
        runtime.sessions.clear();
        drop(runtime);
        self.running.store(false, Ordering::Release);
        self.snapshot()
    }

    fn handle_event(&self, event: NodeEvent) -> Result<(), EgressNodeError> {
        match event {
            NodeEvent::Claim {
                token,
                ingress_id,
                ingress_public_key,
                session_id,
                path_id,
                active_targets,
                mode,
                reply,
            } => {
                let admit_new = self.status_provider.sample().admission_allowed;
                let mut runtime = self
                    .runtime
                    .lock()
                    .map_err(|_| EgressNodeError::RuntimeStateLock)?;
                let authorization = self.config.authorizations.snapshot()?;
                let ingress = IngressId::new(ingress_id.clone());
                let decision = authorization.authorize(&ingress, &ingress_public_key);
                if !matches!(decision, AuthorizationDecision::Authorized { .. }) {
                    self.observations.rejected.fetch_add(1, Ordering::Relaxed);
                    let _ = reply.send(ClaimDecision::Reject);
                    return Ok(());
                }
                let key = (ingress_id.clone(), session_id);
                let existing = runtime
                    .sessions
                    .get(&key)
                    .and_then(|session| session.controller.clone());
                if runtime.sessions.contains_key(&key) && existing.is_none() {
                    self.observations.duplicates.fetch_add(1, Ordering::Relaxed);
                    self.observations.rejected.fetch_add(1, Ordering::Relaxed);
                    let _ = reply.send(ClaimDecision::Reject);
                    return Ok(());
                }
                // A suspended owner keeps its Session slot even after releasing
                // the physical Path permit. A ticket joins only that same owner
                // with the original peer credential, including during key overlap.
                let admissible = match mode {
                    PathTlsMode::Bootstrap => {
                        admit_new
                            && existing.is_none()
                            && runtime.sessions.len() < path_safety_ceiling(&self.config)
                    }
                    PathTlsMode::Join => existing.as_ref().is_some_and(|controller| {
                        let snapshot = controller.snapshot();
                        !snapshot.closed
                            && (admit_new || snapshot.state == SessionState::Suspended)
                            && runtime
                                .sessions
                                .get(&key)
                                .and_then(|entry| runtime.paths.get(&entry.owner_token))
                                .and_then(|owner| owner.metadata.as_ref())
                                .is_some_and(|owner| owner.ingress_public_key == ingress_public_key)
                    }),
                };
                if !admissible {
                    self.observations.rejected.fetch_add(1, Ordering::Relaxed);
                    let _ = reply.send(ClaimDecision::Reject);
                    return Ok(());
                }
                let Some(control) = runtime.paths.get_mut(&token) else {
                    let _ = reply.send(ClaimDecision::Reject);
                    return Ok(());
                };
                control.metadata = Some(ActivePathMetadata {
                    ingress_id: ingress_id.clone(),
                    ingress_public_key,
                    session_id,
                    path_id,
                    endpoint_index: control.endpoint_index,
                    active_targets,
                    controller: existing.clone(),
                });
                let decision = if let Some(controller) = existing {
                    ClaimDecision::Existing(controller)
                } else {
                    runtime.sessions.insert(
                        key,
                        SessionRegistration {
                            ingress_public_key,
                            owner_token: token,
                            controller: None,
                        },
                    );
                    ClaimDecision::New
                };
                self.observations.admitted.fetch_add(1, Ordering::Relaxed);
                let _ = reply.send(decision);
            }
            NodeEvent::RegisterController {
                token,
                ingress_id,
                session_id,
                controller,
            } => {
                let mut runtime = self
                    .runtime
                    .lock()
                    .map_err(|_| EgressNodeError::RuntimeStateLock)?;
                if let Some(session) = runtime.sessions.get_mut(&(ingress_id, session_id))
                    && session.owner_token == token
                {
                    session.controller = Some(controller.clone());
                }
                if let Some(control) = runtime.paths.get_mut(&token)
                    && let Some(metadata) = control.metadata.as_mut()
                {
                    metadata.controller = Some(controller);
                }
            }
            NodeEvent::Rejected => {
                self.observations.rejected.fetch_add(1, Ordering::Relaxed);
            }
            NodeEvent::Failed => {
                self.observations.failed.fetch_add(1, Ordering::Relaxed);
            }
            NodeEvent::Completed => {
                self.observations.completed.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    fn record_accept(&self, endpoint_index: usize, success: bool) -> Result<(), EgressNodeError> {
        let mut listeners = self
            .listeners_state
            .lock()
            .map_err(|_| EgressNodeError::RuntimeStateLock)?;
        if let Some(listener) = listeners.get_mut(endpoint_index) {
            if success {
                listener.state = "available";
                listener.failure_reason = None;
                listener.accepts = listener.accepts.saturating_add(1);
            } else {
                listener.state = "failed";
                listener.failure_reason = Some("accept");
                listener.failures = listener.failures.saturating_add(1);
            }
        }
        Ok(())
    }
}

fn validate_config(config: &EgressNodeConfig) -> Result<(), EgressNodeError> {
    if config.egress_id.is_empty() {
        return Err(EgressNodeError::InvalidConfig("EgressID is empty"));
    }
    if config.binds.is_empty() || config.binds.len() > 32 || {
        let mut unique = BTreeSet::new();
        config.binds.iter().any(|bind| !unique.insert(*bind))
    } {
        return Err(EgressNodeError::InvalidConfig(
            "binds must contain 1 to 32 unique SocketAddr values",
        ));
    }
    if config.max_concurrent_paths == 0 {
        return Err(EgressNodeError::InvalidConfig(
            "max_concurrent_paths must be greater than zero",
        ));
    }
    if config.capacity_bps == 0
        || !(1..=Semaphore::MAX_PERMITS).contains(&config.max_inbound_target_connections)
        || config.traffic_multiplier_basis_points == 0
    {
        return Err(EgressNodeError::InvalidConfig(
            "status capacity, target-connection limit, or traffic multiplier is out of range",
        ));
    }
    if config.required_capabilities & config.supported_capabilities != config.required_capabilities
    {
        return Err(EgressNodeError::InvalidConfig(
            "required capabilities are not supported",
        ));
    }
    if config.ready_limits.max_frame_payload == 0
        || config.ready_limits.max_control_payload == 0
        || config.ready_limits.max_session_buffering == 0
        || config.ready_limits.max_frame_payload > config.protocol_limits.max_frame_payload() as u64
        || config.ready_limits.max_control_payload
            > config.protocol_limits.max_control_payload() as u64
        || config.ready_limits.max_session_buffering
            > config.protocol_limits.max_session_buffering() as u64
        || config.ready_limits.max_control_payload > config.ready_limits.max_frame_payload
    {
        return Err(EgressNodeError::InvalidConfig(
            "PATH_READY limits exceed local limits",
        ));
    }
    Ok(())
}

fn path_safety_ceiling(config: &EgressNodeConfig) -> usize {
    // Keep the authored path-admission bound, but constrain it by the amount
    // of session buffering the selected profile can safely retain. A missing
    // or unusably small profile falls back to one Path instead of opening an
    // unbounded admission surface.
    let profile_limit = (config.ready_limits.max_session_buffering / (16 * 1024)) as usize;
    config.max_concurrent_paths.min(profile_limit.max(1)).max(1)
}

#[derive(Default)]
struct NodeRuntimeState {
    retired_suspension: SuspensionStats,
    paths: HashMap<u64, PathControl>,
    sessions: HashMap<(String, SessionId), SessionRegistration>,
}

fn add_suspension_counters(total: &mut SuspensionStats, current: &SuspensionStats) {
    total.count = total.count.saturating_add(current.count);
    total.recoveries = total.recoveries.saturating_add(current.recoveries);
    total.expired = total.expired.saturating_add(current.expired);
    total.rejected = total.rejected.saturating_add(current.rejected);
    total.udp_drops = total.udp_drops.saturating_add(current.udp_drops);
}

async fn accept_connections<F>(
    endpoint_index: usize,
    sender: mpsc::Sender<ListenerEvent>,
    mut accept: impl FnMut() -> F,
) where
    F: Future<Output = std::io::Result<(TcpStream, SocketAddr)>> + Send,
{
    use std::io::ErrorKind;
    const INITIAL_DELAY: Duration = Duration::from_millis(10);
    let mut delay = INITIAL_DELAY;
    loop {
        match accept().await {
            Ok((stream, _)) => {
                delay = INITIAL_DELAY;
                if sender
                    .send(ListenerEvent::Accepted {
                        endpoint_index,
                        stream,
                    })
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Err(error) => {
                if sender
                    .send(ListenerEvent::Failed { endpoint_index })
                    .await
                    .is_err()
                    || matches!(
                        error.kind(),
                        ErrorKind::InvalidInput | ErrorKind::NotConnected | ErrorKind::Unsupported
                    )
                {
                    return;
                }
                // Aborted connections and descriptor pressure need not outlive
                // the listener. Avoid spinning while resources are scarce.
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(1));
            }
        }
    }
}

enum ListenerEvent {
    Accepted {
        endpoint_index: usize,
        stream: TcpStream,
    },
    Failed {
        endpoint_index: usize,
    },
}

struct CleanupBarrier {
    cleanup: AuthorizationCleanup,
    tokens: HashSet<u64>,
    targets: Vec<Arc<AtomicU64>>,
}

/// Counts are (ready Paths, live Sessions) from one locked runtime observation.
#[derive(Default)]
pub struct AuthorizationActivity {
    pub totals: BTreeMap<String, (usize, usize)>,
    pub by_fingerprint: BTreeMap<String, BTreeMap<String, (usize, usize)>>,
}

struct SessionRegistration {
    ingress_public_key: [u8; 32],
    owner_token: u64,
    controller: Option<EgressSessionController>,
}

struct PathControl {
    abort: AbortHandle,
    endpoint_index: usize,
    metadata: Option<ActivePathMetadata>,
}

struct ActivePathMetadata {
    ingress_id: String,
    ingress_public_key: [u8; 32],
    session_id: SessionId,
    path_id: pathchord_core::PathId,
    endpoint_index: usize,
    active_targets: Arc<AtomicU64>,
    controller: Option<EgressSessionController>,
}

#[derive(Clone, Copy)]
struct SessionEnd {
    reason: &'static str,
    generation: Option<u64>,
}

#[derive(Default)]
struct NodeObservations {
    diagnostics: Option<Arc<DiagnosticHistory>>,
    accepted: AtomicU64,
    admitted: AtomicU64,
    rejected: AtomicU64,
    failed: AtomicU64,
    duplicates: AtomicU64,
    completed: AtomicU64,
    active_targets: Arc<AtomicU64>,
    target_open_attempts: AtomicU64,
    target_open_successes: AtomicU64,
    target_open_failures: AtomicU64,
    last_target_open: Mutex<Option<TargetOpenObservation>>,
    last_session_end: Mutex<Option<SessionEnd>>,
}

impl NodeObservations {
    fn observe_target_attempt(&self, request: &TargetRequest) {
        self.target_open_attempts.fetch_add(1, Ordering::Relaxed);
        self.set_target_observation(request, "target_connect", "pending", None);
        if let Some(history) = &self.diagnostics {
            history.record_stage(
                pathchord_path::diagnostics::DiagnosticIds {
                    egress_id: None,
                    session_id: None,
                    path_id: None,
                    stream_id: None,
                    transit_proxy_id: None,
                    attribution: None,
                    attempt_id: None,
                },
                pathchord_path::diagnostics::DiagnosticStage::Target,
                pathchord_path::diagnostics::DiagnosticOutcome::Success,
                None,
                None,
            );
        }
    }

    fn observe_target_success(&self, request: &TargetRequest) {
        self.target_open_successes.fetch_add(1, Ordering::Relaxed);
        self.set_target_observation(request, "target_connect", "opened", None);
    }

    fn observe_target_failure(&self, request: &TargetRequest, error: &TargetConnectError) {
        self.target_open_failures.fetch_add(1, Ordering::Relaxed);
        if let Some(history) = &self.diagnostics {
            history.record_stage(
                pathchord_path::diagnostics::DiagnosticIds {
                    egress_id: None,
                    session_id: None,
                    path_id: None,
                    stream_id: None,
                    transit_proxy_id: None,
                    attribution: None,
                    attempt_id: None,
                },
                pathchord_path::diagnostics::DiagnosticStage::Target,
                pathchord_path::diagnostics::DiagnosticOutcome::Failure,
                Some(pathchord_path::diagnostics::DiagnosticReason::Io),
                None,
            );
        }
        self.set_target_observation(
            request,
            "target_connect",
            "failed",
            Some(target_error_kind(error)),
        );
    }

    fn set_target_observation(
        &self,
        request: &TargetRequest,
        phase: &'static str,
        result: &'static str,
        error_kind: Option<&'static str>,
    ) {
        let hostname = request
            .original_hostname
            .as_deref()
            .map(safe_target_hostname)
            .unwrap_or_else(|| "<ip-candidates>".to_owned());
        if let Ok(mut latest) = self.last_target_open.lock() {
            *latest = Some(TargetOpenObservation {
                hostname,
                port: request.port,
                phase,
                result,
                error_kind,
            });
        }
    }
}

fn safe_target_hostname(hostname: &str) -> String {
    if hostname.len() <= 253
        && hostname
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-:_[]".contains(&byte))
    {
        hostname.to_owned()
    } else {
        "<redacted>".to_owned()
    }
}

fn target_error_kind(error: &TargetConnectError) -> &'static str {
    match error {
        TargetConnectError::InvalidPort
        | TargetConnectError::EmptyHostname
        | TargetConnectError::MissingDestination => "invalid_target",
        TargetConnectError::Connection(message) if message.contains("resolution") => "dns",
        TargetConnectError::Connection(message) if message.contains("timed out") => "timeout",
        TargetConnectError::Connection(_) => "connection",
    }
}

struct NodeStatusProvider {
    runtime: Arc<Mutex<NodeRuntimeState>>,
    observations: Arc<NodeObservations>,
    status: EgressStatusConfig,
    target_slots: Arc<Semaphore>,
    wire_budget: Arc<WireBudget>,
    estimator: Mutex<CapacityEstimator>,
}

#[derive(Debug)]
struct CapacityEstimator {
    last_sample_at: Instant,
    last_total_bytes: u64,
    effective_capacity_bps: u64,
    measured_samples: u32,
    last_rate_bps: u64,
    last_activity_at: Option<Instant>,
}

impl CapacityEstimator {
    fn new(now: Instant) -> Self {
        Self {
            last_sample_at: now,
            last_total_bytes: 0,
            effective_capacity_bps: 0,
            measured_samples: 0,
            last_rate_bps: 0,
            last_activity_at: None,
        }
    }

    fn observe(
        &mut self,
        configured_capacity_bps: u64,
        total_bytes: u64,
        now: Instant,
        active_targets: u64,
        active_streams: u64,
    ) -> (CapacityState, u64, u64) {
        let elapsed = now.duration_since(self.last_sample_at);
        // Several Sessions and incoming Paths can request status in the same
        // interval. Retain the prior rate until a complete sampling window has
        // elapsed, then let an empty window accurately report zero wire rate.
        if elapsed >= Duration::from_secs(1) {
            let elapsed_ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
            let delta = total_bytes.saturating_sub(self.last_total_bytes);
            let rate_bps = delta
                .saturating_mul(8)
                .saturating_mul(1_000)
                .checked_div(elapsed_ms)
                .unwrap_or(0)
                .min(configured_capacity_bps);
            if delta > 0 {
                self.last_activity_at = Some(now);
                self.measured_samples = self.measured_samples.saturating_add(1);
                if self.effective_capacity_bps == 0 {
                    self.effective_capacity_bps = rate_bps.max(1);
                } else if rate_bps.saturating_mul(10_000)
                    < self.effective_capacity_bps.saturating_mul(7_500)
                {
                    // Capacity can disappear quickly; follow a sharp decline
                    // in one sample so new work stops before queues grow.
                    self.effective_capacity_bps = rate_bps.max(1);
                } else if rate_bps > self.effective_capacity_bps {
                    // Recovery is deliberately slow and bounded.
                    let step = (rate_bps - self.effective_capacity_bps).div_ceil(4);
                    self.effective_capacity_bps = self
                        .effective_capacity_bps
                        .saturating_add(step)
                        .min(configured_capacity_bps);
                }
            }
            self.last_rate_bps = rate_bps;
            self.last_total_bytes = total_bytes;
            self.last_sample_at = now;
        }
        let mut stale = self
            .last_activity_at
            .is_some_and(|last| now.duration_since(last) > Duration::from_secs(10));
        if stale && active_targets == 0 && active_streams == 0 {
            // No live work can produce a new sample. Discard the expired
            // estimate so a fresh Session can use the configured ceiling
            // provisionally instead of remaining blocked forever.
            self.last_activity_at = None;
            self.effective_capacity_bps = 0;
            self.measured_samples = 0;
            self.last_rate_bps = 0;
            stale = false;
        }
        let state = if self.measured_samples == 0 {
            if active_targets == 0 {
                CapacityState::Unknown
            } else {
                CapacityState::Provisional
            }
        } else if stale {
            CapacityState::Stale
        } else if self.measured_samples < 2 {
            CapacityState::Provisional
        } else {
            CapacityState::Measured
        };
        let effective = match state {
            CapacityState::Unknown | CapacityState::Stale => 0,
            CapacityState::Provisional => configured_capacity_bps,
            CapacityState::Measured => self.effective_capacity_bps.max(1),
        };
        (state, effective, self.last_rate_bps)
    }
}

impl std::fmt::Debug for NodeStatusProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NodeStatusProvider")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl EgressStatusProvider for NodeStatusProvider {
    fn try_reserve_wire(&self, priority: WirePriority, bytes: u64) -> bool {
        self.wire_budget.try_reserve(priority, bytes)
    }

    fn sample(&self) -> EgressStatusSample {
        let (active_sessions, active_streams) = self.runtime.lock().map_or((0, 0), |runtime| {
            let mut streams = 0_u64;
            for session in runtime.sessions.values() {
                if let Some(controller) = &session.controller {
                    streams = streams.saturating_add(controller.active_stream_count() as u64);
                }
            }
            (runtime.sessions.len() as u64, streams)
        });
        let active_targets = self.observations.active_targets.load(Ordering::Relaxed);
        let maximum_connections = self.status.max_inbound_target_connections.max(1) as u64;
        let available_slots = self.target_slots.available_permits() as u64;
        let utilization = maximum_connections
            .saturating_sub(available_slots)
            .saturating_mul(10_000)
            .checked_div(maximum_connections)
            .unwrap_or(0)
            .min(10_000) as u16;
        let now = Instant::now();
        let (capacity_state, effective_capacity_bps, current_wire_rate_bps) = self
            .estimator
            .lock()
            .map(|mut estimator| {
                estimator.observe(
                    self.status.capacity_bps,
                    self.wire_budget.total_reserved_bytes(),
                    now,
                    active_targets,
                    active_streams,
                )
            })
            .unwrap_or((CapacityState::Stale, 0, 0));
        let bandwidth_utilization = current_wire_rate_bps
            .saturating_mul(10_000)
            .checked_div(self.status.capacity_bps.max(1))
            .unwrap_or(0)
            .min(10_000) as u16;
        let admission_allowed = available_slots > 0
            && !matches!(capacity_state, CapacityState::Stale)
            && bandwidth_utilization < 10_000;
        EgressStatusSample {
            connected: true,
            service_state: if admission_allowed {
                pathchord_core::EgressServiceState::Up
            } else {
                pathchord_core::EgressServiceState::Degraded
            },
            admission_allowed,
            admission_reason: if admission_allowed {
                AdmissionReason::None
            } else if bandwidth_utilization >= 10_000 {
                AdmissionReason::BandwidthLimit
            } else if available_slots == 0 {
                AdmissionReason::ConnectionLimit
            } else {
                AdmissionReason::ResourceLimit
            },
            load_basis_points: utilization.max(bandwidth_utilization),
            connection_utilization_basis_points: utilization,
            bandwidth_utilization_basis_points: bandwidth_utilization,
            active_sessions,
            active_streams,
            active_target_connections: active_targets,
            configured_capacity_bps: self.status.capacity_bps,
            effective_capacity_bps,
            current_wire_rate_bps,
            replication_allowance_bps: self
                .wire_budget
                .optional_replication_remaining_bytes()
                .saturating_mul(8),
            capacity_state,
            quota_remaining: self.status.quota_remaining,
            traffic_multiplier_basis_points: self.status.traffic_multiplier_basis_points,
        }
    }
}

enum NodeEvent {
    Claim {
        token: u64,
        ingress_id: String,
        ingress_public_key: [u8; 32],
        session_id: SessionId,
        path_id: pathchord_core::PathId,
        active_targets: Arc<AtomicU64>,
        mode: PathTlsMode,
        reply: oneshot::Sender<ClaimDecision>,
    },
    RegisterController {
        token: u64,
        ingress_id: String,
        session_id: SessionId,
        controller: EgressSessionController,
    },
    Rejected,
    Failed,
    Completed,
}

enum ClaimDecision {
    New,
    Existing(EgressSessionController),
    Reject,
}

struct PathTaskGuard {
    token: u64,
    runtime: Arc<Mutex<NodeRuntimeState>>,
}

#[derive(Clone)]
struct NodeEventSender(mpsc::Sender<NodeEvent>);

impl NodeEventSender {
    fn send(&self, event: NodeEvent) -> Result<(), ()> {
        self.0.try_send(event).map_err(|_| ())
    }
}

impl Drop for PathTaskGuard {
    fn drop(&mut self) {
        // Registration is mandatory state, even if the observation queue is
        // full or this task was cancelled while waiting for admission.
        let mut runtime = self
            .runtime
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(control) = runtime.paths.remove(&self.token)
            && let Some(metadata) = control.metadata
        {
            let key = (metadata.ingress_id, metadata.session_id);
            if runtime
                .sessions
                .get(&key)
                .is_some_and(|session| session.owner_token == self.token)
            {
                // Transfer counters under the same lock as removal. A concurrent
                // snapshot sees either the live or the retired copy, never both.
                if let Some(controller) = runtime.sessions.remove(&key).and_then(|s| s.controller) {
                    let stats = controller.snapshot().suspension;
                    add_suspension_counters(&mut runtime.retired_suspension, &stats);
                    if stats.last_reason.is_some() {
                        runtime.retired_suspension.last_reason = stats.last_reason;
                        runtime.retired_suspension.duration_ms = stats.duration_ms;
                    }
                }
            }
        }
    }
}

struct RunGuard<'a> {
    running: &'a AtomicBool,
    runtime: Arc<Mutex<NodeRuntimeState>>,
}

impl Drop for RunGuard<'_> {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
        if let Ok(mut runtime) = self.runtime.lock() {
            for control in runtime.paths.values() {
                control.abort.abort();
            }
            runtime.paths.clear();
            runtime.sessions.clear();
        }
    }
}

type EgressTlsStream = tokio_rustls::server::TlsStream<BoxedSessionStream>;

struct TlsCandidate {
    usage: pathchord_core::PathUsage,
    claim: TicketClaim,
    records: TlsRecordStream<EgressTlsStream>,
    request: TlsAttach,
    admission: TlsPathAdmission,
    fingerprint: [u8; 32],
    generation: u64,
    mode: PathTlsMode,
}

impl TlsCandidate {
    fn prepare_confirmation(&self) -> Result<Vec<u8>, pathchord_path::PathAdmissionError> {
        self.request.encode_ready(&self.admission, self.generation)
    }
}

#[derive(Clone)]
struct TlsConfigs {
    generation: u64,
    bootstrap: Arc<tokio_rustls::rustls::ServerConfig>,
    join: Arc<tokio_rustls::rustls::ServerConfig>,
}

#[derive(Default)]
struct TlsConfigCache(Mutex<Option<TlsConfigs>>);

impl TlsConfigCache {
    fn load(
        &self,
        credentials: &PathTlsCredentials,
        tickets: Arc<SessionTicketStore>,
        authorizations: &AuthorizationStore,
    ) -> std::io::Result<TlsConfigs> {
        let mut cached = self
            .0
            .lock()
            .map_err(|_| std::io::Error::other("TLS config lock poisoned"))?;
        let snapshot = authorizations.snapshot().map_err(std::io::Error::other)?;
        if let Some(config) = &*cached
            && config.generation == snapshot.generation()
            && !snapshot
                .grants
                .as_ref()
                .is_some_and(|index| index.expired())
        {
            return Ok(config.clone());
        }
        let pins = Arc::new(PathTlsPins::from_fingerprints(snapshot.tls_keys()));
        let config = |mode| {
            credentials
                .server_config(Arc::clone(&pins), Arc::clone(&tickets), false, mode)
                .map(Arc::new)
                .map_err(std::io::Error::other)
        };
        let configs = TlsConfigs {
            generation: snapshot.generation(),
            bootstrap: config(PathTlsMode::Bootstrap)?,
            join: config(PathTlsMode::Join)?,
        };
        *cached = Some(configs.clone());
        Ok(configs)
    }
}

async fn accept_tls_candidate(
    stream: TcpStream,
    tls_configs: TlsConfigs,
    tickets: &Arc<SessionTicketStore>,
    config: &EgressNodeConfig,
) -> Result<Option<TlsCandidate>, pathchord_path::PathAdmissionError> {
    use pathchord_path::PathAdmissionError;

    // Do not wait for an outstanding transport ACK before sending small
    // Session controls. This socket carries a Path, never the target flow.
    stream.set_nodelay(true)?;
    let (join, claim) = tickets.track_join(&tls_configs.join);
    let (mode, stream) = accept_path_tls(
        Box::new(stream) as BoxedSessionStream,
        tls_configs.bootstrap,
        join,
    )
    .await?;
    let tls = stream.get_ref().1;
    let certificate = tls
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or(PathAdmissionError::MissingResolvedAuthorization)?;
    let fingerprint =
        PathTlsCredentials::peer_fingerprint(certificate).map_err(std::io::Error::other)?;
    let ticket_session = if mode == PathTlsMode::Join {
        if !claim.valid() {
            return Err(PathAdmissionError::InvalidSessionAttach);
        }
        let bytes = tls
            .received_resumption_data()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(PathAdmissionError::InvalidSessionAttach)?;
        Some(SessionId::from_be_bytes(bytes))
    } else {
        None
    };
    let mut records = TlsRecordStream::new(stream, config.protocol_limits);
    let (request, usage) =
        TlsAttach::receive_with_usage(&mut records, config.protocol_limits, ticket_session).await?;
    if ticket_session.is_some()
        && request.capabilities
            & pathchord_core::CAPABILITY_PATH_USAGE
            & !config.supported_capabilities
            != 0
    {
        return Err(PathAdmissionError::InvalidCapabilities);
    }
    let capabilities = request.capabilities & config.supported_capabilities;
    if request.egress_id != config.egress_id.as_bytes() {
        return Err(PathAdmissionError::InvalidSessionAttach);
    }
    if capabilities & config.required_capabilities != config.required_capabilities {
        request
            .reject_capabilities(&mut records, config.protocol_limits)
            .await?;
        return Ok(None);
    }
    let admission = TlsPathAdmission {
        session_id: request.session_id,
        path_id: request.path_id,
        ready: config.ready_limits.clone(),
        capabilities,
        replication_budget_bytes_per_second: request
            .replication_budget_bytes_per_second
            .min(config.capacity_bps / 8),
        limits: config.protocol_limits,
        next_frame_seq: 2,
    };
    Ok(Some(TlsCandidate {
        usage,
        claim,
        records,
        request,
        admission,
        fingerprint,
        generation: tls_configs.generation,
        mode,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn run_path_task<C>(
    guard: PathTaskGuard,
    path_permit: OwnedSemaphorePermit,
    endpoint_index: usize,
    stream: TcpStream,
    config: Arc<EgressNodeConfig>,
    tickets: Arc<SessionTicketStore>,
    tls_configs: Arc<TlsConfigCache>,
    admission_timeout: Duration,
    connector: Arc<C>,
    observations: Arc<NodeObservations>,
    active_targets: Arc<AtomicU64>,
    session_status: EgressStatusConfig,
    status_provider: Arc<NodeStatusProvider>,
    events: NodeEventSender,
) where
    C: TargetConnector + 'static,
{
    let token = guard.token;
    let _guard = guard;
    let started = Instant::now();
    let result = tokio::time::timeout(admission_timeout, async {
        let configs = tls_configs.load(
            &config.identity,
            Arc::clone(&tickets),
            &config.authorizations,
        )?;
        accept_tls_candidate(stream, configs, &tickets, &config).await
    })
    .await;
    let attribution = PathAttribution {
        egress_endpoint_index: Some(endpoint_index),
        ..PathAttribution::default()
    };
    if let Some(history) = &observations.diagnostics {
        let level = if matches!(&result, Ok(Ok(Some(_)))) {
            DiagnosticLevel::Debug
        } else {
            DiagnosticLevel::Warn
        };
        history.log(level, "path_admission", || {
            let (outcome, session, path) = match &result {
                Ok(Ok(Some(path))) => ("success", Some(path.request.session_id.to_string()), Some(path.request.path_id.to_string())),
                Ok(Ok(None)) => ("rejected", None, None),
                Ok(Err(_)) => ("error", None, None),
                Err(_) => ("timeout", None, None),
            };
            serde_json::json!({"outcome":outcome,"attempt_id":token,
                "session_id":session,"path_id":path,
                "egress_endpoint_index":endpoint_index,"elapsed_ms":started.elapsed().as_millis() as u64})
        });
    }
    let path = match result {
        Ok(Ok(Some(path))) => path,
        Ok(Ok(None)) => {
            let _ = events.send(NodeEvent::Rejected);
            return;
        }
        Ok(Err(_)) | Err(_) => {
            let _ = events.send(NodeEvent::Failed);
            return;
        }
    };
    let Ok(ingress_id) = std::str::from_utf8(&path.request.ingress_id).map(str::to_owned) else {
        let _ = events.send(NodeEvent::Failed);
        return;
    };
    let ingress_public_key = path.fingerprint;
    let session_id = path.request.session_id;
    let path_id = path.request.path_id;
    let mode = path.mode;
    let (claim, claimed) = oneshot::channel();
    if events
        .send(NodeEvent::Claim {
            token,
            ingress_id: ingress_id.clone(),
            ingress_public_key,
            session_id,
            path_id,
            active_targets: Arc::clone(&active_targets),
            mode,
            reply: claim,
        })
        .is_err()
    {
        return;
    }
    let target_slots = Arc::clone(&status_provider.target_slots);
    let factory = ConnectorStreamFactory {
        connector,
        observations: Arc::clone(&observations),
        session_targets: Arc::clone(&active_targets),
        global_targets: Arc::clone(&observations.active_targets),
        target_slots: Arc::clone(&target_slots),
        remote_dns_only: config.remote_dns_only,
    };
    let decision = claimed.await.unwrap_or(ClaimDecision::Reject);
    if matches!(decision, ClaimDecision::Reject) {
        return;
    }
    let Ok(confirmation) = path.prepare_confirmation() else {
        let _ = events.send(NodeEvent::Failed);
        return;
    };
    match decision {
        ClaimDecision::New => {
            let udp_factory = TokioUdpTargetFactory {
                remote_dns_only: config.remote_dns_only,
                target_slots: Arc::clone(&target_slots),
                session_targets: Arc::clone(&active_targets),
                global_targets: Arc::clone(&observations.active_targets),
            };
            let diagnostics = observations
                .diagnostics
                .as_ref()
                .map(|history| SessionDiagnostics {
                    history: Arc::clone(history),
                    egress_id: config.egress_id.clone(),
                    attribution: Some(attribution),
                });
            let handle = EgressSessionHandle::start_tls(
                path.records.into_inner(),
                path.admission,
                confirmation,
                Arc::clone(&tickets),
                factory,
                Some(Arc::new(udp_factory)),
                session_status,
                Some(status_provider),
                Some(target_slots),
                diagnostics,
            );
            let Ok(handle) = handle else {
                let _ = events.send(NodeEvent::Failed);
                return;
            };
            let controller = handle.controller();
            if events
                .send(NodeEvent::RegisterController {
                    token,
                    ingress_id,
                    session_id,
                    controller: controller.clone(),
                })
                .is_err()
            {
                return;
            }
            // This task owns the Session registration until its actor exits,
            // but the admission slot belongs only to the bootstrap Path.
            controller.wait_path_closed(path_id).await;
            drop(path_permit);
            match handle.wait().await {
                Ok(snapshot) => {
                    let close = snapshot.authorization_close;
                    if let Ok(mut last) = observations.last_session_end.lock() {
                        *last = Some(SessionEnd {
                            reason: close.map_or("completed", |cause| cause.reason().as_str()),
                            generation: close.map(AuthorizationClose::generation),
                        });
                    }
                    if close.is_none() {
                        let _ = events.send(NodeEvent::Completed);
                    }
                }
                Err(error) => {
                    if let Ok(mut last) = observations.last_session_end.lock() {
                        *last = Some(SessionEnd {
                            reason: session_end_reason(&error),
                            generation: None,
                        });
                    }
                    let _ = events.send(NodeEvent::Failed);
                }
            }
        }
        ClaimDecision::Existing(controller) => {
            // Hold the one-use claim across the command queue. The Session
            // actor runs this check at commit, before confirmation or dispatch.
            let ingress = IngressId::new(ingress_id);
            let authorizations = Arc::clone(&config.authorizations);
            let attached = controller
                .add_checked_tls_path_with_usage(
                    path.records.into_inner(),
                    path.admission,
                    confirmation,
                    Arc::clone(&tickets),
                    MultipathPathObservation::default(),
                    Some(attribution),
                    path.usage,
                    move || {
                        // Grant expiry can race a queued Join even before
                        // the Egress clock commits the corresponding generation.
                        let authorized = authorizations.snapshot().is_ok_and(|state| {
                            matches!(
                                state.authorize(&ingress, &ingress_public_key),
                                AuthorizationDecision::Authorized { .. }
                            )
                        });
                        authorized && path.claim.valid()
                    },
                )
                .await;
            if attached.is_err() {
                let _ = events.send(NodeEvent::Failed);
                return;
            }
            controller.wait_path_closed(path_id).await;
        }
        ClaimDecision::Reject => {}
    }
}

fn session_end_reason(error: &SessionRuntimeError) -> &'static str {
    match error {
        SessionRuntimeError::SessionTrustFailure => "session_trust_failure",
        SessionRuntimeError::EgressHardFailure => "egress_hard_failure",
        SessionRuntimeError::PathClosed => "path_closed",
        SessionRuntimeError::UnacknowledgedData { .. } => "unacknowledged_data",
        SessionRuntimeError::PathWrite { .. } => "path_write",
        SessionRuntimeError::Io(_) => "io",
        SessionRuntimeError::PathWriteTimeout { .. } => "write_timeout",
        SessionRuntimeError::Tls(_) => "tls_record_error",
        SessionRuntimeError::Frame(_) => "frame",
        SessionRuntimeError::Message(_) => "message",
        SessionRuntimeError::Reliability(_) => "reliability",
        SessionRuntimeError::FrameSequenceExhausted => "sequence_exhausted",
        SessionRuntimeError::WrongPathIdentity | SessionRuntimeError::WrongSession => "identity",
        SessionRuntimeError::UnexpectedFrame(_) => "unexpected_frame",
        SessionRuntimeError::InvalidRuntimeLimit => "runtime_limit",
        SessionRuntimeError::WireBudgetExhausted => "wire_budget",
        SessionRuntimeError::RequestIdRandom => "request_id",
        SessionRuntimeError::Task(_) => "task",
        SessionRuntimeError::Multipath(_) => "multipath",
        SessionRuntimeError::Udp(_) => "udp",
        SessionRuntimeError::ShutdownTimeout => "shutdown_timeout",
    }
}

struct ConnectorStreamFactory<C> {
    connector: Arc<C>,
    observations: Arc<NodeObservations>,
    session_targets: Arc<AtomicU64>,
    global_targets: Arc<AtomicU64>,
    target_slots: Arc<Semaphore>,
    remote_dns_only: bool,
}

#[async_trait]
impl<C> EgressStreamFactory for ConnectorStreamFactory<C>
where
    C: TargetConnector + 'static,
{
    async fn open(
        &self,
        target: TargetEndpoint,
    ) -> Result<BoxedSessionStream, EgressStreamOpenError> {
        self.open_inner(target, None).await
    }

    async fn open_with_permit(
        &self,
        target: TargetEndpoint,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Result<BoxedSessionStream, EgressStreamOpenError> {
        self.open_inner(target, permit).await
    }
}

impl<C> ConnectorStreamFactory<C>
where
    C: TargetConnector + 'static,
{
    async fn open_inner(
        &self,
        target: TargetEndpoint,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Result<BoxedSessionStream, EgressStreamOpenError> {
        let permit = match permit {
            Some(permit) => permit,
            None => self.target_slots.clone().try_acquire_owned().map_err(|_| {
                EgressStreamOpenError::new(
                    ErrorClass::ResourceLimit,
                    b"global inbound target-connection limit reached".to_vec(),
                )
            })?,
        };
        let original_hostname = if target.hostname.is_empty() {
            None
        } else {
            Some(String::from_utf8(target.hostname).map_err(|_| {
                EgressStreamOpenError::new(
                    ErrorClass::TargetFailure,
                    b"target hostname is not UTF-8".to_vec(),
                )
            })?)
        };
        let resolved_ip_candidates = if self.remote_dns_only && original_hostname.is_some() {
            Vec::new()
        } else {
            target.resolved_addresses
        };
        let request = TargetRequest {
            original_hostname,
            resolved_ip_candidates,
            port: target.port,
        };
        self.observations.observe_target_attempt(&request);
        let connection = match self.connector.connect(request.clone()).await {
            Ok(connection) => {
                self.observations.observe_target_success(&request);
                connection
            }
            Err(error) => {
                self.observations.observe_target_failure(&request, &error);
                return Err(EgressStreamOpenError::new(
                    ErrorClass::TargetFailure,
                    error.to_string().into_bytes(),
                ));
            }
        };
        self.session_targets.fetch_add(1, Ordering::Relaxed);
        self.global_targets.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(TrackedTargetStream {
            inner: connection,
            _permit: permit,
            session_targets: Arc::clone(&self.session_targets),
            global_targets: Arc::clone(&self.global_targets),
        }))
    }
}

struct TrackedTargetStream {
    inner: BoxedTargetConnection,
    _permit: OwnedSemaphorePermit,
    session_targets: Arc<AtomicU64>,
    global_targets: Arc<AtomicU64>,
}

impl AsyncRead for TrackedTargetStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_read(context, buffer)
    }
}

impl AsyncWrite for TrackedTargetStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(self.inner.as_mut()).poll_write(context, buffer)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(self.inner.as_mut()).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(self.inner.as_mut()).poll_shutdown(context)
    }
}

impl Drop for TrackedTargetStream {
    fn drop(&mut self) {
        self.session_targets.fetch_sub(1, Ordering::Relaxed);
        self.global_targets.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Debug)]
struct TokioUdpTargetFactory {
    remote_dns_only: bool,
    target_slots: Arc<Semaphore>,
    session_targets: Arc<AtomicU64>,
    global_targets: Arc<AtomicU64>,
}

#[async_trait]
impl UdpTargetFactory for TokioUdpTargetFactory {
    async fn open(&self, target: TargetEndpoint) -> Result<BoxedUdpTargetSocket, UdpTargetError> {
        let mut permit = Some(self.target_slots.clone().try_acquire_owned().map_err(|_| {
            UdpTargetError::new(
                ErrorClass::ResourceLimit,
                b"global inbound target-connection limit reached".to_vec(),
            )
        })?);
        let mut tried = HashSet::new();
        if !self.remote_dns_only || target.hostname.is_empty() {
            for ip in &target.resolved_addresses {
                let address = SocketAddr::new(*ip, target.port);
                if tried.insert(address)
                    && let Some((socket, visible_port)) = connect_udp_target(address).await
                {
                    self.session_targets.fetch_add(1, Ordering::Relaxed);
                    self.global_targets.fetch_add(1, Ordering::Relaxed);
                    return Ok(Box::new(TokioUdpTargetSocket {
                        socket,
                        visible_port,
                        _permit: permit.take().expect("UDP target permit is retained"),
                        session_targets: Arc::clone(&self.session_targets),
                        global_targets: Arc::clone(&self.global_targets),
                    }));
                }
            }
        }
        if !target.hostname.is_empty() {
            let hostname = std::str::from_utf8(&target.hostname).map_err(|_| {
                UdpTargetError::new(
                    ErrorClass::TargetFailure,
                    b"UDP target hostname is not UTF-8".to_vec(),
                )
            })?;
            let addresses = lookup_host((hostname, target.port)).await.map_err(|_| {
                UdpTargetError::new(
                    ErrorClass::TargetFailure,
                    b"UDP target resolution failed".to_vec(),
                )
            })?;
            for address in addresses {
                if tried.insert(address)
                    && let Some((socket, visible_port)) = connect_udp_target(address).await
                {
                    self.session_targets.fetch_add(1, Ordering::Relaxed);
                    self.global_targets.fetch_add(1, Ordering::Relaxed);
                    return Ok(Box::new(TokioUdpTargetSocket {
                        socket,
                        visible_port,
                        _permit: permit.take().expect("UDP target permit is retained"),
                        session_targets: Arc::clone(&self.session_targets),
                        global_targets: Arc::clone(&self.global_targets),
                    }));
                }
            }
        }
        Err(UdpTargetError::new(
            ErrorClass::TargetFailure,
            b"no usable UDP target address".to_vec(),
        ))
    }
}

async fn connect_udp_target(address: SocketAddr) -> Option<(UdpSocket, u16)> {
    if let SocketAddr::V6(address) = address
        && address.ip().is_unicast_link_local()
        && address.scope_id() == 0
    {
        // A link-local IPv6 address without an interface scope cannot be
        // routed. Windows may leave connect() pending for several seconds
        // for this candidate instead of returning an immediate error, which
        // would prevent trying the next resolved address.
        return None;
    }
    let bind = match address {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let socket = UdpSocket::bind(bind).await.ok()?;
    tokio::time::timeout(Duration::from_secs(1), socket.connect(address))
        .await
        .ok()?
        .ok()?;
    let visible_port = socket.local_addr().ok()?.port();
    Some((socket, visible_port))
}

struct TokioUdpTargetSocket {
    socket: UdpSocket,
    visible_port: u16,
    _permit: OwnedSemaphorePermit,
    session_targets: Arc<AtomicU64>,
    global_targets: Arc<AtomicU64>,
}

impl Drop for TokioUdpTargetSocket {
    fn drop(&mut self) {
        self.session_targets.fetch_sub(1, Ordering::Relaxed);
        self.global_targets.fetch_sub(1, Ordering::Relaxed);
    }
}

#[async_trait]
impl UdpTargetSocket for TokioUdpTargetSocket {
    fn target_visible_port(&self) -> u16 {
        self.visible_port
    }

    async fn send_datagram(&mut self, payload: &[u8]) -> Result<(), UdpTargetError> {
        self.socket.send(payload).await.map_err(|_| {
            UdpTargetError::new(
                ErrorClass::TargetFailure,
                b"UDP target send failed".to_vec(),
            )
        })?;
        Ok(())
    }

    async fn receive_datagram(&mut self, maximum: usize) -> Result<Vec<u8>, UdpTargetError> {
        // Unix can return a truncated prefix. Windows can report WSAEMSGSIZE
        // instead. In both cases consume oversized datagrams as whole drops.
        let capacity = if cfg!(windows) {
            usize::from(u16::MAX)
        } else {
            maximum.saturating_add(1).min(usize::from(u16::MAX))
        };
        let mut payload = vec![0; capacity];
        loop {
            let received = self.socket.recv(&mut payload).await.map_err(|_| {
                UdpTargetError::new(
                    ErrorClass::TargetFailure,
                    b"UDP target receive failed".to_vec(),
                )
            })?;
            if received <= maximum {
                payload.truncate(received);
                return Ok(payload);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AuthorizationMutation, AuthorizationMutationRequest, EgressId, TargetConnectError,
    };
    use pathchord_path::{
        CompleteFrameTransport, IngressSessionHandle, OpenStreamError, PathAdmissionError,
        PathAdmissionOutcome, connect_path_tls,
    };
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    #[test]
    fn session_end_observation_reports_bounded_categories() {
        assert_eq!(
            session_end_reason(&SessionRuntimeError::SessionTrustFailure),
            "session_trust_failure"
        );
        assert_eq!(
            session_end_reason(&SessionRuntimeError::PathClosed),
            "path_closed"
        );
        assert_eq!(
            session_end_reason(&SessionRuntimeError::Task("private-detail".into())),
            "task"
        );
    }
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, copy, duplex, split};

    static NEXT_DB: AtomicUsize = AtomicUsize::new(0);

    fn database_path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "pathchord-egress-node-{}-{}.sqlite",
            std::process::id(),
            NEXT_DB.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn test_identity() -> PathTlsCredentials {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let certificate = rcgen::CertificateParams::new(Vec::new())
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let pem = zeroize::Zeroizing::new(certificate.pem() + &key.serialize_pem());
        PathTlsCredentials::from_pem(pem.as_bytes()).unwrap()
    }

    fn enroll(store: &AuthorizationStore, ingress: &PathTlsCredentials) {
        store
            .mutate(AuthorizationMutationRequest {
                actor_id: "test-admin".to_owned(),
                request_id: "enroll-1".to_owned(),
                expected_generation: 0,
                ingress_id: IngressId::new("runtime-ingress"),
                mutation: AuthorizationMutation::Enroll {
                    public_key: ingress.fingerprint().unwrap(),
                    administrator_labels: BTreeMap::new(),
                },
            })
            .expect("enroll Ingress");
    }

    fn node_config(
        keypair: Arc<PathTlsCredentials>,
        store: Arc<AuthorizationStore>,
    ) -> EgressNodeConfig {
        EgressNodeConfig {
            binds: vec!["127.0.0.1:0".parse().expect("bind address")],
            egress_id: "runtime-egress".to_owned(),
            identity: keypair,
            authorizations: store,
            protocol_limits: ProtocolLimits::default(),
            ready_limits: PathReady {
                max_frame_payload: 4096,
                max_control_payload: 1024,
                max_session_buffering: 64 * 1024,
            },
            required_capabilities: 1,
            supported_capabilities: pathchord_core::CAPABILITY_TCP_STREAM
                | pathchord_core::CAPABILITY_UDP_SESSION,
            max_concurrent_paths: 8,
            capacity_bps: 1_000_000_000,
            max_inbound_target_connections: 256,
            remote_dns_only: false,
            quota_remaining: None,
            traffic_multiplier_basis_points: 10_000,
        }
    }

    #[test]
    fn path_safety_ceiling_is_constrained_by_profile_buffering() {
        let keypair = test_identity();
        let store = Arc::new(
            AuthorizationStore::open(
                database_path(),
                EgressId::new("runtime-egress"),
                keypair.fingerprint().unwrap(),
            )
            .unwrap(),
        );
        let mut config = node_config(Arc::new(keypair), store);
        config.max_concurrent_paths = 100;
        config.ready_limits.max_session_buffering = 128 * 1024;
        assert_eq!(path_safety_ceiling(&config), 8);
        config.ready_limits.max_session_buffering = 0;
        assert_eq!(path_safety_ceiling(&config), 1);
    }

    fn ingress_attach(session: u128, path: u128) -> TlsAttach {
        TlsAttach {
            egress_id: b"runtime-egress".to_vec(),
            ingress_id: b"runtime-ingress".to_vec(),
            session_id: SessionId::new(session),
            path_id: pathchord_core::PathId::new(path),
            capabilities: pathchord_core::CAPABILITY_TCP_STREAM
                | pathchord_core::CAPABILITY_UDP_SESSION,
            replication_budget_bytes_per_second: 8 * 1024 * 1024,
        }
    }

    async fn run_node<C>(
        node: Arc<EgressNode<C>>,
        shutdown: oneshot::Receiver<()>,
    ) -> Result<EgressNodeSnapshot, EgressNodeError>
    where
        C: TargetConnector + 'static,
    {
        node.run_until_shutdown(async move {
            let _ = shutdown.await;
        })
        .await
    }

    struct TestPath {
        stream: tokio_rustls::client::TlsStream<BoxedSessionStream>,
        admission: TlsPathAdmission,
        client: tokio_rustls::rustls::ClientConfig,
    }

    impl TestPath {
        fn start(self) -> IngressSessionHandle {
            IngressSessionHandle::start_tls(self.stream, self.admission, None, None).unwrap()
        }
    }

    fn client_config(
        ingress: &PathTlsCredentials,
        egress: &PathTlsCredentials,
    ) -> tokio_rustls::rustls::ClientConfig {
        let pins = PathTlsPins::from_fingerprints([egress.fingerprint().unwrap()]);
        ingress.client_config(Arc::new(pins), false).unwrap()
    }

    async fn dial_ingress<C>(
        node: &EgressNode<C>,
        ingress: &PathTlsCredentials,
        egress: &PathTlsCredentials,
        session: u128,
        path: u128,
    ) -> Result<TestPath, PathAdmissionError>
    where
        C: TargetConnector + 'static,
    {
        dial_ingress_at(
            node.local_addr(),
            client_config(ingress, egress),
            PathTlsMode::Bootstrap,
            session,
            path,
        )
        .await
    }

    async fn dial_ingress_at(
        address: SocketAddr,
        client: tokio_rustls::rustls::ClientConfig,
        mode: PathTlsMode,
        session: u128,
        path: u128,
    ) -> Result<TestPath, PathAdmissionError> {
        admit_client(
            TcpStream::connect(address).await.unwrap(),
            client,
            mode,
            ingress_attach(session, path),
        )
        .await
    }

    async fn admit_client(
        stream: TcpStream,
        client: tokio_rustls::rustls::ClientConfig,
        mode: PathTlsMode,
        attach: TlsAttach,
    ) -> Result<TestPath, PathAdmissionError> {
        stream.set_nodelay(true).unwrap();
        let stream =
            connect_path_tls(Box::new(stream) as BoxedSessionStream, &client, mode).await?;
        let limits = ProtocolLimits::default();
        let mut records = TlsRecordStream::new(stream, limits);
        attach.send(&mut records, limits).await?;
        let PathAdmissionOutcome::Ready(admission) =
            attach.receive_ready(&mut records, limits, 1, 2).await?
        else {
            panic!("unexpected capability rejection")
        };
        Ok(TestPath {
            stream: records.into_inner(),
            admission,
            client,
        })
    }

    #[tokio::test]
    async fn listener_recovers_after_transient_errors_and_reports_terminal_loss() {
        use std::io::ErrorKind;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (tx, mut rx) = mpsc::channel(4);
        let mut attempts = 0;
        let run = accept_connections(0, tx, || {
            attempts += 1;
            let attempt = attempts;
            let listener = &listener;
            async move {
                match attempt {
                    1 => Err(ErrorKind::ConnectionAborted.into()),
                    2 => Err(std::io::Error::other("descriptor pressure")),
                    3 => listener.accept().await,
                    _ => Err(ErrorKind::InvalidInput.into()),
                }
            }
        });
        tokio::time::timeout(Duration::from_secs(2), run)
            .await
            .unwrap();
        assert!(matches!(
            rx.recv().await,
            Some(ListenerEvent::Failed { .. })
        ));
        assert!(matches!(
            rx.recv().await,
            Some(ListenerEvent::Failed { .. })
        ));
        assert!(matches!(
            rx.recv().await,
            Some(ListenerEvent::Accepted { .. })
        ));
        assert!(matches!(
            rx.recv().await,
            Some(ListenerEvent::Failed { .. })
        ));
        assert!(rx.recv().await.is_none());

        let key = Arc::new(test_identity());
        let store = AuthorizationStore::open(
            ":memory:",
            EgressId::new("runtime-egress"),
            key.fingerprint().unwrap(),
        )
        .unwrap();
        let mut node =
            EgressNode::bind(node_config(key, Arc::new(store)), EchoConnector::default())
                .await
                .unwrap();
        node.record_accept(0, false).unwrap();
        node.record_accept(0, true).unwrap();
        let snapshot = node.snapshot().unwrap();
        assert_eq!(snapshot.listeners[0].failures, 1);
        assert_eq!(snapshot.listeners[0].failure_reason, None);
        node.listeners.clear();
        assert!(matches!(
            node.run_until_shutdown(std::future::pending()).await,
            Err(EgressNodeError::ListenersStopped)
        ));
        assert!(!node.snapshot().unwrap().running);
    }

    #[tokio::test]
    async fn one_identity_accepts_authenticated_paths_on_multiple_listeners() {
        let egress_key = Arc::new(test_identity());
        let ingress_key = test_identity();
        let store = Arc::new(
            AuthorizationStore::open(
                ":memory:",
                EgressId::new("runtime-egress"),
                egress_key.fingerprint().unwrap(),
            )
            .unwrap(),
        );
        enroll(&store, &ingress_key);
        let first_bind = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_address = first_bind.local_addr().unwrap();
        drop(first_bind);
        let second_bind = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second_address = second_bind.local_addr().unwrap();
        drop(second_bind);
        let mut config = node_config(Arc::clone(&egress_key), Arc::clone(&store));
        config.binds = vec![first_address, second_address];
        let node = Arc::new(
            EgressNode::bind(config, EchoConnector::default())
                .await
                .unwrap(),
        );
        let addresses = node.snapshot().unwrap().local_addrs;
        assert_eq!(addresses.len(), 2);
        let (shutdown, signal) = oneshot::channel();
        let task = tokio::spawn(run_node(Arc::clone(&node), signal));
        let _first = dial_ingress_at(
            addresses[0],
            client_config(&ingress_key, &egress_key),
            PathTlsMode::Bootstrap,
            1,
            1,
        )
        .await
        .unwrap();
        let _second = dial_ingress_at(
            addresses[1],
            client_config(&ingress_key, &egress_key),
            PathTlsMode::Bootstrap,
            2,
            2,
        )
        .await
        .unwrap();
        let snapshot = node.snapshot().unwrap();
        assert!(snapshot.active_paths >= 2);
        let resources = node.management_resource_snapshot().unwrap();
        assert_eq!(resources.sessions.len(), 2);
        for row in resources.sessions {
            assert_eq!(row["replication_downstream_used_bps"], 0);
            assert!(row["replication_upstream_used_bps"].is_null());
        }
        let path_metrics = resources.paths;
        let endpoint_indexes = path_metrics
            .iter()
            .filter_map(|path| {
                path.get("endpoint_index")
                    .and_then(serde_json::Value::as_u64)
            })
            .collect::<std::collections::BTreeSet<_>>();
        assert!(endpoint_indexes.contains(&0));
        assert!(endpoint_indexes.contains(&1));
        let _ = shutdown.send(());
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn failed_multi_listener_bind_does_not_leave_an_earlier_socket_open() {
        let egress_key = Arc::new(test_identity());
        let store = Arc::new(
            AuthorizationStore::open(
                ":memory:",
                EgressId::new("runtime-egress"),
                egress_key.fingerprint().unwrap(),
            )
            .unwrap(),
        );
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_address = first.local_addr().unwrap();
        drop(first);
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_address = occupied.local_addr().unwrap();
        let mut config = node_config(egress_key, store);
        config.binds = vec![first_address, occupied_address];
        assert!(matches!(
            EgressNode::bind(config, EchoConnector::default()).await,
            Err(EgressNodeError::Io(_))
        ));
        TcpListener::bind(first_address)
            .await
            .expect("first listener was released after the second bind failed");
    }

    #[derive(Clone, Default)]
    struct EchoConnector {
        tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    }

    impl EchoConnector {
        async fn join(&self) {
            let tasks = std::mem::take(&mut *self.tasks.lock().expect("echo task lock"));
            for task in tasks {
                task.await.expect("echo task");
            }
        }
    }

    #[async_trait]
    impl TargetConnector for EchoConnector {
        async fn connect(
            &self,
            _request: TargetRequest,
        ) -> Result<BoxedTargetConnection, TargetConnectError> {
            let (session, target) = duplex(128 * 1024);
            let task = tokio::spawn(async move {
                let (mut read, mut write) = split(target);
                copy(&mut read, &mut write).await.expect("echo copy");
                write.shutdown().await.expect("echo shutdown");
            });
            self.tasks.lock().expect("echo task lock").push(task);
            Ok(Box::new(session))
        }
    }

    #[derive(Default)]
    struct RejectConnector {
        started: tokio::sync::Notify,
        finish: tokio::sync::Notify,
    }

    #[derive(Clone, Default)]
    struct RecordingConnector(Arc<Mutex<Vec<TargetRequest>>>);

    #[async_trait]
    impl TargetConnector for RecordingConnector {
        async fn connect(
            &self,
            request: TargetRequest,
        ) -> Result<BoxedTargetConnection, TargetConnectError> {
            self.0.lock().unwrap().push(request);
            Ok(Box::new(duplex(1024).0))
        }
    }

    #[tokio::test]
    async fn remote_dns_policy_does_not_trust_ingress_candidates_for_hostname() {
        let connector = Arc::new(RecordingConnector::default());
        let factory = ConnectorStreamFactory {
            connector: Arc::clone(&connector),
            observations: Arc::new(NodeObservations::default()),
            session_targets: Arc::new(AtomicU64::new(0)),
            global_targets: Arc::new(AtomicU64::new(0)),
            target_slots: Arc::new(Semaphore::new(1)),
            remote_dns_only: true,
        };
        let stream = factory
            .open(TargetEndpoint {
                hostname: b"example.test".to_vec(),
                port: 443,
                resolved_addresses: vec!["192.0.2.1".parse().unwrap()],
            })
            .await
            .unwrap();
        drop(stream);
        let requests = connector.0.lock().unwrap();
        assert_eq!(
            requests[0].original_hostname.as_deref(),
            Some("example.test")
        );
        assert!(requests[0].resolved_ip_candidates.is_empty());
    }

    #[tokio::test]
    async fn global_target_connection_reservation_releases_after_stream_drop() {
        let connector = Arc::new(RecordingConnector::default());
        let factory = ConnectorStreamFactory {
            connector,
            observations: Arc::new(NodeObservations::default()),
            session_targets: Arc::new(AtomicU64::new(0)),
            global_targets: Arc::new(AtomicU64::new(0)),
            target_slots: Arc::new(Semaphore::new(1)),
            remote_dns_only: false,
        };
        let target = TargetEndpoint {
            hostname: b"target.test".to_vec(),
            port: 443,
            resolved_addresses: Vec::new(),
        };
        let first = factory
            .open(target.clone())
            .await
            .expect("first reservation");
        assert!(matches!(
            factory.open(target.clone()).await,
            Err(EgressStreamOpenError {
                error: ErrorClass::ResourceLimit,
                ..
            })
        ));
        drop(first);
        factory.open(target).await.expect("released reservation");
    }

    #[tokio::test]
    async fn status_config_updates_the_provider_used_by_sessions() {
        let egress_key = Arc::new(test_identity());
        let store = Arc::new(
            AuthorizationStore::open(
                ":memory:",
                EgressId::new("runtime-egress"),
                egress_key.fingerprint().unwrap(),
            )
            .unwrap(),
        );
        let status = EgressStatusConfig {
            capacity_bps: 42_000,
            ..EgressStatusConfig::default()
        };
        let node = EgressNode::bind(node_config(egress_key, store), EchoConnector::default())
            .await
            .unwrap()
            .with_status_config(status)
            .unwrap();
        let sample = node.status_provider.sample();
        assert_eq!(sample.configured_capacity_bps, 42_000);
        assert_eq!(sample.effective_capacity_bps, 0);
        assert_eq!(sample.capacity_state, CapacityState::Unknown);
    }

    #[test]
    fn capacity_estimator_is_provisional_then_measured_and_stales() {
        let start = Instant::now();
        let mut estimator = CapacityEstimator::new(start);
        let configured = 80_000;
        assert_eq!(
            estimator.observe(configured, 0, start, 1, 1).0,
            CapacityState::Provisional
        );
        assert_eq!(
            estimator
                .observe(configured, 1_000, start + Duration::from_secs(1), 1, 1)
                .0,
            CapacityState::Provisional
        );
        let (_, measured_capacity, rate) =
            estimator.observe(configured, 2_000, start + Duration::from_secs(2), 1, 1);
        assert_eq!(estimator.measured_samples, 2);
        assert_eq!(
            estimator
                .observe(configured, 2_100, start + Duration::from_secs(3), 1, 1)
                .0,
            CapacityState::Measured
        );
        assert!(measured_capacity > 0);
        assert!(rate > 0);
        assert_eq!(
            estimator
                .observe(configured, 2_100, start + Duration::from_secs(14), 1, 1)
                .0,
            CapacityState::Stale
        );
        assert_eq!(
            estimator.observe(configured, 2_100, start + Duration::from_secs(15), 0, 1),
            (CapacityState::Stale, 0, 0)
        );
        assert_eq!(
            estimator.observe(configured, 2_100, start + Duration::from_secs(16), 0, 0),
            (CapacityState::Unknown, 0, 0)
        );
        assert_eq!(
            estimator.observe(configured, 3_100, start + Duration::from_secs(17), 1, 1),
            (CapacityState::Provisional, configured, 8_000)
        );
    }

    #[test]
    fn capacity_rate_decays_after_a_complete_idle_sample_window() {
        let start = Instant::now();
        let mut estimator = CapacityEstimator::new(start);
        let configured = 80_000;
        let first = estimator.observe(configured, 1_000, start + Duration::from_secs(1), 1, 1);
        assert_eq!(first.2, 8_000);
        let short = estimator.observe(
            configured,
            1_000,
            start + Duration::from_millis(1_500),
            1,
            1,
        );
        assert_eq!(short.2, 8_000);
        let idle = estimator.observe(configured, 1_000, start + Duration::from_secs(2), 1, 1);
        assert_eq!(idle.2, 0);
    }

    #[test]
    fn stale_capacity_blocks_admission_while_targets_remain_active() {
        let now = Instant::now();
        let previous = now - Duration::from_secs(11);
        let observations = Arc::new(NodeObservations::default());
        observations.active_targets.store(1, Ordering::Relaxed);
        let mut estimator = CapacityEstimator::new(previous);
        estimator.last_activity_at = Some(previous);
        estimator.effective_capacity_bps = 8_000;
        estimator.measured_samples = 2;
        estimator.last_rate_bps = 8_000;
        let provider = NodeStatusProvider {
            runtime: Arc::new(Mutex::new(NodeRuntimeState::default())),
            observations: Arc::clone(&observations),
            status: EgressStatusConfig {
                capacity_bps: 80_000,
                max_inbound_target_connections: 10,
                ..EgressStatusConfig::default()
            },
            target_slots: Arc::new(Semaphore::new(10)),
            wire_budget: Arc::new(WireBudget::new(80_000).unwrap()),
            estimator: Mutex::new(estimator),
        };
        let stale = provider.sample();
        assert_eq!(stale.capacity_state, CapacityState::Stale);
        assert_eq!(stale.effective_capacity_bps, 0);
        assert_eq!(stale.current_wire_rate_bps, 0);
        assert!(!stale.admission_allowed);
        assert_eq!(stale.admission_reason, AdmissionReason::ResourceLimit);

        observations.active_targets.store(0, Ordering::Relaxed);
        let idle = provider.sample();
        assert_eq!(idle.capacity_state, CapacityState::Unknown);
        assert!(idle.admission_allowed);
        assert_eq!(idle.admission_reason, AdmissionReason::None);
    }

    #[tokio::test]
    async fn udp_remote_dns_policy_uses_egress_resolver() {
        let address = lookup_host(("localhost", 53))
            .await
            .unwrap()
            .next()
            .unwrap();
        let bind = SocketAddr::new(address.ip(), 0);
        let target = UdpSocket::bind(bind).await.unwrap();
        let target_address = target.local_addr().unwrap();
        let factory = TokioUdpTargetFactory {
            remote_dns_only: true,
            target_slots: Arc::new(Semaphore::new(1)),
            session_targets: Arc::new(AtomicU64::new(0)),
            global_targets: Arc::new(AtomicU64::new(0)),
        };
        let mut socket = factory
            .open(TargetEndpoint {
                hostname: b"localhost".to_vec(),
                port: target_address.port(),
                resolved_addresses: vec!["192.0.2.1".parse().unwrap()],
            })
            .await
            .unwrap();
        socket.send_datagram(b"dns-policy").await.unwrap();
        let mut data = [0; 16];
        let (length, _) = tokio::time::timeout(Duration::from_secs(2), target.recv_from(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&data[..length], b"dns-policy");
    }

    #[tokio::test]
    async fn udp_target_tries_later_candidates_when_first_cannot_connect() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_address = target.local_addr().unwrap();
        let factory = TokioUdpTargetFactory {
            remote_dns_only: false,
            target_slots: Arc::new(Semaphore::new(1)),
            session_targets: Arc::new(AtomicU64::new(0)),
            global_targets: Arc::new(AtomicU64::new(0)),
        };
        let mut socket = factory
            .open(TargetEndpoint {
                hostname: Vec::new(),
                port: target_address.port(),
                resolved_addresses: vec!["fe80::1".parse().unwrap(), target_address.ip()],
            })
            .await
            .unwrap();
        socket.send_datagram(b"candidate").await.unwrap();
        let mut data = [0; 16];
        let (length, _) = tokio::time::timeout(Duration::from_secs(2), target.recv_from(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&data[..length], b"candidate");
    }

    #[tokio::test]
    async fn udp_target_discards_an_oversized_reply_and_preserves_the_next_datagram() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let factory = TokioUdpTargetFactory {
            remote_dns_only: false,
            target_slots: Arc::new(Semaphore::new(1)),
            session_targets: Arc::new(AtomicU64::new(0)),
            global_targets: Arc::new(AtomicU64::new(0)),
        };
        let mut socket = factory
            .open(TargetEndpoint {
                hostname: Vec::new(),
                port: address.port(),
                resolved_addresses: vec![address.ip()],
            })
            .await
            .unwrap();
        let peer = SocketAddr::new(address.ip(), socket.target_visible_port());
        target.send_to(b"oversized", peer).await.unwrap();
        target.send_to(b"okay", peer).await.unwrap();
        let next = tokio::time::timeout(Duration::from_secs(2), socket.receive_datagram(4))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(next, b"okay");
    }

    #[tokio::test]
    async fn cancelled_paths_clean_up_even_when_node_events_are_full() {
        let runtime = Arc::new(Mutex::new(NodeRuntimeState::default()));
        let (tx, _rx) = mpsc::channel(1);
        let events = NodeEventSender(tx);
        events.send(NodeEvent::Failed).unwrap();
        let (ingress_id, session_id) = ("ingress".to_owned(), SessionId::new(1));
        runtime.lock().unwrap().sessions.insert(
            (ingress_id.clone(), session_id),
            SessionRegistration {
                ingress_public_key: [0; 32],
                owner_token: 1,
                controller: None,
            },
        );
        for token in [2, 1] {
            let guard = PathTaskGuard {
                token,
                runtime: Arc::clone(&runtime),
            };
            let task = tokio::spawn(async move {
                let _guard = guard;
                std::future::pending::<()>().await;
            });
            runtime.lock().unwrap().paths.insert(
                token,
                PathControl {
                    abort: task.abort_handle(),
                    endpoint_index: 0,
                    metadata: Some(ActivePathMetadata {
                        ingress_id: ingress_id.clone(),
                        ingress_public_key: [0; 32],
                        session_id,
                        path_id: pathchord_core::PathId::new(token.into()),
                        endpoint_index: 0,
                        active_targets: Arc::default(),
                        controller: None,
                    }),
                },
            );
            assert!(events.send(NodeEvent::Completed).is_err());
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            let state = runtime.lock().unwrap();
            assert!(state.paths.is_empty());
            assert_eq!(state.sessions.len(), usize::from(token != 1));
        }
    }

    #[tokio::test]
    async fn stale_handshake_cannot_claim_reenrolled_identity() {
        let old_key = test_identity();
        let new_key = test_identity();
        let egress_key = Arc::new(test_identity());
        let store = Arc::new(
            AuthorizationStore::open(
                ":memory:",
                EgressId::new("runtime-egress"),
                egress_key.fingerprint().unwrap(),
            )
            .unwrap(),
        );
        enroll(&store, &old_key);
        let node = EgressNode::bind(
            node_config(egress_key, Arc::clone(&store)),
            EchoConnector::default(),
        )
        .await
        .unwrap();
        let task = tokio::spawn(std::future::pending::<()>());
        node.runtime.lock().unwrap().paths.insert(
            99,
            PathControl {
                abort: task.abort_handle(),
                endpoint_index: 0,
                metadata: None,
            },
        );
        for (generation, operation, request_id) in [
            (1, AuthorizationMutation::Disable, "disable"),
            (2, AuthorizationMutation::Delete, "delete"),
            (
                3,
                AuthorizationMutation::Enroll {
                    public_key: new_key.fingerprint().unwrap(),
                    administrator_labels: Default::default(),
                },
                "reenroll",
            ),
        ] {
            store
                .mutate(AuthorizationMutationRequest {
                    actor_id: "admin".into(),
                    request_id: request_id.into(),
                    expected_generation: generation,
                    ingress_id: IngressId::new("runtime-ingress"),
                    mutation: operation,
                })
                .unwrap();
        }
        let (reply, decision) = oneshot::channel();
        node.handle_event(NodeEvent::Claim {
            token: 99,
            ingress_id: "runtime-ingress".into(),
            ingress_public_key: old_key.fingerprint().unwrap(),
            session_id: SessionId::new(1),
            path_id: pathchord_core::PathId::new(1),
            active_targets: Arc::new(AtomicU64::new(0)),
            mode: PathTlsMode::Bootstrap,
            reply,
        })
        .unwrap();
        assert!(matches!(decision.await.unwrap(), ClaimDecision::Reject));
        assert!(node.runtime.lock().unwrap().sessions.is_empty());
        let barrier = node.begin_authorization_cleanup().unwrap();
        assert!(barrier.tokens.contains(&99));
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn revocation_waits_for_pending_handshake_to_be_cancelled() {
        let ingress_key = test_identity();
        let egress_key = Arc::new(test_identity());
        let store = Arc::new(
            AuthorizationStore::open(
                ":memory:",
                EgressId::new("runtime-egress"),
                egress_key.fingerprint().unwrap(),
            )
            .unwrap(),
        );
        enroll(&store, &ingress_key);
        let node = Arc::new(
            EgressNode::bind(
                node_config(egress_key, Arc::clone(&store)),
                EchoConnector::default(),
            )
            .await
            .unwrap(),
        );
        let (shutdown, shutdown_rx) = oneshot::channel();
        let runner = tokio::spawn(run_node(Arc::clone(&node), shutdown_rx));
        let mut pending = TcpStream::connect(node.local_addr()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if node.observations.accepted.load(Ordering::Relaxed) != 0 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        store
            .mutate(AuthorizationMutationRequest {
                actor_id: "admin".into(),
                request_id: "disable-pending".into(),
                expected_generation: 1,
                ingress_id: IngressId::new("runtime-ingress"),
                mutation: AuthorizationMutation::Disable,
            })
            .unwrap();
        node.reconcile_authorizations_until(Duration::from_secs(2))
            .await
            .unwrap();
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), pending.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        shutdown.send(()).unwrap();
        runner.await.unwrap().unwrap();
    }

    #[async_trait]
    impl TargetConnector for RejectConnector {
        async fn connect(
            &self,
            _request: TargetRequest,
        ) -> Result<BoxedTargetConnection, TargetConnectError> {
            self.started.notify_one();
            self.finish.notified().await;
            Err(TargetConnectError::Connection("target refused".to_owned()))
        }
    }

    #[tokio::test]
    async fn incomplete_admission_releases_the_only_path_permit() {
        let ingress_key = test_identity();
        let egress_key = Arc::new(test_identity());
        let store = Arc::new(
            AuthorizationStore::open(
                ":memory:",
                EgressId::new("runtime-egress"),
                egress_key.fingerprint().unwrap(),
            )
            .unwrap(),
        );
        enroll(&store, &ingress_key);
        let mut config = node_config(Arc::clone(&egress_key), store);
        config.max_concurrent_paths = 1;
        let node = Arc::new(
            EgressNode::bind(config, EchoConnector::default())
                .await
                .unwrap()
                .with_admission_timeout(Duration::from_millis(150))
                .unwrap(),
        );
        let (shutdown, shutdown_rx) = oneshot::channel();
        let runner = tokio::spawn(run_node(Arc::clone(&node), shutdown_rx));

        for stage in 0_u64..5 {
            let peer = TcpStream::connect(node.local_addr()).await.unwrap();
            peer.set_nodelay(true).unwrap();
            let mut peer: BoxedSessionStream = if stage < 3 {
                let mut socket = peer;
                // Stop before ClientHello, inside the header, or inside its record body.
                let prefix: &[u8] = match stage {
                    0 => &[],
                    1 => &[22],
                    _ => &[22, 3, 1, 0, 96, 1],
                };
                socket.write_all(prefix).await.unwrap();
                Box::new(socket)
            } else {
                let config = client_config(&ingress_key, &egress_key);
                let stream = connect_path_tls(peer, &config, PathTlsMode::Bootstrap)
                    .await
                    .unwrap();
                let limits = ProtocolLimits::default();
                let mut records = TlsRecordStream::new(stream, limits);
                if stage == 4 {
                    // Complete PATH_HELLO but withhold SESSION_ATTACH.
                    let attach = ingress_attach(10, 20);
                    let message = pathchord_core::Message::PathHello(pathchord_core::PathHello {
                        version: pathchord_core::WIRE_PROFILE_V2_VERSION,
                        capabilities: attach.capabilities,
                        path_id: attach.path_id,
                        transport_metadata: Vec::new(),
                    });
                    let frame = pathchord_core::PathFrame::new(
                        message.frame_type(),
                        pathchord_core::FrameFlags::empty(),
                        attach.session_id,
                        attach.path_id,
                        0,
                        message.encode(limits).unwrap(),
                        limits,
                    )
                    .unwrap();
                    records.send_frame(frame).await.unwrap();
                }
                Box::new(records.into_inner())
            };
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if node.snapshot().unwrap().failed_paths > stage
                        && node.runtime.lock().unwrap().paths.is_empty()
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("admission must expire and release the permit");
            match peer.read(&mut [0_u8; 1]).await {
                Ok(0) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof
                    ) => {}
                outcome => panic!("expired admission must close its socket: {outcome:?}"),
            }
        }
        let path = dial_ingress(&node, &ingress_key, &egress_key, 100, 101)
            .await
            .expect("valid admission should recover");
        let ingress = path.start();
        ingress.shutdown().await.unwrap();
        shutdown.send(()).unwrap();
        let result = runner.await.unwrap().unwrap();
        assert_eq!(result.failed_paths, 5);
        assert_eq!(result.admitted_paths, 1);
    }

    #[tokio::test]
    async fn loopback_node_admits_and_proxies_a_real_path() {
        let ingress_key = test_identity();
        let egress_key = Arc::new(test_identity());
        let database = database_path();
        let store = Arc::new(
            AuthorizationStore::open(
                &database,
                EgressId::new("runtime-egress"),
                egress_key.fingerprint().unwrap(),
            )
            .expect("authorization store"),
        );
        enroll(&store, &ingress_key);
        let connector = EchoConnector::default();
        let node = Arc::new(
            EgressNode::bind(
                node_config(Arc::clone(&egress_key), Arc::clone(&store)),
                connector.clone(),
            )
            .await
            .expect("bind Egress node"),
        );
        let (shutdown, shutdown_rx) = oneshot::channel();
        let runner = tokio::spawn(run_node(Arc::clone(&node), shutdown_rx));

        let path = dial_ingress(&node, &ingress_key, &egress_key, 1, 1)
            .await
            .expect("Path should be admitted");
        let ingress = path.start();
        let mut stream = ingress
            .open_tcp(TargetEndpoint {
                hostname: b"echo.test".to_vec(),
                port: 443,
                resolved_addresses: Vec::new(),
            })
            .await
            .expect("open target Stream");
        let payload = vec![0x7c; 32 * 1024];
        stream.write_all(&payload).await.expect("write target");
        stream.shutdown().await.expect("half close target");
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.expect("read target");
        assert_eq!(echoed, payload);
        let live = node.snapshot().expect("Egress target observation");
        assert_eq!(live.target_open_attempts, 1);
        assert_eq!(live.target_open_successes, 1);
        assert_eq!(live.target_open_failures, 0);
        assert_eq!(
            live.last_target_open.as_ref().map(|item| item.result),
            Some("opened")
        );
        ingress.shutdown().await.expect("Ingress shutdown");

        shutdown.send(()).expect("node shutdown");
        let snapshot = runner.await.expect("node task").expect("node runtime");
        assert_eq!(snapshot.admitted_paths, 1);
        assert_eq!(snapshot.active_sessions, 0);
        assert_eq!(snapshot.active_target_connections, 0);
        connector.join().await;
        drop(node);
        drop(store);
        std::fs::remove_file(database).expect("remove authorization database");
    }

    #[tokio::test]
    async fn loopback_node_readmits_after_idle_capacity_expires() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let ingress_key = test_identity();
            let egress_key = Arc::new(test_identity());
            let store = Arc::new(
                AuthorizationStore::open(
                    ":memory:",
                    EgressId::new("runtime-egress"),
                    egress_key.fingerprint().unwrap(),
                )
                .unwrap(),
            );
            enroll(&store, &ingress_key);
            let connector = EchoConnector::default();
            let node = Arc::new(
                EgressNode::bind(
                    node_config(Arc::clone(&egress_key), store),
                    connector.clone(),
                )
                .await
                .unwrap(),
            );
            let (shutdown, shutdown_rx) = oneshot::channel();
            let runner = tokio::spawn(run_node(Arc::clone(&node), shutdown_rx));
            let target = TargetEndpoint {
                hostname: b"echo.test".to_vec(),
                port: 443,
                resolved_addresses: Vec::new(),
            };

            let path = dial_ingress(&node, &ingress_key, &egress_key, 1, 1)
                .await
                .expect("initial Path should be admitted");
            let ingress = path.start();
            let mut stream = ingress.open_tcp(target.clone()).await.unwrap();
            stream.write_all(b"first").await.unwrap();
            let mut reply = [0; 5];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"first");
            drop(stream);
            ingress.shutdown().await.unwrap();
            loop {
                let snapshot = node.snapshot().unwrap();
                if snapshot.active_sessions == 0 && snapshot.active_target_connections == 0 {
                    break;
                }
                tokio::task::yield_now().await;
            }

            // Preserve the actual wire counter while advancing the estimator's
            // previous samples beyond their freshness period, without sleeping.
            let total = node.status_provider.wire_budget.total_reserved_bytes();
            assert!(total > 0);
            let previous = Instant::now() - Duration::from_secs(11);
            {
                let mut estimator = node.status_provider.estimator.lock().unwrap();
                estimator.last_sample_at = previous;
                estimator.last_activity_at = Some(previous);
                estimator.last_total_bytes = total;
                estimator.measured_samples = 2;
                estimator.effective_capacity_bps = node.config.capacity_bps;
                estimator.last_rate_bps = node.config.capacity_bps;
            }

            let path = dial_ingress(&node, &ingress_key, &egress_key, 2, 2)
                .await
                .expect("idle Egress should admit a new Path");
            let ingress = path.start();
            let mut stream = ingress.open_tcp(target).await.unwrap();
            stream.write_all(b"again").await.unwrap();
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"again");
            drop(stream);
            ingress.shutdown().await.unwrap();
            shutdown.send(()).unwrap();
            let snapshot = runner.await.unwrap().unwrap();
            assert_eq!(snapshot.admitted_paths, 2);
            connector.join().await;
        })
        .await
        .expect("idle recovery should complete");
    }

    #[tokio::test]
    async fn loopback_node_proxies_udp_datagrams_bidirectionally() {
        let ingress_key = test_identity();
        let egress_key = Arc::new(test_identity());
        let database = database_path();
        let store = Arc::new(
            AuthorizationStore::open(
                &database,
                EgressId::new("runtime-egress"),
                egress_key.fingerprint().unwrap(),
            )
            .expect("authorization store"),
        );
        enroll(&store, &ingress_key);
        let connector = EchoConnector::default();
        let node = Arc::new(
            EgressNode::bind(
                node_config(Arc::clone(&egress_key), Arc::clone(&store)),
                connector.clone(),
            )
            .await
            .expect("bind Egress node"),
        );
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.expect("UDP echo bind");
        let udp_address = udp_echo.local_addr().expect("UDP echo address");
        let echo_task = tokio::spawn(async move {
            let mut payload = [0_u8; 2048];
            let (received, peer) = udp_echo
                .recv_from(&mut payload)
                .await
                .expect("UDP echo receive");
            udp_echo
                .send_to(&payload[..received], peer)
                .await
                .expect("UDP echo send");
        });
        let (shutdown, shutdown_rx) = oneshot::channel();
        let runner = tokio::spawn(run_node(Arc::clone(&node), shutdown_rx));
        let path = dial_ingress(&node, &ingress_key, &egress_key, 20, 20)
            .await
            .expect("Path should be admitted");
        let ingress = path.start();
        let mut association = ingress
            .open_udp(TargetEndpoint {
                hostname: Vec::new(),
                port: udp_address.port(),
                resolved_addresses: vec![udp_address.ip()],
            })
            .await
            .expect("open UDP Association");
        association.send(b"one-datagram".to_vec()).await.unwrap();
        assert_eq!(association.receive().await, Some(b"one-datagram".to_vec()));
        association.close().await.unwrap();
        echo_task.await.expect("UDP echo task");
        ingress.shutdown().await.expect("Ingress shutdown");
        shutdown.send(()).expect("node shutdown");
        runner.await.expect("node task").expect("node runtime");
        drop(node);
        drop(store);
        std::fs::remove_file(database).expect("remove authorization database");
    }

    #[tokio::test]
    async fn loopback_node_rejects_an_unenrolled_ingress() {
        let ingress_key = test_identity();
        let egress_key = Arc::new(test_identity());
        let database = database_path();
        let store = Arc::new(
            AuthorizationStore::open(
                &database,
                EgressId::new("runtime-egress"),
                egress_key.fingerprint().unwrap(),
            )
            .expect("authorization store"),
        );
        let node = Arc::new(
            EgressNode::bind(
                node_config(Arc::clone(&egress_key), Arc::clone(&store)),
                EchoConnector::default(),
            )
            .await
            .expect("bind Egress node"),
        );
        let (shutdown, shutdown_rx) = oneshot::channel();
        let runner = tokio::spawn(run_node(Arc::clone(&node), shutdown_rx));
        assert!(
            dial_ingress(&node, &ingress_key, &egress_key, 2, 2)
                .await
                .is_err()
        );
        shutdown.send(()).expect("node shutdown");
        let snapshot = runner.await.expect("node task").expect("node runtime");
        assert_eq!(snapshot.admitted_paths, 0);
        assert!(snapshot.failed_paths >= 1);
        drop(node);
        drop(store);
        std::fs::remove_file(database).expect("remove authorization database");
    }

    #[tokio::test]
    async fn target_open_failure_is_returned_without_stopping_the_node() {
        let ingress_key = test_identity();
        let egress_key = Arc::new(test_identity());
        let database = database_path();
        let store = Arc::new(
            AuthorizationStore::open(
                &database,
                EgressId::new("runtime-egress"),
                egress_key.fingerprint().unwrap(),
            )
            .expect("authorization store"),
        );
        enroll(&store, &ingress_key);
        let mut config = node_config(Arc::clone(&egress_key), Arc::clone(&store));
        config.max_inbound_target_connections = 1;
        let node = Arc::new(
            EgressNode::bind(config, RejectConnector::default())
                .await
                .expect("bind Egress node"),
        );
        let (shutdown, shutdown_rx) = oneshot::channel();
        let runner = tokio::spawn(run_node(Arc::clone(&node), shutdown_rx));
        let path = dial_ingress(&node, &ingress_key, &egress_key, 3, 3)
            .await
            .expect("Path should be admitted");
        let ingress = path.start();
        let open = ingress.open_tcp(TargetEndpoint {
            hostname: b"refused.test".to_vec(),
            port: 443,
            resolved_addresses: Vec::new(),
        });
        let observe_pending = async {
            tokio::time::timeout(Duration::from_secs(5), node.connector.started.notified())
                .await
                .expect("target dial started");
            let sample = node.status_provider.sample();
            assert_eq!(sample.active_target_connections, 0);
            assert_eq!(sample.connection_utilization_basis_points, 10_000);
            assert!(!sample.admission_allowed);
            assert_eq!(sample.admission_reason, AdmissionReason::ConnectionLimit);
            assert_eq!(
                sample.service_state,
                pathchord_core::EgressServiceState::Degraded
            );
            node.connector.finish.notify_one();
        };
        let (result, ()) = tokio::join!(open, observe_pending);
        assert!(matches!(
            result,
            Err(OpenStreamError::Rejected {
                error: ErrorClass::TargetFailure,
                ..
            })
        ));
        let sample = node.status_provider.sample();
        assert!(sample.admission_allowed);
        assert_eq!(sample.admission_reason, AdmissionReason::None);
        assert_eq!(sample.connection_utilization_basis_points, 0);
        ingress.shutdown().await.expect("Ingress shutdown");
        shutdown.send(()).expect("node shutdown");
        runner.await.expect("node task").expect("node runtime");
        drop(node);
        drop(store);
        std::fs::remove_file(database).expect("remove authorization database");
    }

    #[tokio::test]
    async fn node_shutdown_aborts_and_joins_active_sessions() {
        let ingress_key = test_identity();
        let egress_key = Arc::new(test_identity());
        let database = database_path();
        let store = Arc::new(
            AuthorizationStore::open(
                &database,
                EgressId::new("runtime-egress"),
                egress_key.fingerprint().unwrap(),
            )
            .expect("authorization store"),
        );
        enroll(&store, &ingress_key);
        let node = Arc::new(
            EgressNode::bind(
                node_config(Arc::clone(&egress_key), Arc::clone(&store)),
                EchoConnector::default(),
            )
            .await
            .expect("bind Egress node"),
        );
        let (shutdown, shutdown_rx) = oneshot::channel();
        let runner = tokio::spawn(run_node(Arc::clone(&node), shutdown_rx));
        let path = dial_ingress(&node, &ingress_key, &egress_key, 4, 4)
            .await
            .expect("Path should be admitted");
        let ingress = path.start();
        shutdown.send(()).expect("node shutdown");
        let snapshot = runner.await.expect("node task").expect("node runtime");
        assert_eq!(snapshot.active_paths, 0);
        assert_eq!(snapshot.active_sessions, 0);
        drop(ingress);
        drop(node);
        drop(store);
        std::fs::remove_file(database).expect("remove authorization database");
    }

    #[tokio::test]
    async fn reconcile_disables_existing_and_new_sessions() {
        exercise_authorization_cleanup(false, false, AuthorizationMutation::Disable).await;
    }

    #[tokio::test]
    async fn authorization_cleanup_counts_udp_targets_separately_from_tcp_streams() {
        exercise_authorization_cleanup(true, false, AuthorizationMutation::Disable).await;
    }

    #[tokio::test]
    async fn authorization_cleanup_does_not_count_pending_duplicate_join() {
        exercise_authorization_cleanup(false, true, AuthorizationMutation::Disable).await;
    }

    #[tokio::test]
    async fn withdrawing_only_the_last_grant_stops_a_live_session_and_retires_its_tickets() {
        use pathchord_peer_trust::{Action, Entry, Role};
        let ingress_key = test_identity();
        let fingerprint = ingress_key.fingerprint().unwrap();
        let egress_key = Arc::new(test_identity());
        let store = Arc::new(
            AuthorizationStore::open(
                ":memory:",
                EgressId::new("runtime-egress"),
                egress_key.fingerprint().unwrap(),
            )
            .unwrap(),
        );
        enroll(&store, &ingress_key);
        let connector = EchoConnector::default();
        let node = Arc::new(
            EgressNode::bind(
                node_config(Arc::clone(&egress_key), Arc::clone(&store)),
                connector.clone(),
            )
            .await
            .unwrap(),
        );
        let (shutdown, shutdown_rx) = oneshot::channel();
        let runner = tokio::spawn(run_node(Arc::clone(&node), shutdown_rx));
        let ingress = dial_ingress(&node, &ingress_key, &egress_key, 5, 5)
            .await
            .unwrap()
            .start();
        let mut stream = ingress
            .open_tcp(TargetEndpoint {
                hostname: b"cleanup.test".to_vec(),
                port: 443,
                resolved_addresses: Vec::new(),
            })
            .await
            .unwrap();
        let approved = |action, revision| {
            let entry = Entry {
                role: Role::Ingress,
                peer: "runtime-ingress".into(),
                target: "runtime-egress".into(),
                source: "00000000-0000-4000-8000-000000000001".into(),
                epoch: "00000000-0000-4000-8000-000000000002".into(),
                action,
                revision,
                fingerprint,
                expires_at_ms: None,
            };
            entry.confirm(entry.preview().unwrap()).unwrap()
        };
        let deadline = Duration::from_secs(2);
        node.apply_sync(&approved(Action::Add, 1), 1, "admin", "also", deadline)
            .await
            .unwrap();
        let still_allowed = node
            .mutate_authorization(
                AuthorizationMutationRequest {
                    actor_id: "admin".into(),
                    request_id: "local-remove".into(),
                    expected_generation: 2,
                    ingress_id: IngressId::new("runtime-ingress"),
                    mutation: AuthorizationMutation::RemoveSource {
                        public_key: fingerprint,
                        source: "Local".into(),
                    },
                },
                deadline,
            )
            .await
            .unwrap();
        assert_eq!(still_allowed.cleanup, AuthorizationCleanup::default());
        stream.write_all(b"live").await.unwrap();
        let mut echoed = [0_u8; 4];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"live");
        let remove = approved(Action::Remove, 2);
        let receipt = node
            .apply_sync(&remove, 3, "admin", "final", deadline)
            .await
            .unwrap();
        assert!(receipt.cleanup_complete);
        assert_eq!(
            receipt.cleanup,
            AuthorizationCleanup {
                sessions: 1,
                paths: 1,
                streams: 1,
                target_connections: 1
            }
        );
        assert_eq!(
            node.snapshot().unwrap().last_session_end_generation,
            Some(4)
        );
        assert!(!node.tickets.can_recover(SessionId::new(5)));
        let replay = node
            .apply_sync(&remove, 3, "admin", "final", deadline)
            .await
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(receipt.cleanup, replay.cleanup);
        assert!(
            dial_ingress(&node, &ingress_key, &egress_key, 7, 7)
                .await
                .is_err()
        );
        drop(stream);
        drop(ingress);
        shutdown.send(()).unwrap();
        runner.await.unwrap().unwrap();
        connector.join().await;
    }

    #[tokio::test]
    async fn authorization_cleanup_records_revocation_generation() {
        exercise_authorization_cleanup(false, false, AuthorizationMutation::Revoke).await;
    }

    #[tokio::test]
    async fn cancel_staged_identity_retires_its_tickets_and_pending_join_only() {
        exercise_authorization_cleanup(false, true, AuthorizationMutation::CancelKey).await;
    }

    async fn exercise_authorization_cleanup(
        with_udp: bool,
        duplicate_join: bool,
        mutation: AuthorizationMutation,
    ) {
        use pathchord_path::diagnostics::{DiagnosticDetail, DiagnosticOutcome, DiagnosticReason};
        let expected_reason = match mutation {
            AuthorizationMutation::Disable => DiagnosticReason::AuthorizationDisabled,
            AuthorizationMutation::Revoke | AuthorizationMutation::CancelKey => {
                DiagnosticReason::AuthorizationRevoked
            }
            _ => unreachable!(),
        };
        let ingress_key = test_identity();
        let egress_key = Arc::new(test_identity());
        let database = database_path();
        let store = Arc::new(
            AuthorizationStore::open(
                &database,
                EgressId::new("runtime-egress"),
                egress_key.fingerprint().unwrap(),
            )
            .expect("authorization store"),
        );
        let retained_key = test_identity();
        let cancelling = mutation == AuthorizationMutation::CancelKey;
        if cancelling {
            enroll(&store, &retained_key);
            store
                .mutate(AuthorizationMutationRequest {
                    actor_id: "test-admin".into(),
                    request_id: "stage".into(),
                    expected_generation: 1,
                    ingress_id: IngressId::new("runtime-ingress"),
                    mutation: AuthorizationMutation::StageKey {
                        public_key: ingress_key.fingerprint().unwrap(),
                    },
                })
                .unwrap();
        } else {
            enroll(&store, &ingress_key);
        }
        let connector = EchoConnector::default();
        let node = Arc::new(
            EgressNode::bind(
                node_config(Arc::clone(&egress_key), Arc::clone(&store)),
                connector.clone(),
            )
            .await
            .expect("bind Egress node"),
        );
        let (shutdown, shutdown_rx) = oneshot::channel();
        let runner = tokio::spawn(run_node(Arc::clone(&node), shutdown_rx));
        let path = dial_ingress(&node, &ingress_key, &egress_key, 5, 5)
            .await
            .expect("Path should be admitted");
        let client = path.client.clone();
        let ingress = path.start();
        let mut stream = ingress
            .open_tcp(TargetEndpoint {
                hostname: b"cleanup.test".to_vec(),
                port: 443,
                resolved_addresses: Vec::new(),
            })
            .await
            .expect("open cleanup target");
        stream.write_all(b"live").await.unwrap();
        let mut echoed = [0_u8; 4];
        stream.read_exact(&mut echoed).await.unwrap();
        let second_path = dial_ingress_at(node.local_addr(), client, PathTlsMode::Join, 5, 55)
            .await
            .unwrap();
        ingress
            .add_tls_path(
                second_path.stream,
                second_path.admission,
                MultipathPathObservation::default(),
                None,
            )
            .await
            .expect("add second cleanup Path");
        let _udp = if with_udp {
            let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = local.local_addr().unwrap();
            let association = ingress
                .open_udp(TargetEndpoint {
                    hostname: Vec::new(),
                    port: address.port(),
                    resolved_addresses: vec![address.ip()],
                })
                .await
                .unwrap();
            Some((local, association))
        } else {
            None
        };
        let expected_targets = 1 + u64::from(with_udp);
        assert_eq!(
            node.snapshot().unwrap().active_target_connections,
            expected_targets
        );
        // Pause after Claim registered a duplicate PathID, before the
        // actor rejects the Join. Its token still belongs in the barrier.
        if duplicate_join {
            let token = u64::MAX;
            let guard = PathTaskGuard {
                token,
                runtime: Arc::clone(&node.runtime),
            };
            let (reply, claimed) = oneshot::channel();
            let event = {
                let mut runtime = node.runtime.lock().unwrap();
                let metadata = runtime
                    .paths
                    .values()
                    .find_map(|c| c.metadata.as_ref())
                    .unwrap();
                let path_id = metadata.path_id;
                let event = NodeEvent::Claim {
                    token,
                    ingress_id: metadata.ingress_id.clone(),
                    ingress_public_key: metadata.ingress_public_key,
                    session_id: metadata.session_id,
                    path_id,
                    active_targets: Arc::default(),
                    mode: PathTlsMode::Join,
                    reply,
                };
                let pending = tokio::spawn(async move {
                    let _guard = guard;
                    if let Ok(ClaimDecision::Existing(controller)) = claimed.await {
                        controller.wait_path_closed(path_id).await;
                    }
                });
                runtime.paths.insert(
                    token,
                    PathControl {
                        abort: pending.abort_handle(),
                        endpoint_index: 0,
                        metadata: None,
                    },
                );
                event
            };
            node.handle_event(event).unwrap();
            assert!(
                node.runtime.lock().unwrap().paths[&token]
                    .metadata
                    .is_some()
            );
        }
        let retained = if cancelling {
            let retained = dial_ingress(&node, &retained_key, &egress_key, 9, 9)
                .await
                .unwrap()
                .start();
            let counts = node.authorization_activity_snapshot().unwrap();
            let by_key = &counts.by_fingerprint["runtime-ingress"];
            assert_eq!(
                by_key[&URL_SAFE_NO_PAD.encode(retained_key.fingerprint().unwrap())],
                (1, 1)
            );
            assert_eq!(
                by_key[&URL_SAFE_NO_PAD.encode(ingress_key.fingerprint().unwrap())],
                (2, 1)
            );
            assert_eq!(counts.totals["runtime-ingress"], (3, 2));
            Some(retained)
        } else {
            None
        };
        let receipt = store
            .mutate(AuthorizationMutationRequest {
                actor_id: "test-admin".to_owned(),
                request_id: "withdraw-1".to_owned(),
                expected_generation: if cancelling { 2 } else { 1 },
                ingress_id: IngressId::new("runtime-ingress"),
                mutation,
            })
            .expect("withdraw authorization");
        let cleanup = node
            .reconcile_authorizations_until(Duration::from_secs(2))
            .await
            .expect("reconcile authorization");
        assert_eq!(cleanup.paths, 2);
        assert_eq!(cleanup.sessions, 1);
        assert_eq!(cleanup.streams, 1);
        assert_eq!(cleanup.target_connections, expected_targets);
        let snapshot = node.snapshot().unwrap();
        assert_eq!(snapshot.last_session_end, Some(expected_reason.as_str()));
        assert_eq!(
            snapshot.last_session_end_generation,
            Some(receipt.applied_generation)
        );
        assert_eq!(snapshot.completed_sessions, 0);
        let diagnostics = node.diagnostic_snapshot().unwrap();
        assert!(diagnostics.records.iter().any(|record| record.detail
            == DiagnosticDetail::SessionTermination {
                outcome: DiagnosticOutcome::Cancelled,
                reason: Some(expected_reason),
                authorization_generation: Some(receipt.applied_generation),
            }));
        assert_eq!(
            diagnostics.path_summary()["last_path_termination"]["reason"],
            expected_reason.as_str()
        );
        assert_eq!(
            diagnostics.path_summary()["last_path_termination"]["authorization_generation"],
            receipt.applied_generation
        );
        assert_eq!(node.snapshot().unwrap().active_target_connections, 0);
        assert!(
            dial_ingress(&node, &ingress_key, &egress_key, 6, 6)
                .await
                .is_err()
        );
        if cancelling {
            assert!(!node.tickets.can_recover(SessionId::new(5)));
            let counts = node.authorization_activity_snapshot().unwrap();
            assert_eq!(counts.totals["runtime-ingress"], (1, 1));
            assert_eq!(
                counts.by_fingerprint["runtime-ingress"]
                    [&URL_SAFE_NO_PAD.encode(retained_key.fingerprint().unwrap())],
                (1, 1)
            );
        }
        drop(retained);
        drop(stream);
        drop(ingress);
        shutdown.send(()).expect("node shutdown");
        runner.await.expect("node task").expect("node runtime");
        connector.join().await;
        drop(node);
        drop(store);
        std::fs::remove_file(database).expect("remove authorization database");
    }

    #[tokio::test]
    async fn suspended_session_recovers_even_with_all_target_slots_occupied() {
        exercise_final_path_loss(FinalLoss::Recover).await;
    }

    #[tokio::test]
    async fn revocation_releases_suspended_target_and_invalidates_tickets() {
        exercise_final_path_loss(FinalLoss::Revoke).await;
    }

    #[tokio::test]
    async fn deadline_retires_suspended_resources_once() {
        exercise_final_path_loss(FinalLoss::Expire).await;
    }

    #[tokio::test]
    async fn final_transport_loss_on_legacy_egress_still_closes_immediately() {
        exercise_final_path_loss(FinalLoss::Legacy).await;
    }

    #[derive(Clone, Copy)]
    enum FinalLoss {
        Recover,
        Revoke,
        Expire,
        Legacy,
    }

    async fn exercise_final_path_loss(action: FinalLoss) {
        tokio::time::timeout(Duration::from_secs(25), final_path_loss(action))
            .await
            .expect("bounded TLS loss exercise");
    }

    async fn final_path_loss(action: FinalLoss) {
        use pathchord_path::ClientTicketStore;
        use tokio_rustls::rustls::client::Resumption;

        let ingress = test_identity();
        let egress = Arc::new(test_identity());
        let store = Arc::new(
            AuthorizationStore::open(
                ":memory:",
                EgressId::new("runtime-egress"),
                egress.fingerprint().unwrap(),
            )
            .unwrap(),
        );
        enroll(&store, &ingress);
        let mut config = node_config(Arc::clone(&egress), Arc::clone(&store));
        config.max_concurrent_paths = 1;
        config.max_inbound_target_connections = 1;
        let legacy = matches!(action, FinalLoss::Legacy);
        if !legacy {
            config.supported_capabilities |= CAPABILITY_SESSION_SUSPEND;
        }
        let connector = EchoConnector::default();
        let node = Arc::new(EgressNode::bind(config, connector.clone()).await.unwrap());
        let (shutdown, shutdown_rx) = oneshot::channel();
        let runner = tokio::spawn(run_node(Arc::clone(&node), shutdown_rx));

        let tickets = Arc::new(ClientTicketStore::default());
        let mut client = client_config(&ingress, &egress);
        client.resumption = Resumption::store(tickets.clone());
        let mut attach = ingress_attach(7, 7);
        attach.capabilities |= CAPABILITY_SESSION_SUSPEND;
        let session = attach.session_id;
        let socket = TcpStream::connect(node.local_addr())
            .await
            .unwrap()
            .into_std()
            .unwrap();
        let cut = socket.try_clone().unwrap();
        let initial = admit_client(
            TcpStream::from_std(socket).unwrap(),
            client.clone(),
            PathTlsMode::Bootstrap,
            attach.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            initial.admission.capabilities & CAPABILITY_SESSION_SUSPEND != 0,
            !legacy
        );
        let viability = Arc::clone(&tickets);
        let retire = Arc::clone(&tickets);
        let owner = IngressSessionHandle::start_tls_with_recovery(
            initial.stream,
            initial.admission,
            None,
            None,
            Arc::new(move || viability.can_recover()),
            move || retire.retire(),
        )
        .unwrap();
        let mut app = owner
            .open_tcp(TargetEndpoint {
                hostname: b"echo.test".to_vec(),
                port: 443,
                resolved_addresses: vec![],
            })
            .await
            .unwrap();
        app.write_all(b"before").await.unwrap();
        let mut reply = [0; 6];
        app.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"before");
        assert!(tickets.has_ticket());
        assert!(node.tickets.has_ticket(session));

        // Transport failure, not an administrative close of either endpoint.
        cut.shutdown(std::net::Shutdown::Both).unwrap();
        if !legacy {
            while node.snapshot().unwrap().suspended_sessions == 0
                || owner.snapshot().state != SessionState::Suspended
            {
                assert!(!owner.snapshot().closed, "Ingress prematurely retired");
                assert_eq!(
                    node.snapshot().unwrap().active_sessions,
                    1,
                    "Egress prematurely retired"
                );
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            let state = node.snapshot().unwrap();
            assert_eq!(
                (
                    state.active_sessions,
                    state.active_paths,
                    state.active_streams
                ),
                (1, 0, 1)
            );
            assert_eq!(state.active_target_connections, 1);
            assert_eq!(state.suspension.count, 1);
            assert_eq!(
                node.status_sample().admission_reason,
                AdmissionReason::ConnectionLimit
            );
            assert_eq!(
                node.authorization_activity().unwrap()["runtime-ingress"],
                (0, 1)
            );
            assert_eq!(
                node.management_resource_snapshot().unwrap().sessions[0]["state"],
                "suspended"
            );
        }
        match action {
            FinalLoss::Recover => {
                // Replacement of existing work is allowed, bootstrap is not.
                assert!(dial_ingress(&node, &ingress, &egress, 8, 8).await.is_err());
                tokio::task::yield_now().await;
                app.write_all(b"during").await.unwrap();
                attach.path_id = pathchord_core::PathId::new(9);
                let (tracked, claim) = tickets.track_join(&client);
                let replacement = admit_client(
                    TcpStream::connect(node.local_addr()).await.unwrap(),
                    tracked,
                    PathTlsMode::Join,
                    attach,
                )
                .await
                .unwrap();
                assert_eq!(replacement.admission.session_id, session);
                owner
                    .add_checked_tls_path(
                        replacement.stream,
                        replacement.admission,
                        MultipathPathObservation::default(),
                        None,
                        move || claim.valid(),
                    )
                    .await
                    .unwrap();
                app.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"during");
                app.write_all(b"after!").await.unwrap();
                app.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"after!");
                let snapshot = node.snapshot().unwrap();
                assert_eq!(snapshot.suspended_sessions, 0);
                assert_eq!(snapshot.suspension.recoveries, 1);
                assert_eq!(snapshot.target_open_attempts, 1);
                assert_eq!(snapshot.active_target_connections, 1);
                app.shutdown().await.unwrap();
                owner.shutdown().await.unwrap();
            }
            FinalLoss::Revoke => {
                // Consume a ticket and hold the authenticated transport just
                // before PATH_HELLO. Withdrawal must fence the pending Join as
                // well as the suspended owner, without counting a ready Path.
                let (tracked, claim) = tickets.track_join(&client);
                let candidate = TcpStream::connect(node.local_addr()).await.unwrap();
                let pending = connect_path_tls(
                    Box::new(candidate) as BoxedSessionStream,
                    &tracked,
                    PathTlsMode::Join,
                )
                .await
                .unwrap();
                assert!(claim.valid());
                store
                    .mutate(AuthorizationMutationRequest {
                        actor_id: "test-admin".into(),
                        request_id: "disable-suspended".into(),
                        expected_generation: 1,
                        ingress_id: IngressId::new("runtime-ingress"),
                        mutation: AuthorizationMutation::Disable,
                    })
                    .unwrap();
                let cleanup = node
                    .reconcile_authorizations_until(Duration::from_secs(2))
                    .await
                    .unwrap();
                assert_eq!(
                    (
                        cleanup.sessions,
                        cleanup.paths,
                        cleanup.streams,
                        cleanup.target_connections
                    ),
                    (1, 0, 1, 1)
                );
                assert_eq!(
                    node.snapshot().unwrap().last_session_end,
                    Some("authorization_disabled")
                );
                assert!(node.runtime.lock().unwrap().paths.is_empty());
                drop(pending);
            }
            FinalLoss::Expire => {
                tokio::time::pause();
                tokio::time::advance(pathchord_path::SESSION_SUSPEND_GRACE).await;
                tokio::time::resume();
            }
            FinalLoss::Legacy => {}
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while !node.runtime.lock().unwrap().sessions.is_empty() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("terminal cleanup does not wait for another suspension window");
        let state = node.snapshot().unwrap();
        assert_eq!(state.active_target_connections, 0);
        assert_eq!(state.suspended_sessions, 0);
        assert_eq!(state.suspension.count, u64::from(!legacy));
        assert_eq!(
            state.suspension.recoveries,
            u64::from(matches!(action, FinalLoss::Recover))
        );
        assert_eq!(
            state.suspension.expired,
            u64::from(matches!(action, FinalLoss::Expire))
        );
        assert_eq!(node.status_provider.target_slots.available_permits(), 1);
        assert!(!node.tickets.can_recover(session));
        shutdown.send(()).unwrap();
        runner.await.unwrap().unwrap();
        connector.join().await;
    }

    #[tokio::test]
    async fn node_attaches_a_second_path_to_the_existing_session() {
        exercise_path_loss(8, ShutdownOrder::IngressFirst).await;
    }

    #[tokio::test]
    async fn lost_bootstrap_path_frees_a_slot_for_its_replacement() {
        exercise_path_loss(7, ShutdownOrder::IngressFirst).await;
    }

    #[tokio::test]
    async fn egress_shutdown_stops_live_session_after_bootstrap_loss() {
        exercise_path_loss(7, ShutdownOrder::EgressFirst).await;
    }

    #[tokio::test]
    async fn authorization_cleanup_counts_only_live_paths_after_bootstrap_replacement() {
        exercise_path_loss(7, ShutdownOrder::RevokeAuthorization).await;
    }

    #[tokio::test]
    async fn authorization_cleanup_bypasses_a_full_command_queue_after_bootstrap_loss() {
        exercise_path_loss(7, ShutdownOrder::RevokeWithFullQueue).await;
    }

    enum ShutdownOrder {
        IngressFirst,
        EgressFirst,
        RevokeAuthorization,
        RevokeWithFullQueue,
    }

    async fn exercise_path_loss(lost_path: u128, order: ShutdownOrder) {
        let ingress_key = test_identity();
        let egress_key = Arc::new(test_identity());
        let database = database_path();
        let store = Arc::new(
            AuthorizationStore::open(
                &database,
                EgressId::new("runtime-egress"),
                egress_key.fingerprint().unwrap(),
            )
            .expect("authorization store"),
        );
        enroll(&store, &ingress_key);
        let connector = EchoConnector::default();
        let mut config = node_config(Arc::clone(&egress_key), Arc::clone(&store));
        config.max_concurrent_paths = 2;
        let node = Arc::new(
            EgressNode::bind(config, connector.clone())
                .await
                .expect("bind Egress node"),
        );
        let (shutdown, shutdown_rx) = oneshot::channel();
        let runner = tokio::spawn(run_node(Arc::clone(&node), shutdown_rx));

        let first_path = dial_ingress(&node, &ingress_key, &egress_key, 7, 7)
            .await
            .expect("first Path should be admitted");
        let client = first_path.client.clone();
        let first = first_path.start();
        let mut probe = first
            .open_tcp(TargetEndpoint {
                hostname: b"probe.test".to_vec(),
                port: 443,
                resolved_addresses: Vec::new(),
            })
            .await
            .expect("first Path probe");
        probe.write_all(b"ready").await.unwrap();
        let mut echoed = [0_u8; 5];
        probe.read_exact(&mut echoed).await.unwrap();
        drop(probe);

        let second_path =
            dial_ingress_at(node.local_addr(), client.clone(), PathTlsMode::Join, 7, 8)
                .await
                .unwrap();
        first
            .add_tls_path(
                second_path.stream,
                second_path.admission,
                MultipathPathObservation::default(),
                None,
            )
            .await
            .expect("attach second Ingress Path");
        assert_eq!(first.snapshot().ready_paths, 2);
        let mut stream = first
            .open_tcp(TargetEndpoint {
                hostname: b"multipath.test".to_vec(),
                port: 443,
                resolved_addresses: Vec::new(),
            })
            .await
            .expect("multipath target");
        stream.write_all(b"multipath").await.unwrap();
        let mut echoed = [0_u8; 9];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"multipath");
        let status = node.status_provider.sample();
        assert_eq!(status.active_sessions, 1);
        assert_eq!(status.active_streams, 1);
        assert_eq!(status.configured_capacity_bps, 1_000_000_000);
        first
            .close_path(pathchord_core::PathId::new(lost_path))
            .await
            .unwrap();
        stream.write_all(b"after-path-loss").await.unwrap();
        let mut after_loss = [0_u8; 15];
        stream.read_exact(&mut after_loss).await.unwrap();
        assert_eq!(&after_loss, b"after-path-loss");
        assert_eq!(first.snapshot().ready_paths, 1);
        if lost_path == 7 {
            tokio::time::timeout(Duration::from_secs(2), async {
                while node.snapshot().unwrap().active_paths != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("Egress observes bootstrap retirement");
            let replacement = dial_ingress_at(node.local_addr(), client, PathTlsMode::Join, 7, 9)
                .await
                .expect("admit replacement at the two-Path ceiling");
            first
                .add_tls_path(
                    replacement.stream,
                    replacement.admission,
                    MultipathPathObservation::default(),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(first.snapshot().ready_paths, 2);
        }
        let snapshot = match order {
            ShutdownOrder::IngressFirst => {
                stream.shutdown().await.unwrap();
                first.shutdown().await.expect("first Session shutdown");
                shutdown.send(()).expect("node shutdown");
                runner.await.expect("node task").expect("node runtime")
            }
            ShutdownOrder::RevokeAuthorization | ShutdownOrder::RevokeWithFullQueue => {
                if matches!(order, ShutdownOrder::RevokeWithFullQueue) {
                    // On the current-thread runtime the actor cannot drain
                    // these redundant commands before cleanup takes its lock.
                    let runtime = node.runtime.lock().unwrap();
                    let controller = runtime
                        .sessions
                        .values()
                        .next()
                        .unwrap()
                        .controller
                        .as_ref()
                        .unwrap();
                    let retired = pathchord_core::PathId::new(lost_path);
                    assert!(!controller.is_path_attached(retired));
                    let mut queued = 0;
                    while controller.try_close_path(retired).is_ok() {
                        queued += 1;
                    }
                    assert!(queued > 0);
                }
                store
                    .mutate(AuthorizationMutationRequest {
                        actor_id: "test-admin".to_owned(),
                        request_id: "disable-replaced".to_owned(),
                        expected_generation: 1,
                        ingress_id: IngressId::new("runtime-ingress"),
                        mutation: AuthorizationMutation::Disable,
                    })
                    .unwrap();
                let cleanup = node
                    .reconcile_authorizations_until(Duration::from_secs(2))
                    .await
                    .unwrap();
                assert_eq!(cleanup.paths, 2);
                assert_eq!(cleanup.sessions, 1);
                assert_eq!(cleanup.streams, 1);
                assert_eq!(cleanup.target_connections, 1);
                let stopped = node.snapshot().unwrap();
                assert_eq!(stopped.active_target_connections, 0);
                assert_eq!(stopped.active_sessions, 0);
                assert_eq!(stopped.active_paths, 0);
                drop(stream);
                drop(first);
                shutdown.send(()).unwrap();
                runner.await.unwrap().unwrap()
            }
            ShutdownOrder::EgressFirst => {
                shutdown.send(()).expect("node shutdown");
                let snapshot = runner.await.expect("node task").expect("node runtime");
                // Keep Ingress and its application alive. The Egress alone
                // must close every target and the remaining Path transports.
                tokio::time::timeout(Duration::from_secs(2), async {
                    connector.join().await;
                    while !first.snapshot().closed {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("Session detached from Egress shutdown");
                assert_eq!(node.snapshot().unwrap().active_target_connections, 0);
                drop(stream);
                drop(first);
                snapshot
            }
        };
        assert_eq!(snapshot.duplicate_sessions, 0);
        assert_eq!(snapshot.admitted_paths, if lost_path == 7 { 3 } else { 2 });
        connector.join().await;
        drop(node);
        drop(store);
        std::fs::remove_file(database).expect("remove authorization database");
    }
}

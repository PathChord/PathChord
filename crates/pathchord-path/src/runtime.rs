//! Long-lived, reliable TCP Stream ownership for one admitted Path.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::future::pending;
use std::pin::Pin;
use std::sync::atomic::Ordering as AtomicOrdering;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use pathchord_core::{
    AckRange, AdmissionReason, CAPABILITY_TCP_STREAM, CAPABILITY_UDP_SESSION, CapacityState,
    ControlAck, ControlReceiver, ControlSender, EgressServiceState, ErrorClass, FrameCodecError,
    FrameFlags, FrameType, Heartbeat, MAX_VARINT, Message, MessageCodecError, PathClose, PathDrain,
    PathFrame, PathId, ProtocolLimits, ReliabilityError, RequestId, SessionClose, SessionControl,
    SessionControlCancel, SessionControlFlow, SessionId, StatusReport, StatusReportDisposition,
    StreamAck, StreamData, StreamFin, StreamId, StreamOpen, StreamOpenErr, StreamOpenOk,
    StreamReceiveBuffer, StreamRst, StreamState, StreamWindow, TargetEndpoint, TrafficClassConfig,
    UdpClose, UdpDatagram, UdpOpen, UdpOpenErr,
};
#[cfg(test)]
use pathchord_noise::NoiseTransport;
use pathchord_noise::{NoiseError, RECORD_ENVELOPE_HEADER_LEN, TRANSPORT_TAG_LEN};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, duplex, split};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

mod path_io;
use path_io::{
    PathEvent, PathIo, PathRecords, PathWrite, PathWriteProgress, RecordEmission, StreamEmission,
    UdpWrite, WriteCredits,
};
#[cfg(test)]
use path_io::{RecordReader, record_reader_loop};

use crate::udp::{UdpTargetEvent, UdpTargetOutcome, UdpTargetWorker, udp_datagram_fits};

use crate::diagnostics::{
    DiagnosticDetail, DiagnosticHistory, DiagnosticIds, DiagnosticLevel, DiagnosticOutcome,
    DiagnosticReason, PathAttribution, PathTerminationReason,
};

use crate::{
    DemandKey, EgressAdmittedPath, IngressAdmittedPath, MultipathConfig, MultipathError,
    MultipathPathObservation, MultipathSession, NoiseRecordStream, PathEconomicStatus,
    ScheduleDirection, SessionUdpError, SessionUdpHandle, UdpAssociationRuntime, UdpTargetFactory,
    WirePriority,
};

const MAX_SESSION_STREAMS: usize = 256;
const MAX_DEMAND_KEYS: usize = crate::multipath::MAX_DEMAND_KEYS;
const COMMAND_QUEUE_CAPACITY: usize = 64;
const FRAME_QUEUE_CAPACITY: usize = 64;
const RESERVED_PATH_CONTROL_SLOTS: usize = 4;
const MAX_READER_EVENTS_PER_TURN: usize = 16;
const STREAM_EVENT_QUEUE_CAPACITY: usize = 256;
const STREAM_COMMAND_QUEUE_CAPACITY: usize = 64;
const FRAME_OVERHEAD_RESERVE: usize = 64;
const MAX_DATA_CHUNK: usize = 16 * 1024;
const STREAM_FLAG_FIN: u64 = 1;
const STREAM_FLAG_RST: u64 = 2;
const MIN_RETRANSMISSION_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_RETRANSMISSION_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RETRANSMISSION_ATTEMPTS: u32 = 3;
const MAX_PENDING_CONTROL_MESSAGES: usize = 32;
const MAX_SESSION_CONTROL_MESSAGES: usize = 4096;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
// A stalled carrier must not hold the Session actor past heartbeat liveness
// deadlines for all other Paths. A partially written Noise record cannot be
// resumed safely, so a timeout is treated as a failure of that Path.
const PATH_WRITE_TIMEOUT: Duration = Duration::from_secs(1);
const CONTROL_RETRANSMISSION_TIMEOUT: Duration = Duration::from_millis(500);
const PATH_DEGRADED_AFTER: Duration = Duration::from_secs(3);
const PATH_FAILED_AFTER: Duration = Duration::from_secs(6);
const STATUS_REPORT_INTERVAL: Duration = Duration::from_secs(2);
const MAX_EGRESS_REQUEST_CACHE: usize = 256;
const SESSION_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const TARGET_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const TARGET_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

pub trait SessionStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T> SessionStream for T where T: AsyncRead + AsyncWrite + Send + Unpin {}

pub type BoxedSessionStream = Box<dyn SessionStream>;

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum OpenStreamError {
    #[error("Session is closed")]
    SessionClosed,
    #[error("Session Stream capacity is exhausted")]
    ResourceLimit,
    #[error("Egress rejected the Stream with {error:?}")]
    Rejected { error: ErrorClass, reason: Vec<u8> },
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum OpenUdpError {
    #[error("Session is closed")]
    SessionClosed,
    #[error("Session UDP Association capacity is exhausted")]
    ResourceLimit,
    #[error("Egress rejected the UDP Association with {error:?}")]
    Rejected { error: ErrorClass, reason: Vec<u8> },
}

#[derive(Clone, Copy)]
enum InitialStatusError {
    SessionClosed,
    Timeout,
}

pub struct IngressUdpHandle {
    association_id: u64,
    commands: mpsc::Sender<IngressCommand>,
    datagrams: mpsc::Receiver<Vec<u8>>,
    closed: bool,
}

impl std::fmt::Debug for IngressUdpHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IngressUdpHandle")
            .field("association_id", &self.association_id)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl IngressUdpHandle {
    pub const fn association_id(&self) -> u64 {
        self.association_id
    }

    pub async fn send(&self, payload: Vec<u8>) -> Result<(), OpenUdpError> {
        let (reply, result) = oneshot::channel();
        self.commands
            .send(IngressCommand::SendUdp {
                association_id: self.association_id,
                payload,
                reply,
            })
            .await
            .map_err(|_| OpenUdpError::SessionClosed)?;
        result.await.map_err(|_| OpenUdpError::SessionClosed)?
    }

    pub async fn receive(&mut self) -> Option<Vec<u8>> {
        self.datagrams.recv().await
    }

    pub async fn close(mut self) -> Result<(), OpenUdpError> {
        self.closed = true;
        send_udp_close(&self.commands, self.association_id).await
    }
}

impl Drop for IngressUdpHandle {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        let (reply, _result) = oneshot::channel();
        let _ = self.commands.try_send(IngressCommand::CloseUdp {
            association_id: self.association_id,
            reply,
        });
    }
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
#[error("target Stream open failed with {error:?}")]
pub struct EgressStreamOpenError {
    pub error: ErrorClass,
    pub reason: Vec<u8>,
}

impl EgressStreamOpenError {
    #[must_use]
    pub fn new(error: ErrorClass, reason: impl Into<Vec<u8>>) -> Self {
        Self {
            error,
            reason: reason.into(),
        }
    }
}

#[async_trait]
pub trait EgressStreamFactory: Send + Sync + 'static {
    async fn open(
        &self,
        target: TargetEndpoint,
    ) -> Result<BoxedSessionStream, EgressStreamOpenError>;

    /// Open a target while transferring an already-held global admission
    /// permit. Implementations that do not own a shared target semaphore may
    /// use the default behavior; the permit is dropped on entry.
    async fn open_with_permit(
        &self,
        target: TargetEndpoint,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Result<BoxedSessionStream, EgressStreamOpenError> {
        let stream = self.open(target).await?;
        match permit {
            Some(permit) => Ok(Box::new(ReservedSessionStream {
                inner: stream,
                _permit: permit,
            })),
            None => Ok(stream),
        }
    }
}

struct ReservedSessionStream {
    inner: BoxedSessionStream,
    _permit: OwnedSemaphorePermit,
}

impl AsyncRead for ReservedSessionStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_read(cx, buffer)
    }
}

impl AsyncWrite for ReservedSessionStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(self.inner.as_mut()).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressStatusConfig {
    pub capacity_bps: u64,
    pub max_inbound_target_connections: usize,
    pub quota_remaining: Option<u64>,
    pub traffic_multiplier_basis_points: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressStatusSample {
    pub connected: bool,
    pub service_state: EgressServiceState,
    pub admission_allowed: bool,
    pub admission_reason: AdmissionReason,
    pub load_basis_points: u16,
    pub connection_utilization_basis_points: u16,
    pub bandwidth_utilization_basis_points: u16,
    pub active_sessions: u64,
    pub active_streams: u64,
    pub active_target_connections: u64,
    pub configured_capacity_bps: u64,
    pub effective_capacity_bps: u64,
    pub current_wire_rate_bps: u64,
    pub replication_allowance_bps: u64,
    pub capacity_state: CapacityState,
    pub quota_remaining: Option<u64>,
    pub traffic_multiplier_basis_points: u32,
}

pub trait EgressStatusProvider: std::fmt::Debug + Send + Sync + 'static {
    fn sample(&self) -> EgressStatusSample;

    fn try_reserve_wire(&self, _priority: WirePriority, _bytes: u64) -> bool {
        true
    }
}

#[derive(Debug)]
struct StaticEgressStatusProvider(EgressStatusConfig);

impl EgressStatusProvider for StaticEgressStatusProvider {
    fn sample(&self) -> EgressStatusSample {
        EgressStatusSample {
            connected: true,
            service_state: EgressServiceState::Up,
            admission_allowed: true,
            admission_reason: AdmissionReason::None,
            load_basis_points: 0,
            connection_utilization_basis_points: 0,
            bandwidth_utilization_basis_points: 0,
            active_sessions: 1,
            active_streams: 0,
            active_target_connections: 0,
            configured_capacity_bps: self.0.capacity_bps,
            effective_capacity_bps: self.0.capacity_bps,
            current_wire_rate_bps: 0,
            replication_allowance_bps: self.0.capacity_bps,
            capacity_state: CapacityState::Provisional,
            quota_remaining: self.0.quota_remaining,
            traffic_multiplier_basis_points: self.0.traffic_multiplier_basis_points,
        }
    }
}

impl Default for EgressStatusConfig {
    fn default() -> Self {
        Self {
            capacity_bps: 1_000_000_000,
            max_inbound_target_connections: MAX_SESSION_STREAMS,
            quota_remaining: None,
            traffic_multiplier_basis_points: 10_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamSnapshot {
    pub stream_id: StreamId,
    pub state: StreamState,
    pub target: TargetEndpoint,
    pub traffic_class: Option<TrafficClassConfig>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub bytes_acked: u64,
    pub retransmissions: u64,
    pub reorder_buffer_bytes: usize,
    pub receive_window: u64,
    pub opened_at_ms: u64,
    pub closed_at_ms: Option<u64>,
    pub close_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSnapshot {
    pub session_id: SessionId,
    pub path_id: PathId,
    pub ready_paths: usize,
    pub ready_path_ids: Vec<PathId>,
    pub path_states: BTreeMap<PathId, pathchord_core::PathState>,
    pub path_lifecycles: BTreeMap<PathId, pathchord_core::PathLifecycleObservation>,
    pub state: pathchord_core::SessionState,
    pub created_at_ms: Option<u64>,
    pub last_change_at_ms: Option<u64>,
    pub degraded_paths: usize,
    pub effective_capacity_bps: u64,
    pub egress_aggregate_capacity_bps: u64,
    pub target_path_count: u64,
    pub path_quality: BTreeMap<PathId, PathQualitySnapshot>,
    pub demand: BTreeMap<DemandKey, DemandSnapshot>,
    pub active_streams: usize,
    pub active_udp_associations: usize,
    pub pending_session_controls: usize,
    pub egress_status: Option<EgressStatusObservation>,
    pub streams: BTreeMap<StreamId, StreamSnapshot>,
    pub pending_stream_opens: usize,
    pub retained_outbound_bytes: usize,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub closed: bool,
    pub trust_failure: bool,
}

impl SessionSnapshot {
    fn initial(session_id: SessionId, path_id: PathId) -> Self {
        Self {
            session_id,
            path_id,
            ready_paths: 1,
            ready_path_ids: vec![path_id],
            path_states: BTreeMap::from([(path_id, pathchord_core::PathState::Active)]),
            path_lifecycles: BTreeMap::new(),
            state: pathchord_core::SessionState::Active,
            created_at_ms: None,
            last_change_at_ms: None,
            degraded_paths: 0,
            effective_capacity_bps: 0,
            egress_aggregate_capacity_bps: 0,
            target_path_count: 1,
            path_quality: BTreeMap::new(),
            demand: BTreeMap::new(),
            active_streams: 0,
            active_udp_associations: 0,
            pending_session_controls: 0,
            egress_status: None,
            streams: BTreeMap::new(),
            pending_stream_opens: 0,
            retained_outbound_bytes: 0,
            bytes_sent: 0,
            bytes_received: 0,
            closed: false,
            trust_failure: false,
        }
    }
}

/// Cheap routing facts from one published Session generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionAdmissionSummary {
    pub session_id: SessionId,
    pub closed: bool,
    pub trust_failure: bool,
    pub fresh_status: bool,
    pub ready_paths: usize,
}

impl From<&SessionSnapshot> for SessionAdmissionSummary {
    fn from(state: &SessionSnapshot) -> Self {
        SessionAdmissionSummary {
            session_id: state.session_id,
            closed: state.closed,
            trust_failure: state.trust_failure,
            fresh_status: state
                .egress_status
                .as_ref()
                .is_some_and(|status| status.fresh),
            ready_paths: state.ready_paths,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemandSnapshot {
    pub bytes_per_second: u64,
    pub ewma_bps: u64,
}

/// Latest authenticated Egress sample and its observed age at snapshot time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressStatusObservation {
    pub report: StatusReport,
    pub age_ms: u64,
    pub fresh: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathExclusionReason {
    HeartbeatStale,
    StatusStale,
    Draining,
    HardUnavailable,
    IncrementalCapacityBelowOverhead,
    CongestionWindowExhausted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathQualitySnapshot {
    pub attribution: Option<PathAttribution>,
    pub rtt_ms: u64,
    pub jitter_ms: u64,
    pub loss_ppm: u32,
    pub throughput_bps: u64,
    pub effective_capacity_bps: u64,
    pub upstream_effective_capacity_bps: Option<u64>,
    pub downstream_effective_capacity_bps: Option<u64>,
    pub upstream_throughput_bps: u64,
    pub downstream_throughput_bps: u64,
    pub control_pending: usize,
    pub control_retransmissions: u64,
    pub reordering_events: u64,
    pub exclusion_reason: Option<PathExclusionReason>,
}

#[derive(Debug, Error)]
pub enum SessionRuntimeError {
    #[error("Session byte stream failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("Session Noise record failed: {0}")]
    Noise(#[from] NoiseError),
    #[error("Session TLS record failed: {0}")]
    Tls(#[from] crate::TlsRecordStreamError),
    #[error("Session frame failed: {0}")]
    Frame(#[from] FrameCodecError),
    #[error("Session message failed: {0}")]
    Message(#[from] MessageCodecError),
    #[error("Session reliability state failed: {0}")]
    Reliability(#[from] ReliabilityError),
    #[error("Session record ciphertext length {actual} is outside {minimum}..={maximum}")]
    InvalidCiphertextLength {
        actual: usize,
        minimum: usize,
        maximum: usize,
    },
    #[error("Session Noise state lock is poisoned")]
    NoiseStatePoisoned,
    #[error("Session frame sequence is exhausted")]
    FrameSequenceExhausted,
    #[error("Session received a frame for another Session or Path")]
    WrongPathIdentity,
    #[error("Session received unexpected frame {0:?}")]
    UnexpectedFrame(FrameType),
    #[error("Path write timed out after {elapsed_ms} ms")]
    PathWriteTimeout { elapsed_ms: u64 },
    #[error("Session Path closed")]
    PathClosed,
    #[error("Path {path_id} write failed: {source}")]
    PathWrite {
        path_id: PathId,
        source: Box<SessionRuntimeError>,
    },
    #[error(
        "Session Path closed with {bytes} unacknowledged bytes; timed retransmission is unavailable"
    )]
    UnacknowledgedData { bytes: usize },
    #[error("Session runtime limit is invalid")]
    InvalidRuntimeLimit,
    #[error("Session peer violated an authenticated Stream invariant")]
    SessionTrustFailure,
    #[error("Egress global wire budget is exhausted")]
    WireBudgetExhausted,
    #[error("Egress reported a hard down state")]
    EgressHardFailure,
    #[error("Session RequestID random source failed")]
    RequestIdRandom,
    #[error("Session task failed: {0}")]
    Task(String),
    #[error("Session multipath state failed: {0}")]
    Multipath(#[from] MultipathError),
    #[error("admitted Path belongs to another Session")]
    WrongSession,
    #[error("Session UDP runtime failed: {0}")]
    Udp(#[from] crate::UdpRuntimeError),
    #[error("Session shutdown timed out")]
    ShutdownTimeout,
}

impl SessionRuntimeError {
    fn failed_path(&self) -> Option<PathId> {
        match self {
            Self::PathWrite { path_id, .. } => Some(*path_id),
            _ => None,
        }
    }

    fn write_termination_reason(&self) -> PathTerminationReason {
        match self {
            Self::PathWrite { source, .. } => source.write_termination_reason(),
            Self::PathWriteTimeout { .. } => PathTerminationReason::WriteTimeout,
            _ => PathTerminationReason::WriteError,
        }
    }

    fn write_elapsed_ms(&self) -> Option<u64> {
        match self {
            Self::PathWrite { source, .. } => source.write_elapsed_ms(),
            Self::PathWriteTimeout { elapsed_ms } => Some(*elapsed_ms),
            _ => None,
        }
    }

    fn is_flow_recoverable(&self) -> bool {
        matches!(
            self,
            Self::PathClosed
                | Self::Multipath(MultipathError::NoSchedulablePath)
                | Self::Multipath(MultipathError::UnknownPath(_))
                | Self::WireBudgetExhausted
        )
    }
}

#[derive(Clone)]
pub struct SessionDiagnostics {
    pub history: Arc<DiagnosticHistory>,
    pub egress_id: String,
    pub attribution: Option<PathAttribution>,
}

pub struct IngressSessionHandle {
    attached_paths: watch::Receiver<BTreeSet<PathId>>,
    commands: mpsc::Sender<IngressCommand>,
    snapshots: watch::Receiver<SessionSnapshot>,
    task: Option<JoinHandle<Result<SessionSnapshot, SessionRuntimeError>>>,
    stream_capacity: usize,
}

impl std::fmt::Debug for IngressSessionHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IngressSessionHandle")
            .field("snapshot", &self.snapshots.borrow())
            .field("stream_capacity", &self.stream_capacity)
            .finish_non_exhaustive()
    }
}

impl IngressSessionHandle {
    pub fn start<S>(path: IngressAdmittedPath<S>) -> Result<Self, SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self::start_observed(path, None)
    }

    pub fn start_observed<S>(
        path: IngressAdmittedPath<S>,
        diagnostics: Option<SessionDiagnostics>,
    ) -> Result<Self, SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self::start_with_admission_observer(path, diagnostics, None)
    }

    /// Notifies the routing owner after a new set of admission facts is visible.
    pub fn start_with_admission_observer<S>(
        path: IngressAdmittedPath<S>,
        diagnostics: Option<SessionDiagnostics>,
        observer: Option<Box<dyn Fn() + Send + Sync>>,
    ) -> Result<Self, SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self::start_inner(
            ErasedAdmittedPath::from_ingress(path),
            diagnostics,
            observer,
        )
    }

    /// Start ownership of the first authorized TLS Path of a v2 Session.
    pub fn start_tls(
        io: tokio_rustls::client::TlsStream<BoxedSessionStream>,
        admission: TlsPathAdmission,
        diagnostics: Option<SessionDiagnostics>,
        observer: Option<Box<dyn Fn() + Send + Sync>>,
    ) -> Result<Self, SessionRuntimeError> {
        Self::start_inner(
            ErasedAdmittedPath::from_tls(Box::new(io), admission, None, Vec::new()),
            diagnostics,
            observer,
        )
    }

    fn start_inner(
        path: ErasedAdmittedPath,
        diagnostics: Option<SessionDiagnostics>,
        observer: Option<Box<dyn Fn() + Send + Sync>>,
    ) -> Result<Self, SessionRuntimeError> {
        let ErasedAdmittedPath {
            session_id,
            path_id,
            ready,
            capabilities,
            records,
            replication_budget_bytes_per_second: session_replication_budget_bytes,
            ..
        } = path;
        let buffer_limit = runtime_buffer_limit(&ready)?;
        let stream_capacity = buffer_limit.clamp(1, 64 * 1024);
        let (commands, command_rx) = mpsc::channel(COMMAND_QUEUE_CAPACITY);
        let initial = SessionSnapshot::initial(session_id, path_id);
        let (snapshot_tx, snapshots) = watch::channel(initial);
        let mut actor = SessionActor::new(
            records,
            SessionActorInit {
                diagnostics,
                role: ActorRole::Ingress,
                udp_factory: None,
                session_id,
                path_id,
                ready,
                commands: Some(command_rx),
                snapshots: snapshot_tx,
                egress_status: EgressStatusConfig::default(),
                status_provider: None,
                capabilities,
                session_replication_budget_bytes,
                target_open_slots: None,
            },
        )?;
        actor.admission_observer = observer;
        actor.publish_snapshot(false);
        let attached_paths = actor.attached_paths.subscribe();
        let task = tokio::spawn(actor.run());
        Ok(Self {
            commands,
            snapshots,
            task: Some(task),
            attached_paths,
            stream_capacity,
        })
    }

    pub async fn open_tcp(
        &self,
        target: TargetEndpoint,
    ) -> Result<BoxedSessionStream, OpenStreamError> {
        let eligible = self
            .snapshot()
            .ready_path_ids
            .into_iter()
            .map(|path_id| (path_id, 100))
            .collect();
        self.open_tcp_routed(target, eligible).await
    }

    pub async fn open_tcp_routed(
        &self,
        target: TargetEndpoint,
        eligible_paths: BTreeMap<PathId, u32>,
    ) -> Result<BoxedSessionStream, OpenStreamError> {
        let (client, actor_io) = duplex(self.stream_capacity);
        let (reply, result) = oneshot::channel();
        self.commands
            .send(IngressCommand::OpenTcp {
                target,
                io: Box::new(actor_io),
                eligible_paths: (!eligible_paths.is_empty()).then_some(eligible_paths),
                multipath_config: None,
                reply,
            })
            .await
            .map_err(|_| OpenStreamError::SessionClosed)?;
        result.await.map_err(|_| OpenStreamError::SessionClosed)??;
        Ok(Box::new(client))
    }

    pub async fn open_tcp_routed_with_config(
        &self,
        target: TargetEndpoint,
        eligible_paths: BTreeMap<PathId, u32>,
        multipath_config: MultipathConfig,
    ) -> Result<BoxedSessionStream, OpenStreamError> {
        if multipath_config.require_fresh_status_report {
            self.wait_for_initial_egress_status()
                .await
                .map_err(|error| match error {
                    InitialStatusError::SessionClosed => OpenStreamError::SessionClosed,
                    InitialStatusError::Timeout => OpenStreamError::ResourceLimit,
                })?;
        }
        let (client, actor_io) = duplex(self.stream_capacity);
        let (reply, result) = oneshot::channel();
        self.commands
            .send(IngressCommand::OpenTcp {
                target,
                io: Box::new(actor_io),
                eligible_paths: (!eligible_paths.is_empty()).then_some(eligible_paths),
                multipath_config: Some(multipath_config),
                reply,
            })
            .await
            .map_err(|_| OpenStreamError::SessionClosed)?;
        result.await.map_err(|_| OpenStreamError::SessionClosed)??;
        Ok(Box::new(client))
    }

    pub async fn open_udp(&self, target: TargetEndpoint) -> Result<IngressUdpHandle, OpenUdpError> {
        let eligible = self
            .snapshot()
            .ready_path_ids
            .into_iter()
            .map(|path_id| (path_id, 100))
            .collect();
        self.open_udp_routed(target, eligible).await
    }

    pub async fn open_udp_routed(
        &self,
        target: TargetEndpoint,
        eligible_paths: BTreeMap<PathId, u32>,
    ) -> Result<IngressUdpHandle, OpenUdpError> {
        let (datagrams_tx, datagrams) = mpsc::channel(STREAM_COMMAND_QUEUE_CAPACITY);
        let (reply, result) = oneshot::channel();
        self.commands
            .send(IngressCommand::OpenUdp {
                target,
                datagrams: datagrams_tx,
                eligible_paths: (!eligible_paths.is_empty()).then_some(eligible_paths),
                multipath_config: None,
                reply,
            })
            .await
            .map_err(|_| OpenUdpError::SessionClosed)?;
        let association_id = result.await.map_err(|_| OpenUdpError::SessionClosed)??;
        Ok(IngressUdpHandle {
            association_id,
            commands: self.commands.clone(),
            datagrams,
            closed: false,
        })
    }

    pub async fn open_udp_routed_with_config(
        &self,
        target: TargetEndpoint,
        eligible_paths: BTreeMap<PathId, u32>,
        multipath_config: MultipathConfig,
    ) -> Result<IngressUdpHandle, OpenUdpError> {
        if multipath_config.require_fresh_status_report {
            self.wait_for_initial_egress_status()
                .await
                .map_err(|error| match error {
                    InitialStatusError::SessionClosed => OpenUdpError::SessionClosed,
                    InitialStatusError::Timeout => OpenUdpError::ResourceLimit,
                })?;
        }
        let (datagrams_tx, datagrams) = mpsc::channel(STREAM_COMMAND_QUEUE_CAPACITY);
        let (reply, result) = oneshot::channel();
        self.commands
            .send(IngressCommand::OpenUdp {
                target,
                datagrams: datagrams_tx,
                eligible_paths: (!eligible_paths.is_empty()).then_some(eligible_paths),
                multipath_config: Some(multipath_config),
                reply,
            })
            .await
            .map_err(|_| OpenUdpError::SessionClosed)?;
        let association_id = result.await.map_err(|_| OpenUdpError::SessionClosed)??;
        Ok(IngressUdpHandle {
            association_id,
            commands: self.commands.clone(),
            datagrams,
            closed: false,
        })
    }

    async fn wait_for_initial_egress_status(&self) -> Result<(), InitialStatusError> {
        let mut snapshots = self.snapshots.clone();
        tokio::time::timeout(PATH_DEGRADED_AFTER, async {
            loop {
                let (closed, has_status) = {
                    let snapshot = snapshots.borrow_and_update();
                    (snapshot.closed, snapshot.egress_status.is_some())
                };
                if closed {
                    return Err(InitialStatusError::SessionClosed);
                }
                if has_status {
                    return Ok(());
                }
                snapshots
                    .changed()
                    .await
                    .map_err(|_| InitialStatusError::SessionClosed)?;
            }
        })
        .await
        .unwrap_or(Err(InitialStatusError::Timeout))
    }

    pub async fn add_path<S>(
        &self,
        path: IngressAdmittedPath<S>,
        observation: MultipathPathObservation,
    ) -> Result<(), SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        self.add_path_observed(path, observation, None).await
    }

    pub async fn add_path_observed<S>(
        &self,
        path: IngressAdmittedPath<S>,
        observation: MultipathPathObservation,
        attribution: Option<PathAttribution>,
    ) -> Result<(), SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let mut path = ErasedAdmittedPath::from_ingress(path);
        path.attribution = attribution;
        enqueue_path(&self.commands, path, observation).await
    }

    /// Snapshot already-emitted reliable work that can be retried on a joining Path.
    pub async fn tls_join_retries(&self) -> Vec<Message> {
        let (reply, result) = oneshot::channel();
        if self
            .commands
            .try_send(IngressCommand::JoinRetries(reply))
            .is_err()
        {
            return Vec::new();
        }
        result.await.unwrap_or_default()
    }

    pub fn request_tls_tickets(&self) {
        let _ = self.commands.try_send(IngressCommand::RequestTickets);
    }

    /// Install an authorized replacement within the existing v2 Session.
    pub async fn add_tls_path(
        &self,
        io: tokio_rustls::client::TlsStream<BoxedSessionStream>,
        admission: TlsPathAdmission,
        observation: MultipathPathObservation,
        attribution: Option<PathAttribution>,
    ) -> Result<(), SessionRuntimeError> {
        let path = ErasedAdmittedPath::from_tls(Box::new(io), admission, attribution, Vec::new());
        enqueue_path(&self.commands, path, observation).await
    }

    pub async fn add_replacement_path<S>(
        &self,
        path: IngressAdmittedPath<S>,
        observation: MultipathPathObservation,
        previous_path_id: PathId,
    ) -> Result<(), SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let result = self.add_path(path, observation).await;
        if result.is_ok() {
            let _ = previous_path_id;
        }
        result
    }

    pub async fn drain_path(&self, path_id: PathId) -> Result<(), SessionRuntimeError> {
        send_path_command(&self.commands, path_id, false).await
    }

    pub async fn close_path(&self, path_id: PathId) -> Result<(), SessionRuntimeError> {
        send_path_command(&self.commands, path_id, true).await
    }

    pub async fn update_path_economic_status(
        &self,
        path_id: PathId,
        status: PathEconomicStatus,
    ) -> Result<(), SessionRuntimeError> {
        let (reply, result) = oneshot::channel();
        self.commands
            .send(IngressCommand::PathEconomics {
                path_id,
                status,
                reply,
            })
            .await
            .map_err(|_| SessionRuntimeError::PathClosed)?;
        result.await.map_err(|_| SessionRuntimeError::PathClosed)?
    }

    pub async fn update_path_observation(
        &self,
        path_id: PathId,
        observation: MultipathPathObservation,
    ) -> Result<(), SessionRuntimeError> {
        let (reply, result) = oneshot::channel();
        self.commands
            .send(IngressCommand::PathObservation {
                path_id,
                observation,
                reply,
            })
            .await
            .map_err(|_| SessionRuntimeError::PathClosed)?;
        result.await.map_err(|_| SessionRuntimeError::PathClosed)?
    }

    pub fn try_close_path(&self, path_id: PathId) -> Result<(), SessionRuntimeError> {
        let (reply, _result) = oneshot::channel();
        self.commands
            .try_send(IngressCommand::PathControl {
                path_id,
                close: true,
                reply,
            })
            .map_err(|_| SessionRuntimeError::PathClosed)
    }

    pub async fn wait_path_closed(&self, path_id: PathId) {
        let _ = self
            .attached_paths
            .clone()
            .wait_for(|paths| !paths.contains(&path_id))
            .await;
    }

    /// Reads the routing facts without copying Path and Stream diagnostics.
    pub fn admission_summary(&self) -> SessionAdmissionSummary {
        SessionAdmissionSummary::from(&*self.snapshots.borrow())
    }

    /// Only the selected Egress needs the identities of ready candidate Paths.
    pub fn ready_path_ids(&self) -> Vec<PathId> {
        self.snapshots.borrow().ready_path_ids.clone()
    }

    #[must_use]
    pub fn snapshot(&self) -> SessionSnapshot {
        self.snapshots.borrow().clone()
    }

    pub async fn shutdown(mut self) -> Result<SessionSnapshot, SessionRuntimeError> {
        shutdown_session(&self.commands, self.task.as_mut()).await
    }
}

#[async_trait]
impl SessionUdpHandle for IngressSessionHandle {
    async fn exchange_datagram(
        &self,
        target: TargetEndpoint,
        payload: Vec<u8>,
        max_response_bytes: usize,
    ) -> Result<Vec<u8>, SessionUdpError> {
        let mut association = self
            .open_udp(target)
            .await
            .map_err(|_| SessionUdpError::Unavailable)?;
        association
            .send(payload)
            .await
            .map_err(|_| SessionUdpError::Exchange)?;
        let response = association
            .receive()
            .await
            .ok_or(SessionUdpError::Unavailable)?;
        let _ = association.close().await;
        if response.len() > max_response_bytes {
            return Err(SessionUdpError::ResponseTooLarge);
        }
        Ok(response)
    }
}

impl Drop for IngressSessionHandle {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub async fn run_egress_session<S, F>(
    path: EgressAdmittedPath<S>,
    factory: F,
) -> Result<SessionSnapshot, SessionRuntimeError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    F: EgressStreamFactory,
{
    EgressSessionHandle::start(path, factory)?.wait().await
}

pub struct EgressSessionHandle {
    controller: EgressSessionController,
    task: Option<JoinHandle<Result<SessionSnapshot, SessionRuntimeError>>>,
}

#[derive(Clone)]
pub struct EgressSessionController {
    attached_paths: watch::Receiver<BTreeSet<PathId>>,
    commands: mpsc::Sender<IngressCommand>,
    snapshots: watch::Receiver<SessionSnapshot>,
}

impl std::fmt::Debug for EgressSessionController {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EgressSessionController")
            .field("snapshot", &self.snapshots.borrow())
            .finish_non_exhaustive()
    }
}

impl EgressSessionController {
    pub async fn add_path<S>(
        &self,
        path: EgressAdmittedPath<S>,
        observation: MultipathPathObservation,
    ) -> Result<(), SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        self.add_path_observed(path, observation, None).await
    }

    pub async fn add_path_observed<S>(
        &self,
        path: EgressAdmittedPath<S>,
        observation: MultipathPathObservation,
        attribution: Option<PathAttribution>,
    ) -> Result<(), SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let mut path = ErasedAdmittedPath::from_egress(path);
        path.attribution = attribution;
        enqueue_path(&self.commands, path, observation).await
    }

    /// Install an authorized replacement within the existing v2 Session.
    pub async fn add_tls_path(
        &self,
        io: tokio_rustls::server::TlsStream<BoxedSessionStream>,
        admission: TlsPathAdmission,
        confirmation: Vec<u8>,
        tickets: Arc<crate::SessionTicketStore>,
        observation: MultipathPathObservation,
        attribution: Option<PathAttribution>,
    ) -> Result<(), SessionRuntimeError> {
        let path =
            ErasedAdmittedPath::from_egress_tls(io, admission, attribution, confirmation, tickets);
        enqueue_path(&self.commands, path, observation).await
    }

    pub async fn drain_path(&self, path_id: PathId) -> Result<(), SessionRuntimeError> {
        send_path_command(&self.commands, path_id, false).await
    }

    pub async fn close_path(&self, path_id: PathId) -> Result<(), SessionRuntimeError> {
        send_path_command(&self.commands, path_id, true).await
    }

    pub fn try_close_path(&self, path_id: PathId) -> Result<(), SessionRuntimeError> {
        let (reply, _result) = oneshot::channel();
        self.commands
            .try_send(IngressCommand::PathControl {
                path_id,
                close: true,
                reply,
            })
            .map_err(|_| SessionRuntimeError::PathClosed)
    }

    pub async fn wait_path_closed(&self, path_id: PathId) {
        let _ = self
            .attached_paths
            .clone()
            .wait_for(|paths| !paths.contains(&path_id))
            .await;
    }

    #[must_use]
    pub fn active_stream_count(&self) -> usize {
        self.snapshots.borrow().active_streams
    }

    #[must_use]
    pub fn snapshot(&self) -> SessionSnapshot {
        self.snapshots.borrow().clone()
    }
}

impl EgressSessionHandle {
    pub fn start<S, F>(path: EgressAdmittedPath<S>, factory: F) -> Result<Self, SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        F: EgressStreamFactory,
    {
        Self::start_inner(
            path,
            factory,
            None,
            EgressStatusConfig::default(),
            None,
            None,
            None,
        )
    }

    pub fn start_with_udp<S, F, U>(
        path: EgressAdmittedPath<S>,
        factory: F,
        udp_factory: U,
    ) -> Result<Self, SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        F: EgressStreamFactory,
        U: UdpTargetFactory + 'static,
    {
        Self::start_inner(
            path,
            factory,
            Some(Arc::new(udp_factory)),
            EgressStatusConfig::default(),
            None,
            None,
            None,
        )
    }

    pub fn start_with_status<S, F>(
        path: EgressAdmittedPath<S>,
        factory: F,
        status: EgressStatusConfig,
    ) -> Result<Self, SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        F: EgressStreamFactory,
    {
        if status.capacity_bps == 0
            || status.max_inbound_target_connections == 0
            || status.traffic_multiplier_basis_points == 0
        {
            return Err(SessionRuntimeError::InvalidRuntimeLimit);
        }
        Self::start_inner(path, factory, None, status, None, None, None)
    }

    pub fn start_with_udp_and_status<S, F, U>(
        path: EgressAdmittedPath<S>,
        factory: F,
        udp_factory: U,
        status: EgressStatusConfig,
    ) -> Result<Self, SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        F: EgressStreamFactory,
        U: UdpTargetFactory + 'static,
    {
        if status.capacity_bps == 0
            || status.max_inbound_target_connections == 0
            || status.traffic_multiplier_basis_points == 0
        {
            return Err(SessionRuntimeError::InvalidRuntimeLimit);
        }
        Self::start_inner(
            path,
            factory,
            Some(Arc::new(udp_factory)),
            status,
            None,
            None,
            None,
        )
    }

    pub fn start_with_udp_and_status_provider<S, F, U>(
        path: EgressAdmittedPath<S>,
        factory: F,
        udp_factory: U,
        status: EgressStatusConfig,
        provider: Arc<dyn EgressStatusProvider>,
    ) -> Result<Self, SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        F: EgressStreamFactory,
        U: UdpTargetFactory + 'static,
    {
        Self::start_inner(
            path,
            factory,
            Some(Arc::new(udp_factory)),
            status,
            Some(provider),
            None,
            None,
        )
    }

    pub fn start_with_udp_and_status_provider_and_target_slots<S, F, U>(
        path: EgressAdmittedPath<S>,
        factory: F,
        udp_factory: U,
        status: EgressStatusConfig,
        provider: Arc<dyn EgressStatusProvider>,
        target_slots: Arc<Semaphore>,
    ) -> Result<Self, SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        F: EgressStreamFactory,
        U: UdpTargetFactory + 'static,
    {
        Self::start_observed(
            path,
            factory,
            udp_factory,
            status,
            provider,
            target_slots,
            None,
        )
    }

    pub fn start_observed<S, F, U>(
        path: EgressAdmittedPath<S>,
        factory: F,
        udp_factory: U,
        status: EgressStatusConfig,
        provider: Arc<dyn EgressStatusProvider>,
        target_slots: Arc<Semaphore>,
        diagnostics: Option<SessionDiagnostics>,
    ) -> Result<Self, SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        F: EgressStreamFactory,
        U: UdpTargetFactory + 'static,
    {
        Self::start_inner(
            path,
            factory,
            Some(Arc::new(udp_factory)),
            status,
            Some(provider),
            Some(target_slots),
            diagnostics,
        )
    }

    fn start_inner<S, F>(
        path: EgressAdmittedPath<S>,
        factory: F,
        udp_factory: Option<Arc<dyn UdpTargetFactory>>,
        egress_status: EgressStatusConfig,
        status_provider: Option<Arc<dyn EgressStatusProvider>>,
        target_open_slots: Option<Arc<Semaphore>>,
        diagnostics: Option<SessionDiagnostics>,
    ) -> Result<Self, SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        F: EgressStreamFactory,
    {
        Self::start_records(
            ErasedAdmittedPath::from_egress(path),
            factory,
            udp_factory,
            egress_status,
            status_provider,
            target_open_slots,
            diagnostics,
            None,
        )
    }

    /// Start ownership of the first authorized TLS Path of a v2 Session.
    #[allow(clippy::too_many_arguments)]
    pub fn start_tls<F: EgressStreamFactory>(
        io: tokio_rustls::server::TlsStream<BoxedSessionStream>,
        admission: TlsPathAdmission,
        confirmation: Vec<u8>,
        tickets: Arc<crate::SessionTicketStore>,
        factory: F,
        udp_factory: Option<Arc<dyn UdpTargetFactory>>,
        status: EgressStatusConfig,
        provider: Option<Arc<dyn EgressStatusProvider>>,
        target_slots: Option<Arc<Semaphore>>,
        diagnostics: Option<SessionDiagnostics>,
    ) -> Result<Self, SessionRuntimeError> {
        let registration = SessionTicketRegistration::new(tickets.clone(), admission.session_id)?;
        Self::start_records(
            ErasedAdmittedPath::from_egress_tls(io, admission, None, confirmation, tickets),
            factory,
            udp_factory,
            status,
            provider,
            target_slots,
            diagnostics,
            Some(registration),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_records<F: EgressStreamFactory>(
        path: ErasedAdmittedPath,
        factory: F,
        udp_factory: Option<Arc<dyn UdpTargetFactory>>,
        egress_status: EgressStatusConfig,
        status_provider: Option<Arc<dyn EgressStatusProvider>>,
        target_open_slots: Option<Arc<Semaphore>>,
        diagnostics: Option<SessionDiagnostics>,
        ticket_registration: Option<SessionTicketRegistration>,
    ) -> Result<Self, SessionRuntimeError> {
        if egress_status.capacity_bps == 0
            || egress_status.max_inbound_target_connections == 0
            || egress_status.traffic_multiplier_basis_points == 0
        {
            return Err(SessionRuntimeError::InvalidRuntimeLimit);
        }
        let target_open_slots = target_open_slots.or_else(|| {
            Some(Arc::new(Semaphore::new(
                egress_status.max_inbound_target_connections,
            )))
        });
        let ErasedAdmittedPath {
            session_id,
            path_id,
            ready,
            capabilities,
            records,
            replication_budget_bytes_per_second: session_replication_budget_bytes,
            ..
        } = path;
        let initial = SessionSnapshot::initial(session_id, path_id);
        let (snapshot_tx, snapshots) = watch::channel(initial);
        let (commands, command_rx) = mpsc::channel(COMMAND_QUEUE_CAPACITY);
        let mut actor = SessionActor::new(
            records,
            SessionActorInit {
                diagnostics,
                role: ActorRole::Egress {
                    factory: Arc::new(factory),
                },
                udp_factory,
                session_id,
                path_id,
                ready,
                commands: Some(command_rx),
                snapshots: snapshot_tx,
                egress_status,
                status_provider,
                capabilities,
                session_replication_budget_bytes,
                target_open_slots,
            },
        )?;
        actor.ticket_registration = ticket_registration;
        actor.publish_snapshot(false);
        let attached_paths = actor.attached_paths.subscribe();
        let task = tokio::spawn(actor.run());
        Ok(Self {
            controller: EgressSessionController {
                attached_paths,
                commands,
                snapshots,
            },
            task: Some(task),
        })
    }

    #[must_use]
    pub fn controller(&self) -> EgressSessionController {
        self.controller.clone()
    }

    pub async fn wait(mut self) -> Result<SessionSnapshot, SessionRuntimeError> {
        let task = self.task.take().ok_or(SessionRuntimeError::PathClosed)?;
        task.await
            .map_err(|error| SessionRuntimeError::Task(error.to_string()))?
    }

    pub async fn shutdown(mut self) -> Result<SessionSnapshot, SessionRuntimeError> {
        shutdown_session(&self.controller.commands, self.task.as_mut()).await
    }
}

impl Drop for EgressSessionHandle {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

enum ActorRole {
    Ingress,
    Egress {
        factory: Arc<dyn EgressStreamFactory>,
    },
}

struct SessionActorInit {
    diagnostics: Option<SessionDiagnostics>,
    role: ActorRole,
    udp_factory: Option<Arc<dyn UdpTargetFactory>>,
    session_id: SessionId,
    path_id: PathId,
    ready: pathchord_core::PathReady,
    commands: Option<mpsc::Receiver<IngressCommand>>,
    snapshots: watch::Sender<SessionSnapshot>,
    egress_status: EgressStatusConfig,
    status_provider: Option<Arc<dyn EgressStatusProvider>>,
    capabilities: u64,
    session_replication_budget_bytes: u64,
    target_open_slots: Option<Arc<Semaphore>>,
}

enum IngressCommand {
    RequestTickets,
    JoinRetries(oneshot::Sender<Vec<Message>>),
    OpenTcp {
        target: TargetEndpoint,
        io: BoxedSessionStream,
        eligible_paths: Option<BTreeMap<PathId, u32>>,
        multipath_config: Option<MultipathConfig>,
        reply: oneshot::Sender<Result<(), OpenStreamError>>,
    },
    OpenUdp {
        target: TargetEndpoint,
        datagrams: mpsc::Sender<Vec<u8>>,
        eligible_paths: Option<BTreeMap<PathId, u32>>,
        multipath_config: Option<MultipathConfig>,
        reply: oneshot::Sender<Result<u64, OpenUdpError>>,
    },
    SendUdp {
        association_id: u64,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<(), OpenUdpError>>,
    },
    CloseUdp {
        association_id: u64,
        reply: oneshot::Sender<Result<(), OpenUdpError>>,
    },
    AddPath {
        path: Box<ErasedAdmittedPath>,
        observation: MultipathPathObservation,
        reply: oneshot::Sender<Result<(), SessionRuntimeError>>,
    },
    PathControl {
        path_id: PathId,
        close: bool,
        reply: oneshot::Sender<Result<(), SessionRuntimeError>>,
    },
    PathEconomics {
        path_id: PathId,
        status: PathEconomicStatus,
        reply: oneshot::Sender<Result<(), SessionRuntimeError>>,
    },
    PathObservation {
        path_id: PathId,
        observation: MultipathPathObservation,
        reply: oneshot::Sender<Result<(), SessionRuntimeError>>,
    },
    Shutdown,
}

/// Metadata for an authorized Path immediately after v2 admission.
#[derive(Clone, Debug)]
pub struct TlsPathAdmission {
    pub session_id: SessionId,
    pub path_id: PathId,
    pub ready: pathchord_core::PathReady,
    pub capabilities: u64,
    pub replication_budget_bytes_per_second: u64,
    pub limits: ProtocolLimits,
    /// First outbound frame number after the admission frames on this Path.
    pub next_frame_seq: u64,
}

struct ErasedAdmittedPath {
    attribution: Option<PathAttribution>,
    capabilities: u64,
    replication_budget_bytes_per_second: u64,
    session_id: SessionId,
    path_id: PathId,
    ready: pathchord_core::PathReady,
    records: PathRecords<BoxedSessionStream>,
}

impl ErasedAdmittedPath {
    fn from_tls(
        io: BoxedSessionStream,
        admission: TlsPathAdmission,
        attribution: Option<PathAttribution>,
        preface: Vec<u8>,
    ) -> Self {
        Self {
            attribution,
            capabilities: admission.capabilities,
            replication_budget_bytes_per_second: admission.replication_budget_bytes_per_second,
            session_id: admission.session_id,
            path_id: admission.path_id,
            ready: admission.ready,
            records: PathRecords::Tls {
                io,
                limits: admission.limits,
                next_frame_seq: admission.next_frame_seq,
                preface,
                ticket_refill: None,
            },
        }
    }

    fn from_egress_tls(
        io: tokio_rustls::server::TlsStream<BoxedSessionStream>,
        admission: TlsPathAdmission,
        attribution: Option<PathAttribution>,
        confirmation: Vec<u8>,
        tickets: Arc<crate::SessionTicketStore>,
    ) -> Self {
        let refill = Arc::new(crate::tls_records::TicketRefill::default());
        let io = crate::tls_records::TicketIssuer::new(
            io,
            admission.session_id,
            Arc::clone(&refill),
            tickets,
        );
        let mut path = Self::from_tls(Box::new(io), admission, attribution, confirmation);
        if let PathRecords::Tls { ticket_refill, .. } = &mut path.records {
            *ticket_refill = Some(refill);
        }
        path
    }

    fn from_ingress<S>(path: IngressAdmittedPath<S>) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let session_id = path.session_id();
        let path_id = path.path_id();
        let ready = path.limits().clone();
        let capabilities = path.negotiated_capabilities();
        let replication_budget_bytes_per_second = path.replication_budget_bytes_per_second();
        let records = path.into_transport();
        let limits = records.limits();
        let (io, noise) = records.into_parts();
        Self {
            attribution: None,
            capabilities,
            replication_budget_bytes_per_second,
            session_id,
            path_id,
            ready,
            records: PathRecords::Noise(NoiseRecordStream::new(Box::new(io), noise, limits)),
        }
    }

    fn from_egress<S>(path: EgressAdmittedPath<S>) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let session_id = path.session_id();
        let path_id = path.path_id();
        let ready = path.limits().clone();
        let capabilities = path.negotiated_capabilities();
        let replication_budget_bytes_per_second = path.replication_budget_bytes_per_second();
        let records = path.into_transport();
        let limits = records.limits();
        let (io, noise) = records.into_parts();
        Self {
            attribution: None,
            capabilities,
            replication_budget_bytes_per_second,
            session_id,
            path_id,
            ready,
            records: PathRecords::Noise(NoiseRecordStream::new(Box::new(io), noise, limits)),
        }
    }
}

async fn enqueue_path(
    commands: &mpsc::Sender<IngressCommand>,
    path: ErasedAdmittedPath,
    observation: MultipathPathObservation,
) -> Result<(), SessionRuntimeError> {
    let (reply, result) = oneshot::channel();
    commands
        .send(IngressCommand::AddPath {
            path: Box::new(path),
            observation,
            reply,
        })
        .await
        .map_err(|_| SessionRuntimeError::PathClosed)?;
    result.await.map_err(|_| SessionRuntimeError::PathClosed)?
}

struct PendingIngressOpen {
    traffic_class: Option<TrafficClassConfig>,
    demand_key: Option<DemandKey>,
    replication_budget: FlowReplicationBudget,
    io: BoxedSessionStream,
    eligible_paths: Option<BTreeMap<PathId, u32>>,
    reply: oneshot::Sender<Result<(), OpenStreamError>>,
}

struct PendingIngressUdp {
    traffic_class: Option<TrafficClassConfig>,
    demand_key: Option<DemandKey>,
    replication_budget: FlowReplicationBudget,
    datagrams: mpsc::Sender<Vec<u8>>,
    eligible_paths: Option<BTreeMap<PathId, u32>>,
    reply: oneshot::Sender<Result<u64, OpenUdpError>>,
}

struct IngressUdpAssociation {
    datagrams: mpsc::Sender<Vec<u8>>,
    eligible_paths: Option<BTreeMap<PathId, u32>>,
    demand_key: Option<DemandKey>,
    replication_budget: FlowReplicationBudget,
}

#[derive(Clone, Copy, Debug)]
struct FlowReplicationBudget {
    stream_bytes: u64,
    class_bytes: u64,
}

impl FlowReplicationBudget {
    fn unlimited(cap: u64) -> Self {
        Self {
            stream_bytes: cap,
            class_bytes: cap,
        }
    }

    fn from_config(config: &MultipathConfig, session_cap: u64) -> Self {
        let stream_bytes = config
            .default_stream_replication_budget_bytes
            .min(config.session_replication_budget_bytes)
            .min(session_cap);
        let class_bytes = config
            .traffic_class
            .as_ref()
            .map(|class| class.name.as_str())
            .or(Some("default"))
            .and_then(|class| config.class_replication_budget_bytes.get(class))
            .copied()
            .unwrap_or(stream_bytes)
            .min(stream_bytes);
        Self {
            stream_bytes,
            class_bytes,
        }
    }
}

#[derive(Clone)]
enum CachedOpenResult {
    Pending,
    Opened { metadata: Vec<u8> },
    Rejected { error: ErrorClass, reason: Vec<u8> },
}

struct CachedEgressOpen {
    traffic_class: Option<TrafficClassConfig>,
    request: StreamOpen,
    result: CachedOpenResult,
    eligible_paths: BTreeMap<PathId, u32>,
    unrestricted_paths: bool,
}

struct FactoryCompletion {
    stream_id: StreamId,
    request_id: RequestId,
    result: Result<BoxedSessionStream, EgressStreamOpenError>,
    elapsed_ms: u64,
}

enum StreamEvent {
    Data {
        stream_id: StreamId,
        data: Vec<u8>,
        permit: OwnedSemaphorePermit,
    },
    LocalFin {
        stream_id: StreamId,
    },
    IoFailed {
        stream_id: StreamId,
        operation: &'static str,
        kind: std::io::ErrorKind,
        reason: String,
    },
    Delivered {
        stream_id: StreamId,
        bytes: usize,
    },
    Finished {
        stream_id: StreamId,
    },
}

enum StreamIoCommand {
    Data {
        bytes: Vec<u8>,
        permits: Vec<OwnedSemaphorePermit>,
    },
    Fin,
    Reset,
}

struct OutboundChunk {
    offset: u64,
    data: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

struct RetainedChunk {
    data: Vec<u8>,
    queued_seq: Option<u64>,
    _permit: OwnedSemaphorePermit,
    last_path: PathId,
    last_sent_at: Instant,
    attempts: u32,
}

struct InboundPermit {
    end: u64,
    permit: OwnedSemaphorePermit,
}

struct ActiveStream {
    traffic_class: Option<TrafficClassConfig>,
    demand_key: Option<DemandKey>,
    replication_budget: FlowReplicationBudget,
    fin_sent: bool,
    io_finished: bool,
    commands: mpsc::Sender<StreamIoCommand>,
    task: JoinHandle<()>,
    receive: StreamReceiveBuffer,
    inbound_permits: Vec<InboundPermit>,
    next_send_offset: u64,
    emitted: Arc<Mutex<Vec<AckRange>>>,
    acknowledged: Vec<AckRange>,
    pending: VecDeque<OutboundChunk>,
    retained: BTreeMap<u64, RetainedChunk>,
    remote_receive_limit: u64,
    local_receive_limit: u64,
    local_fin: bool,
    remote_fin: bool,
    remote_fin_offset: Option<u64>,
    eligible_paths: Option<BTreeMap<PathId, u32>>,
}

#[derive(Clone, Copy)]
struct PendingHeartbeat {
    first_sent_at: Instant,
    last_sent_at: Instant,
    attempts: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SessionControlEntry {
    Control(SessionControl),
    Cancel(SessionControlCancel),
}

impl SessionControlEntry {
    fn sequence(&self) -> u64 {
        match self {
            Self::Control(value) => value.sequence,
            Self::Cancel(value) => value.sequence,
        }
    }

    fn message(&self) -> Message {
        match self {
            Self::Control(value) => Message::SessionControl(value.clone()),
            Self::Cancel(value) => Message::SessionControlCancel(value.clone()),
        }
    }
}

struct PendingSessionControl {
    emitted: Arc<Mutex<bool>>,
    retry_round: usize,
    message: SessionControlEntry,
    eligible_paths: Option<BTreeMap<PathId, u32>>,
    last_sent_at: Instant,
}

struct PathHealth {
    attribution: Option<PathAttribution>,
    write_progress: Arc<PathWriteProgress>,
    sender: ControlSender<PendingHeartbeat>,
    receiver: ControlReceiver,
    last_heartbeat_received: Instant,
    last_heartbeat_sent: Instant,
    last_status_received: Instant,
    last_status_sent: Instant,
    rtt_ms: u64,
    jitter_ms: u64,
    sent_controls: u64,
    retransmitted_controls: u64,
    bytes_since_observation: u64,
    upstream_bytes_since_observation: u64,
    downstream_bytes_since_observation: u64,
    last_observation_at: Instant,
    throughput_bps: u64,
    upstream_throughput_bps: u64,
    downstream_throughput_bps: u64,
    reordering_events: u64,
    data_events: u64,
    effective_capacity_bps: u64,
    upstream_effective_capacity_bps: Option<u64>,
    downstream_effective_capacity_bps: Option<u64>,
    congestion_window_bytes: Option<u64>,
    incremental_capacity_bps: Option<u64>,
    scheduling_overhead_bps: Option<u64>,
    exclusion_reason: Option<PathExclusionReason>,
    relationship_weight_basis_points: u16,
    drain_deadline: Option<Instant>,
}

impl PathHealth {
    fn new(now: Instant, write_progress: Arc<PathWriteProgress>) -> Result<Self, ReliabilityError> {
        Ok(Self {
            attribution: None,
            write_progress,
            sender: ControlSender::new(MAX_PENDING_CONTROL_MESSAGES)?,
            receiver: ControlReceiver::new(MAX_PENDING_CONTROL_MESSAGES)?,
            last_heartbeat_received: now,
            last_heartbeat_sent: now,
            last_status_received: now,
            // Publish one authenticated status report on the first health
            // tick so production Ingress can require fresh admission state
            // without delaying the initial Session indefinitely.
            last_status_sent: now.checked_sub(STATUS_REPORT_INTERVAL).unwrap_or(now),
            rtt_ms: 1,
            jitter_ms: 0,
            sent_controls: 0,
            retransmitted_controls: 0,
            bytes_since_observation: 0,
            upstream_bytes_since_observation: 0,
            downstream_bytes_since_observation: 0,
            last_observation_at: now,
            throughput_bps: 0,
            upstream_throughput_bps: 0,
            downstream_throughput_bps: 0,
            reordering_events: 0,
            data_events: 0,
            effective_capacity_bps: 1,
            upstream_effective_capacity_bps: None,
            downstream_effective_capacity_bps: None,
            congestion_window_bytes: None,
            incremental_capacity_bps: None,
            scheduling_overhead_bps: None,
            exclusion_reason: None,
            relationship_weight_basis_points: 10_000,
            drain_deadline: None,
        })
    }
}

struct ClosingPath {
    emitted: Arc<Mutex<bool>>,
    reply: oneshot::Sender<Result<(), SessionRuntimeError>>,
}

struct PendingUdpSend {
    datagram: UdpDatagram,
    reply: Option<oneshot::Sender<Result<(), OpenUdpError>>>,
    _permit: OwnedSemaphorePermit,
}

struct SessionTicketRegistration {
    store: Arc<crate::SessionTicketStore>,
    session_id: SessionId,
}

impl SessionTicketRegistration {
    fn new(
        store: Arc<crate::SessionTicketStore>,
        session_id: SessionId,
    ) -> Result<Self, SessionRuntimeError> {
        if !store.open_session(session_id) {
            return Err(SessionRuntimeError::InvalidRuntimeLimit);
        }
        Ok(Self { store, session_id })
    }
}

impl Drop for SessionTicketRegistration {
    fn drop(&mut self) {
        self.store.retire_session(self.session_id);
    }
}

struct SessionActor {
    ticket_registration: Option<SessionTicketRegistration>,
    admission_observer: Option<Box<dyn Fn() + Send + Sync>>,
    attached_paths: watch::Sender<BTreeSet<PathId>>,
    diagnostics: Option<SessionDiagnostics>,
    session_control_sender: ControlSender<PendingSessionControl>,
    next_session_control: u64,
    queued_session_controls: BTreeMap<u64, (BTreeSet<PathId>, SessionControlEntry)>,
    active_control_eligible: Option<Option<BTreeMap<PathId, u32>>>,
    local_close_sequence: Option<u64>,
    remote_closing: bool,
    capabilities: u64,
    traffic_queue: crate::traffic_queue::TrafficQueue,
    stream_observations: BTreeMap<StreamId, StreamSnapshot>,
    changed_streams: BTreeSet<StreamId>,
    paths_changed: bool,
    closed_streams: VecDeque<StreamId>,
    udp_classes: HashMap<u64, TrafficClassConfig>,
    pending_udp: HashMap<u64, VecDeque<PendingUdpSend>>,
    closing_udp: HashMap<u64, Vec<oneshot::Sender<Result<(), OpenUdpError>>>>,
    role: ActorRole,
    writer_budget: Arc<Semaphore>,
    writer_control_budget: Arc<Semaphore>,
    writer_available: Arc<tokio::sync::Notify>,
    writer_backpressured: bool,
    completed_stream_bytes: Arc<Mutex<BTreeMap<StreamId, u64>>>,
    udp_writes: HashMap<u64, Arc<()>>,
    udp_drained: Arc<tokio::sync::Notify>,
    path_event_tx: mpsc::Sender<PathEvent>,
    path_events: mpsc::Receiver<PathEvent>,
    path_io: HashMap<PathId, PathIo>,
    closing_paths: HashMap<PathId, ClosingPath>,
    multipath: MultipathSession,
    path_health: HashMap<PathId, PathHealth>,
    retired_path_states: BTreeMap<PathId, pathchord_core::PathLifecycleObservation>,
    retired_path_order: VecDeque<PathId>,
    next_status_report_seq: u64,
    status_provider: Arc<dyn EgressStatusProvider>,
    trust_failure: bool,
    target_path_count: u64,
    egress_aggregate_capacity_bps: u64,
    latest_egress_status: Option<(StatusReport, Instant)>,
    commands: Option<mpsc::Receiver<IngressCommand>>,
    stream_events: mpsc::Receiver<StreamEvent>,
    stream_event_tx: mpsc::Sender<StreamEvent>,
    factory_results: mpsc::Receiver<FactoryCompletion>,
    factory_result_tx: mpsc::Sender<FactoryCompletion>,
    opening_tasks: HashMap<StreamId, JoinHandle<()>>,
    target_open_slots: Option<Arc<Semaphore>>,
    streams: HashMap<StreamId, ActiveStream>,
    pending_ingress: HashMap<StreamId, PendingIngressOpen>,
    egress_requests: HashMap<RequestId, CachedEgressOpen>,
    egress_streams: HashMap<StreamId, RequestId>,
    pending_ingress_udp: HashMap<u64, PendingIngressUdp>,
    ingress_udp: HashMap<u64, IngressUdpAssociation>,
    udp_workers: HashMap<u64, UdpTargetWorker>,
    visible_udp_workers: usize,
    udp_events: mpsc::Receiver<UdpTargetEvent>,
    udp_event_tx: mpsc::Sender<UdpTargetEvent>,
    udp_target_queue_budget: Arc<Semaphore>,
    retired_udp_associations: BTreeSet<u64>,
    next_udp_association_id: u64,
    udp_send_sequences: HashMap<u64, u64>,
    udp_factory: Option<Arc<dyn UdpTargetFactory>>,
    uses_tls: bool,
    udp_limits: ProtocolLimits,
    session_id: SessionId,
    path_id: PathId,
    limits: ProtocolLimits,
    buffer_limit: usize,
    chunk_size: usize,
    next_stream_id: u64,
    send_budget: Arc<Semaphore>,
    inbound_budget: Arc<Semaphore>,
    remote_session_limit: u64,
    local_session_limit: u64,
    released_session_credit: bool,
    session_sent_total: u64,
    session_received_total: u64,
    bytes_sent: u64,
    bytes_received: u64,
    demand_bytes: BTreeMap<DemandKey, u64>,
    demand_last_bps: BTreeMap<DemandKey, u64>,
    demand_ewma_bps: BTreeMap<DemandKey, u64>,
    demand_window_started: Instant,
    snapshots: watch::Sender<SessionSnapshot>,
}

impl SessionActor {
    fn new<S>(
        records: impl Into<PathRecords<S>>,
        init: SessionActorInit,
    ) -> Result<Self, SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let SessionActorInit {
            diagnostics,
            role,
            udp_factory,
            session_id,
            path_id,
            ready,
            commands,
            snapshots,
            egress_status,
            status_provider,
            capabilities,
            session_replication_budget_bytes,
            target_open_slots,
        } = init;
        let buffer_limit = runtime_buffer_limit(&ready)?;
        let records = records.into();
        let uses_tls = matches!(&records, PathRecords::Tls { .. });
        let limits = records.limits();
        let chunk_limit = usize::try_from(ready.max_frame_payload)
            .map_err(|_| SessionRuntimeError::InvalidRuntimeLimit)?
            .min(limits.max_frame_payload());
        let udp_limits = ProtocolLimits::try_new(
            chunk_limit,
            limits.max_control_payload().min(chunk_limit),
            limits.max_target_name(),
            limits.max_stream_reordering(),
            limits.max_session_buffering(),
        )
        .map_err(|_| SessionRuntimeError::InvalidRuntimeLimit)?;
        let chunk_size = chunk_limit
            .saturating_sub(FRAME_OVERHEAD_RESERVE)
            .min(MAX_DATA_CHUNK)
            .min(buffer_limit);
        if chunk_size == 0 || buffer_limit > u32::MAX as usize {
            return Err(SessionRuntimeError::InvalidRuntimeLimit);
        }
        let (path_event_tx, path_events) = mpsc::channel(FRAME_QUEUE_CAPACITY);
        let primary = PathIo::start(
            path_id,
            records,
            buffer_limit,
            diagnostics.as_ref(),
            &path_event_tx,
        )?;
        let (stream_event_tx, stream_events) = mpsc::channel(STREAM_EVENT_QUEUE_CAPACITY);
        let (factory_result_tx, factory_results) = mpsc::channel(COMMAND_QUEUE_CAPACITY);
        let outgoing_budget = session_replication_budget_bytes;
        let mut multipath = MultipathSession::new(
            session_id,
            MultipathConfig {
                session_replication_budget_bytes: outgoing_budget,
                default_stream_replication_budget_bytes: outgoing_budget,
                retransmission_replication_enabled: outgoing_budget != 0,
                ..MultipathConfig::default()
            },
        )?;
        multipath.add_path(path_id, MultipathPathObservation::default())?;
        let (udp_event_tx, udp_events) = mpsc::channel(STREAM_EVENT_QUEUE_CAPACITY);
        let now = Instant::now();
        let path_health = HashMap::from([(
            path_id,
            PathHealth::new(now, Arc::clone(&primary.progress))?,
        )]);
        let status_provider: Arc<dyn EgressStatusProvider> =
            status_provider.unwrap_or_else(|| Arc::new(StaticEgressStatusProvider(egress_status)));
        Ok(Self {
            ticket_registration: None,
            admission_observer: None,
            diagnostics,
            session_control_sender: ControlSender::new(MAX_SESSION_CONTROL_MESSAGES)?,
            next_session_control: 0,
            queued_session_controls: BTreeMap::new(),
            active_control_eligible: None,
            local_close_sequence: None,
            remote_closing: false,
            capabilities,
            traffic_queue: Default::default(),
            stream_observations: BTreeMap::new(),
            changed_streams: BTreeSet::new(),
            paths_changed: true,
            closed_streams: VecDeque::new(),
            udp_classes: HashMap::new(),
            pending_udp: HashMap::new(),
            closing_udp: HashMap::new(),
            role,
            writer_budget: Arc::new(Semaphore::new(buffer_limit)),
            writer_control_budget: Arc::new(Semaphore::new(
                buffer_limit.max(limits.max_control_payload() + FRAME_OVERHEAD_RESERVE),
            )),
            writer_available: Arc::default(),
            writer_backpressured: false,
            completed_stream_bytes: Arc::default(),
            udp_writes: HashMap::new(),
            udp_drained: Arc::default(),
            path_event_tx,
            path_events,
            attached_paths: watch::Sender::new(BTreeSet::from([path_id])),
            path_io: HashMap::from([(path_id, primary)]),
            closing_paths: HashMap::new(),
            multipath,
            path_health,
            retired_path_states: BTreeMap::new(),
            retired_path_order: VecDeque::new(),
            next_status_report_seq: 0,
            status_provider,
            trust_failure: false,
            target_path_count: 1,
            egress_aggregate_capacity_bps: 0,
            latest_egress_status: None,
            commands,
            stream_events,
            stream_event_tx,
            factory_results,
            factory_result_tx,
            opening_tasks: HashMap::new(),
            target_open_slots,
            streams: HashMap::new(),
            pending_ingress: HashMap::new(),
            egress_requests: HashMap::new(),
            egress_streams: HashMap::new(),
            pending_ingress_udp: HashMap::new(),
            ingress_udp: HashMap::new(),
            udp_workers: HashMap::new(),
            visible_udp_workers: 0,
            udp_events,
            udp_event_tx,
            udp_target_queue_budget: Arc::new(Semaphore::new(buffer_limit)),
            retired_udp_associations: BTreeSet::new(),
            next_udp_association_id: 1,
            udp_send_sequences: HashMap::new(),
            udp_factory,
            uses_tls,
            udp_limits,
            session_id,
            path_id,
            limits,
            buffer_limit,
            chunk_size,
            next_stream_id: 1,
            send_budget: Arc::new(Semaphore::new(buffer_limit)),
            inbound_budget: Arc::new(Semaphore::new(buffer_limit)),
            remote_session_limit: buffer_limit as u64,
            local_session_limit: buffer_limit as u64,
            released_session_credit: false,
            session_sent_total: 0,
            session_received_total: 0,
            bytes_sent: 0,
            bytes_received: 0,
            demand_bytes: BTreeMap::new(),
            demand_last_bps: BTreeMap::new(),
            demand_ewma_bps: BTreeMap::new(),
            demand_window_started: Instant::now(),
            snapshots,
        })
    }
}

impl SessionActor {
    /// Validate one flow's immutable policy snapshot without mutating the
    /// Session-wide negotiated cap. A later flow must not inherit a stricter
    /// floor from an earlier low-budget flow.
    fn flow_replication_budget(
        &self,
        incoming: &MultipathConfig,
    ) -> Result<FlowReplicationBudget, MultipathError> {
        if incoming.max_paths == 0
            || (incoming.retransmission_replication_enabled
                && (incoming.session_replication_budget_bytes == 0
                    || incoming.default_stream_replication_budget_bytes == 0))
        {
            return Err(MultipathError::ZeroCapacity);
        }
        if incoming
            .class_replication_budget_bytes
            .values()
            .any(|budget| *budget > incoming.session_replication_budget_bytes)
        {
            return Err(MultipathError::InvalidReplicationBudget);
        }
        Ok(FlowReplicationBudget::from_config(
            incoming,
            self.multipath.session_replication_budget_bytes(),
        ))
    }

    async fn run(mut self) -> Result<SessionSnapshot, SessionRuntimeError> {
        self.publish_snapshot(false);
        let result = self.run_loop().await;
        self.ticket_registration.take();
        if matches!(result, Err(SessionRuntimeError::SessionTrustFailure)) {
            self.trust_failure = true;
        }
        self.terminate_paths().await;
        if let Some(diagnostics) = &self.diagnostics {
            let reason = match &result {
                Ok(()) => None,
                Err(SessionRuntimeError::SessionTrustFailure) => Some(DiagnosticReason::Protocol),
                Err(SessionRuntimeError::PathClosed | SessionRuntimeError::EgressHardFailure) => {
                    Some(DiagnosticReason::Unavailable)
                }
                Err(SessionRuntimeError::PathWriteTimeout { .. }) => {
                    Some(DiagnosticReason::Timeout)
                }
                Err(_) => Some(DiagnosticReason::Unknown),
            };
            diagnostics.history.record(
                DiagnosticIds {
                    egress_id: Some(diagnostics.egress_id.clone()),
                    session_id: Some(self.session_id),
                    path_id: None,
                    stream_id: None,
                    transit_proxy_id: None,
                    attribution: None,
                    attempt_id: None,
                },
                DiagnosticDetail::SessionTermination {
                    outcome: if reason.is_some() {
                        DiagnosticOutcome::Failure
                    } else {
                        DiagnosticOutcome::Success
                    },
                    reason,
                },
            );
        }
        self.cleanup().await;
        self.publish_snapshot(true);
        result.map(|()| self.snapshots.borrow().clone())
    }

    async fn run_loop(&mut self) -> Result<(), SessionRuntimeError> {
        let mut retransmission_tick = tokio::time::interval(MIN_RETRANSMISSION_TIMEOUT);
        retransmission_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        retransmission_tick.tick().await;
        // Drain a bounded FIFO batch before snapshotting and revisiting health
        // timers, so queued acknowledgements can suppress needless retries.
        let mut reader_events = Vec::with_capacity(MAX_READER_EVENTS_PER_TURN);
        loop {
            tokio::select! {
                _ = tokio::task::yield_now(), if !self.writer_backpressured && !self.is_closing() && self.business_ready() => {},
                () = self.writer_available.notified(), if self.writer_backpressured => self.writer_backpressured = false,
                () = self.udp_drained.notified(), if !self.closing_udp.is_empty() || !self.retired_udp_associations.is_empty() => {},
                command = receive_command(&mut self.commands) => {
                    match command {
                        Some(command) => {
                            match self.handle_command(command).await {
                                Ok(true) => return Ok(()),
                                Ok(false) => {},
                                Err(error) => self.handle_runtime_error(error, None).await?,
                            }
                        }
                        None => self.commands = None,
                    }
                }
                count = self.path_events.recv_many(&mut reader_events, MAX_READER_EVENTS_PER_TURN) => {
                    if count == 0 {
                        return Err(SessionRuntimeError::PathClosed);
                    }
                    for event in reader_events.drain(..) {
                        match event {
                            PathEvent::LocalCloseWritten { path_id } => {
                                if self.retire_path(path_id, false, PathTerminationReason::AdministrativeClose, None).await? {
                                    return Ok(());
                                }
                            }
                            PathEvent::WriteFailed { path_id, error } => {
                                if self.path_health.contains_key(&path_id) &&
                                    self.retire_write_failure(path_id, &error).await? {
                                    return Err(error);
                                }
                            }
                            PathEvent::Frame { path_id, frame } => {
                                // A reader can have queued frames before its Path
                                // was failed by a different event.
                                if !self.path_health.contains_key(&path_id) {
                                    continue;
                                }
                                match self.handle_frame(path_id, frame).await {
                                    Ok(true) => return Ok(()),
                                    Ok(false) => {},
                                    Err(error) => self.handle_runtime_error(error, Some(path_id)).await?,
                                }
                            }
                            PathEvent::Closed { path_id } => {
                                if self.remote_closing { return Ok(()); }
                                if self.retire_path(path_id, false, PathTerminationReason::PeerEof, None).await? {
                                    let retained = self.retained_outbound_bytes();
                                    return if retained == 0 {
                                        Err(SessionRuntimeError::PathClosed)
                                    } else {
                                        Err(SessionRuntimeError::UnacknowledgedData { bytes: retained })
                                    };
                                }
                            }
                            PathEvent::Failed { path_id, error } => {
                                if self.remote_closing { return Ok(()); }
                                let reason = if matches!(&error, SessionRuntimeError::Io(_)) { PathTerminationReason::ReadError } else { PathTerminationReason::ProtocolError };
                                if self.retire_path(path_id, false, reason, None).await? {
                                    return Err(error);
                                }
                            }
                        }
                    }
                }
                event = self.stream_events.recv() => {
                    if let Some(event) = event
                        && let Err(error) = self.handle_stream_event(event).await
                    {
                        self.handle_runtime_error(error, None).await?;
                    }
                }
                event = self.udp_events.recv() => {
                    if let Some(event) = event
                        && let Err(error) = self.handle_udp_target_event(event).await
                    {
                        self.handle_runtime_error(error, None).await?;
                    }
                }
                completion = self.factory_results.recv() => {
                    if let Some(completion) = completion
                        && let Err(error) = self.handle_factory_completion(completion).await
                    {
                        self.handle_runtime_error(error, None).await?;
                    }
                }
                _ = retransmission_tick.tick() => {
                    self.writer_backpressured = false;
                    if let Err(error) = self.retry_session_controls().await {
                        self.handle_runtime_error(error, None).await?;
                    }
                    if let Err(error) = self.handle_retransmission_timeouts().await {
                        self.handle_runtime_error(error, None).await?;
                    }
                    self.reap_abandoned_udp();
                    if self.handle_path_health().await? {
                        return Err(SessionRuntimeError::PathClosed);
                    }
                    self.multipath.advance_status_age(
                        MIN_RETRANSMISSION_TIMEOUT.as_millis() as u64,
                    );
                }
            }
            for _ in 0..STREAM_EVENT_QUEUE_CAPACITY {
                let Ok(event) = self.stream_events.try_recv() else {
                    break;
                };
                if let Err(error) = self.handle_stream_event(event).await {
                    self.handle_runtime_error(error, None).await?;
                }
            }
            if self.released_session_credit
                && let Some(id) = self.streams.keys().next().copied()
                && let Err(error) = self.send_window(id).await
            {
                self.handle_runtime_error(error, None).await?;
            }
            if let Err(error) = self.flush_business().await {
                self.handle_runtime_error(error, None).await?;
            }
            if let Err(error) = self.finish_pending_udp_closes().await {
                self.handle_runtime_error(error, None).await?;
            }
            self.retire_drained_udp();
            self.publish_snapshot(false);
        }
    }

    /// Attribute a failed write to the Path that actually failed. A business
    /// frame can be received on one Path while its ACK or response is sent on
    /// another; using the receiving Path here would incorrectly retire a
    /// healthy Path. Recoverable scheduling failures are kept at flow scope as
    /// long as another Path remains available.
    async fn handle_runtime_error(
        &mut self,
        error: SessionRuntimeError,
        received_path_id: Option<PathId>,
    ) -> Result<(), SessionRuntimeError> {
        if matches!(
            &error,
            SessionRuntimeError::SessionTrustFailure | SessionRuntimeError::EgressHardFailure
        ) {
            return Err(error);
        }
        let received_path_id = (!error.is_flow_recoverable())
            .then_some(received_path_id)
            .flatten();
        if let Some(path_id) = error.failed_path().or(received_path_id) {
            let closed = if error.failed_path().is_some() {
                self.retire_write_failure(path_id, &error).await?
            } else {
                self.retire_path(path_id, false, PathTerminationReason::ProtocolError, None)
                    .await?
            };
            if closed {
                return Err(error);
            }
            return Ok(());
        }
        if error.is_flow_recoverable() && self.multipath.ready_path_count() > 0 {
            self.cancel_unroutable_flows().await?;
            return Ok(());
        }
        Err(error)
    }

    async fn handle_command(
        &mut self,
        command: IngressCommand,
    ) -> Result<bool, SessionRuntimeError> {
        match command {
            IngressCommand::JoinRetries(reply) => {
                let _ = reply.send(self.join_retries());
                Ok(false)
            }
            IngressCommand::RequestTickets => {
                if self.uses_tls && !self.is_closing() {
                    self.send_message(Message::TicketRefill).await?;
                }
                Ok(false)
            }
            IngressCommand::Shutdown => {
                self.send_session_control(
                    Message::SessionClose(SessionClose {
                        error: ErrorClass::PathFailure,
                        reason: b"Ingress shutdown".to_vec(),
                    }),
                    None,
                )
                .await?;
                Ok(false)
            }
            IngressCommand::OpenTcp { reply, .. } if self.is_closing() => {
                let _ = reply.send(Err(OpenStreamError::SessionClosed));
                Ok(false)
            }
            IngressCommand::OpenUdp { reply, .. } if self.is_closing() => {
                let _ = reply.send(Err(OpenUdpError::SessionClosed));
                Ok(false)
            }
            IngressCommand::SendUdp { reply, .. } if self.is_closing() => {
                let _ = reply.send(Err(OpenUdpError::SessionClosed));
                Ok(false)
            }
            IngressCommand::OpenUdp {
                target,
                datagrams,
                eligible_paths: _requested_paths,
                multipath_config,
                reply,
            } => {
                if self.capabilities & CAPABILITY_UDP_SESSION == 0 {
                    let _ = reply.send(Err(OpenUdpError::Rejected {
                        error: ErrorClass::EgressFailure,
                        reason: b"UDP capability was not negotiated".to_vec(),
                    }));
                    return Ok(false);
                }
                let require_fresh_status = multipath_config
                    .as_ref()
                    .is_some_and(|config| config.require_fresh_status_report);
                let minimum = multipath_config
                    .as_ref()
                    .map_or(1, |config| config.minimum_usable_paths.max(1));
                if self
                    .multipath
                    .admissible_path_count(None, require_fresh_status)
                    < minimum
                {
                    let _ = reply.send(Err(OpenUdpError::ResourceLimit));
                    return Ok(false);
                }
                let traffic_class = multipath_config
                    .as_ref()
                    .and_then(|config| config.traffic_class.clone());
                let demand_key = multipath_config
                    .as_ref()
                    .and_then(|config| config.demand_key.clone());
                if traffic_class
                    .as_ref()
                    .is_some_and(|class| class.validate().is_err())
                {
                    let _ = reply.send(Err(OpenUdpError::Rejected {
                        error: ErrorClass::LocalPolicy,
                        reason: b"traffic class capability is unavailable or invalid".to_vec(),
                    }));
                    return Ok(false);
                }
                let replication_budget = match multipath_config
                    .as_ref()
                    .map(|config| self.flow_replication_budget(config))
                    .transpose()
                {
                    Ok(Some(budget)) => budget,
                    Ok(None) => FlowReplicationBudget {
                        stream_bytes: self.multipath.session_replication_budget_bytes(),
                        class_bytes: self.multipath.session_replication_budget_bytes(),
                    },
                    Err(error) => {
                        let _ = reply.send(Err(OpenUdpError::Rejected {
                            error: ErrorClass::LocalPolicy,
                            reason: error.to_string().into_bytes(),
                        }));
                        return Ok(false);
                    }
                };
                if !matches!(self.role, ActorRole::Ingress)
                    || self.pending_ingress_udp.len() + self.ingress_udp.len()
                        >= MAX_SESSION_STREAMS
                {
                    let _ = reply.send(Err(OpenUdpError::ResourceLimit));
                    return Ok(false);
                }
                let association_id = self.next_udp_association_id;
                if association_id > MAX_VARINT {
                    let _ = reply.send(Err(OpenUdpError::ResourceLimit));
                    return Ok(false);
                }
                self.next_udp_association_id = association_id
                    .checked_add(1)
                    .ok_or(SessionRuntimeError::FrameSequenceExhausted)?;
                let target_flags = target_flags(&target);
                if target_flags == 0 {
                    let _ = reply.send(Err(OpenUdpError::ResourceLimit));
                    return Ok(false);
                }
                let request = UdpOpen {
                    association_id,
                    target_flags,
                    target,
                };
                let open = Message::UdpOpen(request);
                self.pending_ingress_udp.insert(
                    association_id,
                    PendingIngressUdp {
                        traffic_class,
                        demand_key,
                        replication_budget,
                        datagrams,
                        eligible_paths: None,
                        reply,
                    },
                );
                self.send_session_control(open, None).await?;
                Ok(false)
            }
            IngressCommand::SendUdp {
                association_id,
                payload,
                reply,
            } => {
                if !self.ingress_udp.contains_key(&association_id)
                    || self.closing_udp.contains_key(&association_id)
                {
                    let _ = reply.send(Err(OpenUdpError::SessionClosed));
                    return Ok(false);
                }
                let sequence = self.udp_send_sequences.entry(association_id).or_insert(0);
                let datagram_seq = *sequence;
                if !udp_datagram_fits(
                    association_id,
                    datagram_seq,
                    payload.len(),
                    self.udp_limits.max_frame_payload(),
                ) {
                    let _ = reply.send(Err(OpenUdpError::ResourceLimit));
                    return Ok(false);
                }
                *sequence = sequence
                    .checked_add(1)
                    .ok_or(SessionRuntimeError::FrameSequenceExhausted)?;
                self.queue_udp(
                    UdpDatagram {
                        association_id,
                        datagram_seq,
                        payload,
                    },
                    Some(reply),
                );
                Ok(false)
            }
            IngressCommand::CloseUdp {
                association_id,
                reply,
            } => {
                if self.ingress_udp.contains_key(&association_id) {
                    self.closing_udp
                        .entry(association_id)
                        .or_default()
                        .push(reply);
                } else {
                    let _ = reply.send(Ok(()));
                }
                Ok(false)
            }
            IngressCommand::AddPath {
                path,
                observation,
                reply,
            } => {
                let result = self.add_erased_path(*path, observation);
                let _ = reply.send(result);
                Ok(false)
            }
            IngressCommand::PathControl {
                path_id,
                close,
                reply,
            } => {
                if close {
                    if self.closing_paths.contains_key(&path_id) {
                        let _ = reply.send(Err(SessionRuntimeError::PathClosed));
                        return Ok(false);
                    }
                    self.closing_paths.insert(
                        path_id,
                        ClosingPath {
                            emitted: Arc::default(),
                            reply,
                        },
                    );
                    if let Err(error) = self
                        .send_message_on(
                            path_id,
                            Message::PathClose(PathClose {
                                error: ErrorClass::PathFailure,
                                reason: b"Path closed by local runtime".to_vec(),
                            }),
                        )
                        .await
                    {
                        let closing = self.closing_paths.remove(&path_id).expect("closing Path");
                        let _ = closing.reply.send(Err(SessionRuntimeError::PathClosed));
                        if error.failed_path().is_none() && !error.is_flow_recoverable() {
                            return Err(error);
                        }
                        if error.failed_path().is_some()
                            && self.retire_write_failure(path_id, &error).await?
                        {
                            return Err(error);
                        }
                        return Ok(false);
                    }
                    self.multipath.drain_path(path_id)?;
                    self.paths_changed = true;
                    Ok(false)
                } else {
                    let drain = Message::PathDrain(PathDrain {
                        drain_reason: 0,
                        deadline_ms: 0,
                    });
                    let mut completion = Some(reply);
                    if let Err(error) = self.queue_path_write(
                        path_id,
                        drain,
                        WirePriority::Primary,
                        &mut None,
                        &mut completion,
                    ) {
                        let _ = completion
                            .expect("write not enqueued")
                            .send(Err(SessionRuntimeError::PathClosed));
                        if error.failed_path().is_some()
                            && self.retire_write_failure(path_id, &error).await?
                        {
                            return Err(error);
                        }
                        if !error.is_flow_recoverable() && error.failed_path().is_none() {
                            return Err(error);
                        }
                        return Ok(false);
                    }
                    self.multipath.drain_path(path_id)?;
                    self.paths_changed = true;
                    if let Some(health) = self.path_health.get_mut(&path_id) {
                        health.exclusion_reason = Some(PathExclusionReason::Draining);
                    }
                    Ok(false)
                }
            }
            IngressCommand::PathEconomics {
                path_id,
                status,
                reply,
            } => {
                self.paths_changed = true;
                let reason =
                    (!status.hard_available).then_some(PathExclusionReason::HardUnavailable);
                let result = self
                    .multipath
                    .update_economic_status(path_id, status)
                    .map_err(Into::into);
                if let Some(health) = self.path_health.get_mut(&path_id) {
                    health.exclusion_reason = reason;
                }
                if result.is_ok() && reason.is_some() {
                    let closed = self
                        .retire_path(
                            path_id,
                            false,
                            PathTerminationReason::AdministrativeClose,
                            None,
                        )
                        .await?;
                    let _ = reply.send(Ok(()));
                    return Ok(closed);
                }
                let _ = reply.send(result);
                Ok(false)
            }
            IngressCommand::PathObservation {
                path_id,
                observation,
                reply,
            } => {
                self.paths_changed = true;
                if let Some(health) = self.path_health.get_mut(&path_id) {
                    health.relationship_weight_basis_points = observation.weight_basis_points;
                    health.effective_capacity_bps = observation.effective_capacity_bps;
                    health.upstream_effective_capacity_bps =
                        observation.upstream_effective_capacity_bps;
                    health.downstream_effective_capacity_bps =
                        observation.downstream_effective_capacity_bps;
                    health.congestion_window_bytes = observation.congestion_window_bytes;
                    health.incremental_capacity_bps = observation.incremental_capacity_bps;
                    health.scheduling_overhead_bps = observation.scheduling_overhead_bps;
                }
                let result = self
                    .multipath
                    .update_observation(path_id, observation)
                    .map_err(Into::into);
                let _ = reply.send(result);
                Ok(false)
            }
            IngressCommand::OpenTcp {
                target,
                io,
                eligible_paths: _requested_paths,
                multipath_config,
                reply,
            } => {
                if self.capabilities & CAPABILITY_TCP_STREAM == 0 {
                    let _ = reply.send(Err(OpenStreamError::Rejected {
                        error: ErrorClass::EgressFailure,
                        reason: b"TCP capability was not negotiated".to_vec(),
                    }));
                    return Ok(false);
                }
                let require_fresh_status = multipath_config
                    .as_ref()
                    .is_some_and(|config| config.require_fresh_status_report);
                let minimum = multipath_config
                    .as_ref()
                    .map_or(1, |config| config.minimum_usable_paths.max(1));
                if self
                    .multipath
                    .admissible_path_count(None, require_fresh_status)
                    < minimum
                {
                    let _ = reply.send(Err(OpenStreamError::ResourceLimit));
                    return Ok(false);
                }
                let traffic_class = multipath_config
                    .as_ref()
                    .and_then(|config| config.traffic_class.clone());
                let demand_key = multipath_config
                    .as_ref()
                    .and_then(|config| config.demand_key.clone());
                if traffic_class
                    .as_ref()
                    .is_some_and(|class| class.validate().is_err())
                {
                    let _ = reply.send(Err(OpenStreamError::Rejected {
                        error: ErrorClass::LocalPolicy,
                        reason: b"traffic class capability is unavailable or invalid".to_vec(),
                    }));
                    return Ok(false);
                }
                let replication_budget = match multipath_config
                    .as_ref()
                    .map(|config| self.flow_replication_budget(config))
                    .transpose()
                {
                    Ok(Some(budget)) => budget,
                    Ok(None) => FlowReplicationBudget {
                        stream_bytes: self.multipath.session_replication_budget_bytes(),
                        class_bytes: self.multipath.session_replication_budget_bytes(),
                    },
                    Err(error) => {
                        let _ = reply.send(Err(OpenStreamError::Rejected {
                            error: ErrorClass::LocalPolicy,
                            reason: error.to_string().into_bytes(),
                        }));
                        return Ok(false);
                    }
                };
                if !matches!(self.role, ActorRole::Ingress)
                    || self.streams.len() + self.pending_ingress.len() >= MAX_SESSION_STREAMS
                {
                    let _ = reply.send(Err(OpenStreamError::ResourceLimit));
                    return Ok(false);
                }
                let stream_id = match StreamId::new(self.next_stream_id) {
                    Ok(value) => value,
                    Err(_) => {
                        let _ = reply.send(Err(OpenStreamError::ResourceLimit));
                        return Ok(false);
                    }
                };
                self.next_stream_id = self
                    .next_stream_id
                    .checked_add(1)
                    .ok_or(SessionRuntimeError::FrameSequenceExhausted)?;
                let mut random = [0_u8; 16];
                getrandom::fill(&mut random).map_err(|_| SessionRuntimeError::RequestIdRandom)?;
                let request_id = RequestId::from_be_bytes(random);
                self.observe_open(stream_id, target.clone(), traffic_class.clone());
                let request = StreamOpen {
                    stream_id,
                    request_id,
                    target,
                };
                let open = Message::StreamOpen(request);
                self.pending_ingress.insert(
                    stream_id,
                    PendingIngressOpen {
                        traffic_class,
                        demand_key,
                        replication_budget,
                        io,
                        eligible_paths: None,
                        reply,
                    },
                );
                self.send_session_control(open, None).await?;
                Ok(false)
            }
        }
    }

    fn add_erased_path(
        &mut self,
        path: ErasedAdmittedPath,
        observation: MultipathPathObservation,
    ) -> Result<(), SessionRuntimeError> {
        if path.capabilities != self.capabilities {
            return Err(SessionRuntimeError::InvalidRuntimeLimit);
        }
        if path.replication_budget_bytes_per_second
            != self.multipath.session_replication_budget_bytes()
        {
            return Err(SessionRuntimeError::InvalidRuntimeLimit);
        }
        if path.session_id != self.session_id {
            return Err(SessionRuntimeError::WrongSession);
        }
        if matches!(&path.records, PathRecords::Tls { .. }) != self.uses_tls
            || path.records.limits() != self.limits
            || path.ready.max_frame_payload < (self.chunk_size + FRAME_OVERHEAD_RESERVE) as u64
            || (self.capabilities & CAPABILITY_UDP_SESSION != 0
                && path.ready.max_frame_payload < self.udp_limits.max_frame_payload() as u64)
            || path.ready.max_session_buffering < self.buffer_limit as u64
        {
            return Err(SessionRuntimeError::InvalidRuntimeLimit);
        }
        self.paths_changed = true;
        self.multipath.add_path(path.path_id, observation.clone())?;
        let path_id = path.path_id;
        let io = PathIo::start(
            path_id,
            path.records,
            self.buffer_limit,
            self.diagnostics.as_ref(),
            &self.path_event_tx,
        )?;
        let mut health = PathHealth::new(Instant::now(), Arc::clone(&io.progress))?;
        self.path_io.insert(path_id, io);
        health.attribution = path.attribution;
        health.relationship_weight_basis_points = observation.weight_basis_points;
        health.effective_capacity_bps = observation.effective_capacity_bps;
        health.congestion_window_bytes = observation.congestion_window_bytes;
        health.incremental_capacity_bps = observation.incremental_capacity_bps;
        health.scheduling_overhead_bps = observation.scheduling_overhead_bps;
        self.path_health.insert(path_id, health);
        self.attached_paths.send_modify(|paths| {
            paths.insert(path_id);
        });
        for cached in self
            .egress_requests
            .values_mut()
            .filter(|cached| cached.unrestricted_paths)
        {
            cached.eligible_paths.entry(path_id).or_insert(100);
            if let Some(stream) = self.streams.get_mut(&cached.request.stream_id)
                && let Some(eligible) = stream.eligible_paths.as_mut()
            {
                eligible.entry(path_id).or_insert(100);
            }
        }
        Ok(())
    }

    const fn outbound_direction(&self) -> ScheduleDirection {
        match &self.role {
            ActorRole::Ingress => ScheduleDirection::Upstream,
            ActorRole::Egress { .. } => ScheduleDirection::Downstream,
        }
    }

    fn record_path_termination(
        &self,
        path_id: PathId,
        health: &PathHealth,
        closed: bool,
        reason: PathTerminationReason,
        write_elapsed_ms: Option<u64>,
    ) {
        let Some(diagnostics) = &self.diagnostics else {
            return;
        };
        let attribution = if path_id == self.path_id {
            diagnostics.attribution.clone()
        } else {
            health.attribution.clone()
        };
        diagnostics.history.record(
            DiagnosticIds {
                egress_id: Some(diagnostics.egress_id.clone()),
                session_id: Some(self.session_id),
                path_id: Some(path_id),
                stream_id: None,
                transit_proxy_id: attribution
                    .as_ref()
                    .and_then(|node| node.transit_proxy_id.clone()),
                attribution,
                attempt_id: None,
            },
            DiagnosticDetail::PathTermination {
                state: if closed {
                    pathchord_core::PathState::Closed
                } else {
                    pathchord_core::PathState::Failed
                },
                reason,
                write_elapsed_ms,
                heartbeat_age_ms: Some(health.last_heartbeat_received.elapsed().as_millis() as u64),
            },
        );
    }

    async fn retire_write_failure(
        &mut self,
        path_id: PathId,
        error: &SessionRuntimeError,
    ) -> Result<bool, SessionRuntimeError> {
        self.retire_path(
            path_id,
            false,
            error.write_termination_reason(),
            error.write_elapsed_ms(),
        )
        .await
    }

    async fn handle_path_failure(&mut self, path_id: PathId) -> Result<bool, SessionRuntimeError> {
        self.retire_path(path_id, false, PathTerminationReason::Unknown, None)
            .await
    }

    async fn retire_path(
        &mut self,
        path_id: PathId,
        drained: bool,
        reason: PathTerminationReason,
        write_elapsed_ms: Option<u64>,
    ) -> Result<bool, SessionRuntimeError> {
        if !self.path_health.contains_key(&path_id) {
            return Ok(self.multipath.state() == pathchord_core::SessionState::Closed);
        }
        self.paths_changed = true;
        let health = self.path_health.remove(&path_id).expect("live Path");
        let (mut reason, write_elapsed_ms) = health
            .write_progress
            .failure
            .get()
            .copied()
            .unwrap_or((reason, write_elapsed_ms));
        if let Some(closing) = self.closing_paths.remove(&path_id) {
            let written = matches!(
                reason,
                PathTerminationReason::AdministrativeClose | PathTerminationReason::PeerEof
            ) && *closing
                .emitted
                .lock()
                .map_err(|_| SessionRuntimeError::InvalidRuntimeLimit)?;
            if written {
                reason = PathTerminationReason::AdministrativeClose;
            }
            let _ = closing.reply.send(if written {
                Ok(())
            } else {
                Err(SessionRuntimeError::PathClosed)
            });
        }
        let outcome = if drained {
            self.multipath.mark_path_closed(path_id)?
        } else {
            self.multipath.mark_path_failed(path_id)?
        };
        if outcome.session_closed {
            self.ticket_registration.take();
        }
        self.record_path_termination(path_id, &health, drained, reason, write_elapsed_ms);
        if let Some(path) = self.path_io.remove(&path_id) {
            path.stop().await;
        }
        self.attached_paths.send_modify(|paths| {
            paths.remove(&path_id);
        });
        if let Some(path) = self.multipath.lifecycle().path_observations().get(&path_id) {
            self.retired_path_states.insert(path_id, *path);
        }
        self.retired_path_order.push_back(path_id);
        while self.retired_path_order.len() > 128 {
            if let Some(oldest) = self.retired_path_order.pop_front() {
                self.retired_path_states.remove(&oldest);
            }
        }
        if !outcome.session_closed {
            self.cancel_unroutable_flows().await?;
            let retained: Vec<_> = self
                .streams
                .iter()
                .flat_map(|(stream_id, stream)| {
                    stream.retained.iter().filter_map(|(offset, retained)| {
                        (retained.last_path == path_id).then_some((
                            *stream_id,
                            *offset,
                            stream.eligible_paths.clone(),
                        ))
                    })
                })
                .collect();
            let mut reset = Vec::new();
            for (stream_id, offset, eligible) in retained {
                let plan = self.multipath.plan_retransmit_range(
                    stream_id,
                    offset,
                    Some(path_id),
                    self.outbound_direction(),
                    eligible.as_ref(),
                );
                let Ok(plan) = plan else {
                    reset.push(stream_id);
                    continue;
                };
                if let Err(error) = self
                    .send_raw_message_on_priority(
                        plan.path_id,
                        Message::StreamData(plan.data.clone()),
                        WirePriority::Retransmission,
                    )
                    .await
                {
                    if !matches!(&error, SessionRuntimeError::WireBudgetExhausted) {
                        if let Some(failed_path_id) = error.failed_path()
                            && failed_path_id != path_id
                            && self.path_health.contains_key(&failed_path_id)
                        {
                            if Box::pin(self.retire_write_failure(failed_path_id, &error)).await? {
                                return Ok(true);
                            }
                            continue;
                        }
                        return Err(error);
                    }
                    if let Some(stream) = self.streams.get_mut(&stream_id)
                        && let Some(retained) = stream.retained.get_mut(&offset)
                    {
                        // This was a local budget refusal, not a wire
                        // attempt. Retry when capacity returns.
                        retained.last_sent_at = Instant::now();
                    }
                    continue;
                }
                self.multipath.record_retransmission(&plan)?;
                if let Some(stream) = self.streams.get_mut(&stream_id)
                    && let Some(retained) = stream.retained.get_mut(&offset)
                {
                    retained.last_path = plan.path_id;
                    retained.queued_seq = self
                        .path_io
                        .get(&plan.path_id)
                        .map(|io| io.next_frame_seq - 1);
                    retained.last_sent_at = Instant::now();
                    retained.attempts = plan.attempt;
                    self.changed_streams.insert(stream_id);
                    if let Some(snapshot) = self.stream_observations.get_mut(&stream_id) {
                        snapshot.retransmissions = snapshot.retransmissions.saturating_add(1);
                    }
                }
                self.send_additional_replica(stream_id, offset, plan.path_id, eligible.as_ref())
                    .await?;
            }
            reset.sort_unstable();
            reset.dedup();
            for stream_id in reset {
                self.reset_stream(
                    stream_id,
                    true,
                    b"no eligible Path remains for this Stream".to_vec(),
                )
                .await?;
            }
        }
        self.forget_unreferenced_terminal_paths()?;
        Ok(outcome.session_closed)
    }

    fn join_retries(&self) -> Vec<Message> {
        if !self.uses_tls || self.is_closing() || self.multipath.ready_path_count() == 0 {
            return Vec::new();
        }
        // ACK validation uses the original emission. A candidate owns no
        // outstanding work until it enters the ready pool.
        let mut retries = self
            .session_control_sender
            .pending()
            .filter(|(_, control)| {
                control.last_sent_at.elapsed() >= MIN_RETRANSMISSION_TIMEOUT
                    && control.emitted.lock().is_ok_and(|emitted| *emitted)
            })
            .take(3)
            .map(|(_, control)| control.message.message())
            .collect::<Vec<_>>();
        let data = self.streams.iter().find_map(|(stream_id, stream)| {
            let emitted = stream.emitted.lock().ok()?;
            stream.retained.iter().find_map(|(offset, retained)| {
                if retained.data.is_empty()
                    || retained.attempts >= MAX_RETRANSMISSION_ATTEMPTS
                    || retained.last_sent_at.elapsed() < MIN_RETRANSMISSION_TIMEOUT
                    || !Self::ack_range_is_emitted(
                        &emitted,
                        AckRange {
                            start: *offset,
                            end: *offset + retained.data.len() as u64 - 1,
                        },
                    )
                {
                    return None;
                }
                Some(Message::StreamData(StreamData {
                    stream_id: *stream_id,
                    offset: *offset,
                    flags: 0,
                    data: retained.data.clone(),
                }))
            })
        });
        retries.extend(data);
        retries
    }

    async fn handle_retransmission_timeouts(&mut self) -> Result<(), SessionRuntimeError> {
        let now = Instant::now();
        let mut due = Vec::new();
        let mut exhausted = Vec::new();
        let multiple_paths = self.path_io.len() > 1;
        for (stream_id, stream) in &mut self.streams {
            for (offset, retained) in &mut stream.retained {
                if let Some(seq) = retained.queued_seq
                    && let Some(io) = self.path_io.get(&retained.last_path)
                {
                    if io.progress.next_written_seq.load(AtomicOrdering::Acquire) > seq {
                        retained.queued_seq = None;
                    } else if !multiple_paths || retained.attempts != 0 {
                        // A queued retry cannot consume the peer's ACK timeout
                        // before its writer completes or fails.
                        retained.last_sent_at = now;
                        continue;
                    }
                }
                let timeout_ms = self.multipath.retransmission_timeout_ms(
                    retained.last_path,
                    MIN_RETRANSMISSION_TIMEOUT.as_millis() as u64,
                    MAX_RETRANSMISSION_TIMEOUT.as_millis() as u64,
                )?;
                if now.duration_since(retained.last_sent_at) >= Duration::from_millis(timeout_ms) {
                    if retained.attempts >= MAX_RETRANSMISSION_ATTEMPTS {
                        exhausted.push(*stream_id);
                    } else {
                        due.push((
                            *stream_id,
                            *offset,
                            retained.last_path,
                            stream.eligible_paths.clone(),
                        ));
                    }
                }
            }
        }
        exhausted.sort_unstable();
        exhausted.dedup();
        for stream_id in exhausted {
            self.reset_stream(
                stream_id,
                true,
                b"retransmission retry limit exceeded".to_vec(),
            )
            .await?;
        }
        for (stream_id, offset, last_path, eligible) in due {
            if !self.streams.contains_key(&stream_id) {
                continue;
            }
            let excluded = (self.multipath.ready_path_count() > 1).then_some(last_path);
            let plan = self
                .multipath
                .plan_retransmit_range(
                    stream_id,
                    offset,
                    excluded,
                    self.outbound_direction(),
                    eligible.as_ref(),
                )
                .or_else(|error| {
                    if error != MultipathError::NoSchedulablePath || excluded.is_none() {
                        return Err(error);
                    }
                    self.multipath.plan_retransmit_range(
                        stream_id,
                        offset,
                        None,
                        self.outbound_direction(),
                        eligible.as_ref(),
                    )
                })?;
            if let Some(diagnostics) = &self.diagnostics {
                diagnostics.history.log(DiagnosticLevel::Trace, "stream_retransmission", || serde_json::json!({
                    "session_id":self.session_id.to_string(),"stream_id":stream_id.to_string(),
                    "previous_path_id":last_path.to_string(),"path_id":plan.path_id.to_string(),
                    "offset":offset,"attempt":plan.attempt,"bytes":plan.data.data.len(),
                }));
            }
            if let Err(error) = self
                .send_raw_message_on_priority(
                    plan.path_id,
                    Message::StreamData(plan.data.clone()),
                    WirePriority::Retransmission,
                )
                .await
            {
                if matches!(&error, SessionRuntimeError::WireBudgetExhausted) {
                    if let Some(stream) = self.streams.get_mut(&stream_id)
                        && let Some(retained) = stream.retained.get_mut(&offset)
                    {
                        retained.last_sent_at = now;
                    }
                    continue;
                }
                if let Some(failed_path_id) = error.failed_path() {
                    if self.retire_write_failure(failed_path_id, &error).await? {
                        return Err(error);
                    }
                    continue;
                }
                return Err(error);
            }
            self.multipath.record_retransmission(&plan)?;
            if let Some(stream) = self.streams.get_mut(&stream_id)
                && let Some(retained) = stream.retained.get_mut(&offset)
            {
                retained.last_path = plan.path_id;
                retained.queued_seq = self
                    .path_io
                    .get(&plan.path_id)
                    .map(|io| io.next_frame_seq - 1);
                retained.last_sent_at = now;
                retained.attempts = plan.attempt;
                self.changed_streams.insert(stream_id);
                if let Some(snapshot) = self.stream_observations.get_mut(&stream_id) {
                    snapshot.retransmissions = snapshot.retransmissions.saturating_add(1);
                }
            }
            self.send_additional_replica(stream_id, offset, plan.path_id, eligible.as_ref())
                .await?;
        }
        self.forget_unreferenced_terminal_paths()?;
        Ok(())
    }

    /// Retain terminal Path metadata only while an unacknowledged range still
    /// needs its retransmission timeout. This keeps recovery bounded even if
    /// the range is later acknowledged or its Stream is reset.
    fn forget_unreferenced_terminal_paths(&mut self) -> Result<(), SessionRuntimeError> {
        let referenced: BTreeSet<_> = self
            .streams
            .values()
            .flat_map(|stream| stream.retained.values().map(|range| range.last_path))
            .collect();
        let terminal: Vec<_> = self
            .multipath
            .path_states()
            .into_iter()
            .filter_map(|(path_id, state)| {
                (matches!(
                    state,
                    pathchord_core::PathState::Failed | pathchord_core::PathState::Closed
                ) && !referenced.contains(&path_id))
                .then_some(path_id)
            })
            .collect();
        for path_id in terminal {
            self.multipath.forget_terminal_path(path_id)?;
        }
        Ok(())
    }

    async fn send_additional_replica(
        &mut self,
        stream_id: StreamId,
        offset: u64,
        primary_path: PathId,
        eligible: Option<&BTreeMap<PathId, u32>>,
    ) -> Result<(), SessionRuntimeError> {
        if !self.multipath.retransmission_replication_enabled() {
            return Ok(());
        }
        let direction = self.outbound_direction();
        let plan = match self.multipath.replicate_range(
            stream_id,
            offset,
            Some(primary_path),
            direction,
            eligible,
        ) {
            Ok(plan) => plan,
            Err(MultipathError::ReplicationBudgetExhausted | MultipathError::NoSchedulablePath) => {
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        // The ordinary retransmission was already sent. Failure of this optional
        // copy must not turn the Stream or Session into a failure.
        let _ = self
            .send_raw_message_on_priority(
                plan.path_id,
                Message::StreamData(plan.data),
                WirePriority::OptionalReplication,
            )
            .await;
        Ok(())
    }

    async fn handle_udp_message(&mut self, message: Message) -> Result<(), SessionRuntimeError> {
        if matches!(self.role, ActorRole::Egress { .. }) {
            return self.handle_egress_udp(message).await;
        }

        match message {
            Message::UdpOpenOk(response) => {
                if let Some(pending) = self.pending_ingress_udp.remove(&response.association_id) {
                    self.ingress_udp.insert(
                        response.association_id,
                        IngressUdpAssociation {
                            datagrams: pending.datagrams,
                            eligible_paths: pending.eligible_paths,
                            demand_key: pending.demand_key,
                            replication_budget: pending.replication_budget,
                        },
                    );
                    if let Some(profile) = pending.traffic_class {
                        self.udp_classes.insert(response.association_id, profile);
                    }
                    self.udp_send_sequences.insert(response.association_id, 0);
                    let _ = pending.reply.send(Ok(response.association_id));
                }
            }
            Message::UdpOpenErr(response) => {
                if let Some(pending) = self.pending_ingress_udp.remove(&response.association_id) {
                    let _ = pending.reply.send(Err(OpenUdpError::Rejected {
                        error: response.error,
                        reason: response.reason,
                    }));
                }
                self.clear_udp_metadata(response.association_id);
            }
            Message::UdpDatagram(datagram) => {
                if let Some(delivery) = self.ingress_udp.get(&datagram.association_id)
                    && delivery.datagrams.try_send(datagram.payload).is_err()
                {
                    let association_id = datagram.association_id;
                    self.clear_udp_metadata(association_id);
                    self.send_udp_message(
                        association_id,
                        Message::UdpClose(UdpClose {
                            association_id,
                            error: ErrorClass::PathFailure,
                            reason: b"Ingress UDP receive queue is full".to_vec(),
                        }),
                    )
                    .await?;
                }
            }
            Message::UdpClose(close) => {
                self.clear_udp_metadata(close.association_id);
            }
            _ => return Err(SessionRuntimeError::UnexpectedFrame(message.frame_type())),
        }
        Ok(())
    }

    async fn handle_egress_udp(&mut self, message: Message) -> Result<(), SessionRuntimeError> {
        match message {
            Message::UdpOpen(open) => {
                let id = open.association_id;
                let rejection = if self.capabilities & CAPABILITY_UDP_SESSION == 0 {
                    (
                        ErrorClass::EgressFailure,
                        "UDP capability was not negotiated",
                    )
                } else if let Some(worker) = self.udp_workers.get(&id) {
                    if worker.target == open.target && worker.drain_deadline.is_none() {
                        if let Some(target_visible_port) = worker.visible_port {
                            self.send_udp_message(
                                id,
                                Message::UdpOpenOk(pathchord_core::UdpOpenOk {
                                    association_id: id,
                                    target_visible_port,
                                }),
                            )
                            .await?;
                        }
                        return Ok(());
                    }
                    (
                        ErrorClass::EgressFailure,
                        "UDP Association target conflicts or is draining",
                    )
                } else if self.udp_workers.len() >= MAX_SESSION_STREAMS {
                    (
                        ErrorClass::ResourceLimit,
                        "UDP Association capacity is exhausted",
                    )
                } else if let Some(factory) = &self.udp_factory {
                    let runtime = UdpAssociationRuntime::new(
                        Arc::clone(factory),
                        self.udp_limits,
                        1,
                        self.buffer_limit,
                    )?;
                    self.udp_workers.insert(
                        id,
                        UdpTargetWorker::start(
                            open,
                            runtime,
                            self.udp_event_tx.clone(),
                            Arc::clone(&self.send_budget),
                            STREAM_COMMAND_QUEUE_CAPACITY,
                        ),
                    );
                    return Ok(());
                } else {
                    (
                        ErrorClass::EgressFailure,
                        "UDP is unavailable on this Egress",
                    )
                };
                self.send_udp_message(
                    id,
                    Message::UdpOpenErr(UdpOpenErr {
                        association_id: id,
                        error: rejection.0,
                        reason: rejection.1.as_bytes().to_vec(),
                    }),
                )
                .await
            }
            Message::UdpDatagram(datagram) => {
                if let Some(worker) = self.udp_workers.get(&datagram.association_id) {
                    worker.send(datagram, &self.udp_target_queue_budget);
                    return Ok(());
                }
                let association_id = datagram.association_id;
                self.send_udp_message(
                    association_id,
                    Message::UdpClose(UdpClose {
                        association_id,
                        error: ErrorClass::PathFailure,
                        reason: b"UDP Association is not open".to_vec(),
                    }),
                )
                .await
            }
            Message::UdpClose(close) => {
                if let Some(worker) = self.udp_workers.get_mut(&close.association_id) {
                    if worker.visible_port.is_some() {
                        worker.drain();
                    } else {
                        self.clear_udp_metadata(close.association_id);
                    }
                }
                Ok(())
            }
            _ => Err(SessionRuntimeError::UnexpectedFrame(message.frame_type())),
        }
    }

    async fn handle_udp_target_event(
        &mut self,
        event: UdpTargetEvent,
    ) -> Result<(), SessionRuntimeError> {
        let id = event.association_id;
        let Some(worker) = self.udp_workers.get_mut(&id) else {
            return Ok(());
        };
        if worker.task.id() != event.worker {
            return Ok(());
        }
        match event.outcome {
            UdpTargetOutcome::Response(message) => {
                if let Message::UdpOpenOk(opened) = &message {
                    if worker
                        .visible_port
                        .replace(opened.target_visible_port)
                        .is_none()
                    {
                        self.visible_udp_workers += 1;
                    }
                } else {
                    self.clear_udp_metadata(id);
                }
                self.send_udp_message(id, message).await
            }
            UdpTargetOutcome::Datagram(datagram, permit) => {
                let queue = self.pending_udp.entry(id).or_default();
                if queue.len() < STREAM_COMMAND_QUEUE_CAPACITY {
                    queue.push_back(PendingUdpSend {
                        datagram,
                        reply: None,
                        _permit: permit,
                    });
                }
                Ok(())
            }
            UdpTargetOutcome::Drained => {
                self.retired_udp_associations.insert(id);
                Ok(())
            }
        }
    }

    fn reap_abandoned_udp(&mut self) {
        // The receiver is owned by the open future and then by its handle.
        // This also observes cancellation when Drop cannot enqueue CloseUdp.
        for (id, pending) in &self.pending_ingress_udp {
            if pending.datagrams.is_closed() {
                self.closing_udp.entry(*id).or_default();
            }
        }
        for (id, active) in &self.ingress_udp {
            if active.datagrams.is_closed() {
                self.closing_udp.entry(*id).or_default();
            }
        }

        let now = Instant::now();
        let expired: Vec<_> = self
            .udp_workers
            .iter()
            .filter_map(|(id, worker)| {
                worker
                    .drain_deadline
                    .is_some_and(|deadline| now >= deadline)
                    .then_some(*id)
            })
            .collect();
        for id in expired {
            self.clear_udp_metadata(id)
        }
    }

    fn retire_drained_udp(&mut self) {
        let drained: Vec<_> = self
            .retired_udp_associations
            .iter()
            .copied()
            .filter(|id| {
                self.pending_udp.get(id).is_none_or(VecDeque::is_empty)
                    && self
                        .udp_writes
                        .get(id)
                        .is_none_or(|writes| Arc::strong_count(writes) == 1)
            })
            .collect();
        for id in drained {
            self.clear_udp_metadata(id)
        }
    }

    fn clear_udp_metadata(&mut self, association_id: u64) {
        self.pending_ingress_udp.remove(&association_id);
        if let Some(waiters) = self.closing_udp.remove(&association_id) {
            for waiter in waiters {
                let _ = waiter.send(Ok(()));
            }
        }
        self.ingress_udp.remove(&association_id);
        if self
            .udp_workers
            .remove(&association_id)
            .is_some_and(|worker| worker.visible_port.is_some())
        {
            self.visible_udp_workers -= 1;
        }
        self.udp_writes.remove(&association_id);
        self.retired_udp_associations.remove(&association_id);
        self.pending_udp.remove(&association_id);
        self.udp_classes.remove(&association_id);
        self.udp_send_sequences.remove(&association_id);
    }

    async fn finish_pending_udp_closes(&mut self) -> Result<(), SessionRuntimeError> {
        let ready: Vec<_> = self
            .closing_udp
            .keys()
            .copied()
            .filter(|id| {
                self.pending_udp.get(id).is_none_or(VecDeque::is_empty)
                    && self
                        .udp_writes
                        .get(id)
                        .is_none_or(|writes| Arc::strong_count(writes) == 1)
            })
            .collect();
        for id in ready {
            self.send_udp_message(
                id,
                Message::UdpClose(UdpClose {
                    association_id: id,
                    error: ErrorClass::PathFailure,
                    reason: b"UDP Association closed locally".to_vec(),
                }),
            )
            .await?;
            self.clear_udp_metadata(id);
        }
        Ok(())
    }

    async fn handle_path_health(&mut self) -> Result<bool, SessionRuntimeError> {
        let now = Instant::now();
        self.paths_changed = true;
        self.rotate_demand(now);
        let ingress = matches!(self.role, ActorRole::Ingress);
        let egress = !ingress;
        let mut outgoing = Vec::new();
        let mut degraded = Vec::new();
        let mut active = Vec::new();
        let mut failed = Vec::new();
        let mut expired_drains = Vec::new();
        let mut status_paths = Vec::new();

        for (path_id, health) in &mut self.path_health {
            if health
                .drain_deadline
                .is_some_and(|deadline| now >= deadline)
            {
                expired_drains.push(*path_id);
                continue;
            }
            let heartbeat_age = now.duration_since(health.last_heartbeat_received);
            let status_age = now.duration_since(health.last_status_received);
            if heartbeat_age >= PATH_FAILED_AFTER {
                failed.push((*path_id, PathTerminationReason::HeartbeatTimeout, None));
                continue;
            }
            if heartbeat_age >= PATH_DEGRADED_AFTER
                || (ingress && status_age >= PATH_DEGRADED_AFTER)
            {
                degraded.push(*path_id);
            } else {
                active.push(*path_id);
            }

            // Retransmitting an outstanding probe already provides liveness
            // traffic. Avoid creating additional probes while its ACK is late.
            if now.duration_since(health.last_heartbeat_sent) >= HEARTBEAT_INTERVAL
                && health.sender.pending_len() < MAX_PENDING_CONTROL_MESSAGES
                && !health
                    .sender
                    .pending()
                    .any(|(_, probe)| probe.attempts < MAX_RETRANSMISSION_ATTEMPTS)
            {
                let sequence = health.sender.enqueue(PendingHeartbeat {
                    first_sent_at: now,
                    last_sent_at: now,
                    attempts: 0,
                })?;
                health.last_heartbeat_sent = now;
                health.sent_controls = health.sent_controls.saturating_add(1);
                outgoing.push((
                    *path_id,
                    Message::Heartbeat(Heartbeat {
                        control_seq: sequence,
                    }),
                ));
            }
            for (sequence, pending) in health.sender.pending_mut() {
                if now.duration_since(pending.last_sent_at) < CONTROL_RETRANSMISSION_TIMEOUT {
                    continue;
                }
                if pending.attempts >= MAX_RETRANSMISSION_ATTEMPTS {
                    continue;
                }
                pending.attempts += 1;
                pending.last_sent_at = now;
                health.retransmitted_controls = health.retransmitted_controls.saturating_add(1);
                outgoing.push((
                    *path_id,
                    Message::Heartbeat(Heartbeat {
                        control_seq: sequence,
                    }),
                ));
            }
            if egress && now.duration_since(health.last_status_sent) >= STATUS_REPORT_INTERVAL {
                health.last_status_sent = now;
                status_paths.push(*path_id);
            }
        }

        for path_id in degraded {
            if self.multipath.is_draining(path_id) {
                continue;
            }
            self.multipath.degrade_path(path_id)?;
            if let Some(health) = self.path_health.get_mut(&path_id) {
                health.exclusion_reason = Some(
                    if now.duration_since(health.last_heartbeat_received) >= PATH_DEGRADED_AFTER {
                        PathExclusionReason::HeartbeatStale
                    } else {
                        PathExclusionReason::StatusStale
                    },
                );
            }
        }
        for path_id in active {
            if self.multipath.is_draining(path_id) {
                continue;
            }
            self.multipath.activate_path(path_id)?;
            if self.multipath.path_is_schedulable(path_id)
                && let Some(health) = self.path_health.get_mut(&path_id)
            {
                health.exclusion_reason = None;
            }
        }

        for (path_id, health) in &mut self.path_health {
            if let Some(path) = self.path_io.get(path_id) {
                let bytes = path.progress.written_bytes.swap(0, AtomicOrdering::Relaxed);
                health.bytes_since_observation =
                    health.bytes_since_observation.saturating_add(bytes);
                let directional = if ingress {
                    &mut health.upstream_bytes_since_observation
                } else {
                    &mut health.downstream_bytes_since_observation
                };
                *directional = directional.saturating_add(bytes);
            }
            let elapsed_ms = now
                .duration_since(health.last_observation_at)
                .as_millis()
                .max(1)
                .min(u128::from(u64::MAX)) as u64;
            health.throughput_bps = health
                .bytes_since_observation
                .saturating_mul(8)
                .saturating_mul(1_000)
                / elapsed_ms;
            health.bytes_since_observation = 0;
            health.upstream_throughput_bps = health
                .upstream_bytes_since_observation
                .saturating_mul(8)
                .saturating_mul(1_000)
                / elapsed_ms;
            health.downstream_throughput_bps = health
                .downstream_bytes_since_observation
                .saturating_mul(8)
                .saturating_mul(1_000)
                / elapsed_ms;
            health.upstream_bytes_since_observation = 0;
            health.downstream_bytes_since_observation = 0;
            health.last_observation_at = now;
            let loss_ppm = health
                .retransmitted_controls
                .saturating_mul(1_000_000)
                .checked_div(health.sent_controls.max(1))
                .unwrap_or(0)
                .min(1_000_000) as u32;
            self.multipath.update_observation(
                *path_id,
                MultipathPathObservation {
                    effective_capacity_bps: health.effective_capacity_bps,
                    upstream_effective_capacity_bps: health
                        .upstream_effective_capacity_bps
                        .or_else(|| {
                            (health.upstream_throughput_bps > 0)
                                .then_some(health.upstream_throughput_bps)
                        }),
                    downstream_effective_capacity_bps: health
                        .downstream_effective_capacity_bps
                        .or_else(|| {
                            (health.downstream_throughput_bps > 0)
                                .then_some(health.downstream_throughput_bps)
                        }),
                    weight_basis_points: health.relationship_weight_basis_points,
                    rtt_ms: health.rtt_ms.max(1),
                    jitter_ms: health.jitter_ms,
                    loss_basis_points: (loss_ppm / 100).min(10_000) as u16,
                    reordering_basis_points: (health.data_events > 0).then(|| {
                        (health.reordering_events.saturating_mul(10_000) / health.data_events)
                            .min(10_000) as u16
                    }),
                    congestion_window_bytes: health.congestion_window_bytes,
                    incremental_capacity_bps: health.incremental_capacity_bps,
                    scheduling_overhead_bps: health.scheduling_overhead_bps,
                },
            )?;
        }
        if !status_paths.is_empty() {
            // Status describes the whole Egress at this instant, across all Paths.
            let sample = self.status_provider.sample();
            let adjusted_capacity = sample
                .effective_capacity_bps
                .saturating_mul(u64::from(sample.traffic_multiplier_basis_points))
                / 10_000;
            let quota_adjusted_capacity = if sample.quota_remaining == Some(0) {
                adjusted_capacity.saturating_mul(1_000) / 10_000
            } else {
                adjusted_capacity
            };
            for path_id in status_paths {
                let report_seqno = self.next_status_report_seq;
                self.next_status_report_seq = self
                    .next_status_report_seq
                    .checked_add(1)
                    .ok_or(SessionRuntimeError::FrameSequenceExhausted)?;
                outgoing.push((
                    path_id,
                    Message::StatusReport(StatusReport {
                        connected: sample.connected,
                        service_state: sample.service_state,
                        admission_allowed: sample.admission_allowed,
                        admission_reason: sample.admission_reason,
                        load_basis_points: sample.load_basis_points,
                        connection_utilization_basis_points: sample
                            .connection_utilization_basis_points,
                        bandwidth_utilization_basis_points: sample
                            .bandwidth_utilization_basis_points,
                        active_sessions: sample.active_sessions,
                        active_streams: sample.active_streams,
                        active_target_connections: sample.active_target_connections,
                        configured_capacity_bps: sample.configured_capacity_bps,
                        effective_capacity_bps: if matches!(
                            sample.capacity_state,
                            CapacityState::Unknown | CapacityState::Stale
                        ) {
                            0
                        } else {
                            quota_adjusted_capacity
                        },
                        current_wire_rate_bps: sample.current_wire_rate_bps,
                        replication_allowance_bps: sample.replication_allowance_bps,
                        capacity_state: sample.capacity_state,
                        report_seqno,
                        sample_age_ms: 0,
                        expires_after_ms: PATH_FAILED_AFTER.as_millis() as u64,
                    }),
                ));
            }
        }
        for (path_id, message) in outgoing {
            if let Err(error) = self.send_message_on(path_id, message).await {
                if matches!(error, SessionRuntimeError::WireBudgetExhausted) {
                    continue;
                }
                failed.push((
                    path_id,
                    error.write_termination_reason(),
                    error.write_elapsed_ms(),
                ));
            }
        }
        failed.sort_by_key(|(path_id, _, _)| *path_id);
        failed.dedup_by_key(|(path_id, _, _)| *path_id);
        for path_id in expired_drains {
            if self
                .retire_path(path_id, true, PathTerminationReason::Drained, None)
                .await?
            {
                return Ok(true);
            }
        }
        for (path_id, reason, write_elapsed_ms) in failed {
            if self
                .retire_path(path_id, false, reason, write_elapsed_ms)
                .await?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn handle_heartbeat(
        &mut self,
        path_id: PathId,
        heartbeat: Heartbeat,
    ) -> Result<(), SessionRuntimeError> {
        let Some(health) = self.path_health.get_mut(&path_id) else {
            return Ok(());
        };
        let _new = health.receiver.apply(heartbeat.control_seq)?;
        self.paths_changed = true;
        health.last_heartbeat_received = Instant::now();
        self.multipath.activate_path(path_id)?;
        if let Some(highest_contiguous) = health.receiver.highest_contiguous() {
            let ranges = health.receiver.selective_ranges();
            self.send_message_on(
                path_id,
                Message::ControlAck(ControlAck {
                    highest_contiguous,
                    ranges,
                }),
            )
            .await?;
        }
        Ok(())
    }

    fn handle_control_ack(&mut self, path_id: PathId, ack: ControlAck) {
        self.paths_changed = true;
        if let Some(health) = self.path_health.get_mut(&path_id) {
            let now = Instant::now();
            let samples: Vec<_> = health
                .sender
                .pending()
                .filter(|(sequence, _)| {
                    *sequence <= ack.highest_contiguous
                        || ack.ranges.iter().any(|range| range.contains(*sequence))
                })
                .map(|(_, pending)| {
                    now.duration_since(pending.first_sent_at)
                        .as_millis()
                        .max(1)
                        .min(u128::from(u64::MAX)) as u64
                })
                .collect();
            for sample in samples {
                let previous = health.rtt_ms;
                health.rtt_ms = previous.saturating_mul(7).saturating_add(sample) / 8;
                let deviation = previous.abs_diff(sample);
                health.jitter_ms = health.jitter_ms.saturating_mul(3).saturating_add(deviation) / 4;
            }
            health
                .sender
                .acknowledge(ack.highest_contiguous, &ack.ranges);
        }
    }

    fn trace_frame(
        &self,
        path_id: PathId,
        direction: &'static str,
        message: &Message,
        size: usize,
        seq: Option<u64>,
        priority: Option<WirePriority>,
    ) {
        if let Some(diagnostics) = &self.diagnostics {
            diagnostics.history.log(DiagnosticLevel::Trace, "frame", || {
                let detail = match message {
                    Message::StreamData(v) => serde_json::json!({"stream_id":v.stream_id.to_string(),"offset":v.offset,"bytes":v.data.len(),"flags":v.flags}),
                    Message::StreamWindow(v) => serde_json::json!({"stream_id":v.stream_id.to_string(),"stream_limit":v.stream_limit,"session_limit":v.session_limit}),
                    Message::StreamAck(v) => serde_json::json!({"stream_id":v.stream_id.to_string(),"ranges":v.ranges.iter().map(|r| [r.start,r.end]).collect::<Vec<_>>()}),
                    Message::SessionControl(v) => {
                        let flow = session_control_flow(v, self.limits).ok().flatten();
                        let (stream_id, association_id) = match flow {
                            Some(SessionControlFlow::Stream(id)) => (Some(id.to_string()), None),
                            Some(SessionControlFlow::Udp(id)) => (None, Some(id)),
                            None => (None, None),
                        };
                        serde_json::json!({"sequence":v.sequence,"depends_on":v.depends_on,
                            "inner_frame_type":v.frame_type as u64,"stream_id":stream_id,"association_id":association_id})
                    }
                    Message::SessionControlAck(v) | Message::ControlAck(v) => serde_json::json!({"highest_contiguous":v.highest_contiguous,"ranges":v.ranges.iter().map(|r| [r.start,r.end]).collect::<Vec<_>>()}),
                    Message::StreamOpen(v) => serde_json::json!({"stream_id":v.stream_id.to_string(),"request_id":v.request_id.to_string(),"target_port":v.target.port}),
                    Message::StreamOpenOk(v) => serde_json::json!({"stream_id":v.stream_id.to_string()}),
                    Message::StreamOpenErr(v) => serde_json::json!({"stream_id":v.stream_id.to_string(),"error_class":v.error.code()}),
                    Message::StreamFin(v) => serde_json::json!({"stream_id":v.stream_id.to_string(),"flags":v.flags}),
                    Message::StreamRst(v) => serde_json::json!({"stream_id":v.stream_id.to_string(),"error_class":v.error.code()}),
                    Message::StatusReport(v) => serde_json::json!({"report_sequence":v.report_seqno,"age_ms":v.sample_age_ms,
                        "expires_after_ms":v.expires_after_ms,"admission_allowed":v.admission_allowed,
                        "admission_reason":format!("{:?}",v.admission_reason),"wire_bps":v.current_wire_rate_bps,
                        "capacity_bps":v.effective_capacity_bps,"active_streams":v.active_streams}),
                    Message::PathDrain(v) => serde_json::json!({"drain_reason":v.drain_reason,"deadline_ms":v.deadline_ms}),
                    Message::PathClose(v) => serde_json::json!({"error_class":v.error.code()}),
                    Message::SessionClose(v) => serde_json::json!({"error_class":v.error.code()}),
                    Message::UdpOpen(v) => serde_json::json!({"association_id":v.association_id,"target_port":v.target.port}),
                    Message::UdpOpenOk(v) => serde_json::json!({"association_id":v.association_id,"target_port":v.target_visible_port}),
                    Message::UdpOpenErr(v) => serde_json::json!({"association_id":v.association_id,"error_class":v.error.code()}),
                    Message::UdpClose(v) => serde_json::json!({"association_id":v.association_id,"error_class":v.error.code()}),
                    Message::Heartbeat(v) => serde_json::json!({"control_sequence":v.control_seq}),
                    Message::UdpDatagram(v) => serde_json::json!({"association_id":v.association_id,"datagram_sequence":v.datagram_seq,"bytes":v.payload.len()}),
                    _ => serde_json::Value::Null,
                };
                let attribution = if path_id == self.path_id { diagnostics.attribution.as_ref() } else { self.path_health.get(&path_id).and_then(|health| health.attribution.as_ref()) };
                serde_json::json!({"session_id":self.session_id.to_string(),"path_id":path_id.to_string(),
                    "egress_id":diagnostics.egress_id,"transit":attribution.map(PathAttribution::fields),
                    "direction":direction,"frame_type":message.frame_type() as u64,
                    "frame_sequence":seq,"priority":priority.map(|p| format!("{p:?}")),"payload_bytes":size,"detail":detail})
            });
        }
    }

    async fn handle_frame(
        &mut self,
        path_id: PathId,
        frame: PathFrame,
    ) -> Result<bool, SessionRuntimeError> {
        if frame.header().session_id() != self.session_id || frame.header().path_id() != path_id {
            return Err(SessionRuntimeError::WrongPathIdentity);
        }
        let message = Message::decode(frame.header().frame_type(), frame.payload(), self.limits)?;
        self.trace_frame(
            path_id,
            "receive",
            &message,
            frame.payload().len(),
            Some(frame.header().frame_seq()),
            None,
        );
        match message {
            Message::TicketRefill => {
                let Some(refill) = self
                    .path_io
                    .get(&path_id)
                    .and_then(|io| io.ticket_refill.as_ref())
                else {
                    return Err(SessionRuntimeError::UnexpectedFrame(
                        FrameType::TicketRefill,
                    ));
                };
                refill.request();
                Ok(false)
            }
            Message::SessionControl(control) => self.handle_session_control(path_id, control).await,
            Message::SessionControlCancel(cancel) => {
                self.queue_session_control(path_id, SessionControlEntry::Cancel(cancel))
                    .await
            }
            Message::SessionControlAck(ack) => {
                if ack.highest_contiguous >= self.session_control_sender.next_sequence()
                    || ack
                        .ranges
                        .iter()
                        .any(|range| range.end >= self.session_control_sender.next_sequence())
                {
                    return Err(SessionRuntimeError::InvalidRuntimeLimit);
                }
                for (sequence, control) in self.session_control_sender.pending() {
                    if (sequence <= ack.highest_contiguous
                        || ack.ranges.iter().any(|range| range.contains(sequence)))
                        && !*control
                            .emitted
                            .lock()
                            .map_err(|_| SessionRuntimeError::InvalidRuntimeLimit)?
                    {
                        return Err(SessionRuntimeError::InvalidRuntimeLimit);
                    }
                }
                self.session_control_sender
                    .acknowledge(ack.highest_contiguous, &ack.ranges);
                Ok(self.local_close_sequence.is_some_and(|sequence| {
                    !self
                        .session_control_sender
                        .pending()
                        .any(|(pending, _)| pending == sequence)
                }))
            }
            other if other.frame_type().is_session_control() => {
                Err(SessionRuntimeError::UnexpectedFrame(other.frame_type()))
            }
            other => self.handle_message(path_id, other).await,
        }
    }

    async fn handle_session_control(
        &mut self,
        path_id: PathId,
        control: SessionControl,
    ) -> Result<bool, SessionRuntimeError> {
        let flow_open = matches!(
            control.frame_type,
            FrameType::StreamOpen | FrameType::UdpOpen
        );
        if !control.eligible_paths.is_empty() && !flow_open {
            return Err(SessionRuntimeError::InvalidRuntimeLimit);
        }
        self.queue_session_control(path_id, SessionControlEntry::Control(control))
            .await
    }

    async fn queue_session_control(
        &mut self,
        path_id: PathId,
        entry: SessionControlEntry,
    ) -> Result<bool, SessionRuntimeError> {
        let sequence = entry.sequence();
        if sequence < self.next_session_control {
            match entry {
                SessionControlEntry::Control(control) => {
                    let flow_open = matches!(
                        control.frame_type,
                        FrameType::StreamOpen | FrameType::UdpOpen
                    );
                    if matches!(self.role, ActorRole::Egress { .. })
                        && flow_open
                        && !control.eligible_paths.is_empty()
                    {
                        let inner =
                            Message::decode(control.frame_type, &control.payload, self.limits)?;
                        self.reject_retired_open(path_id, inner).await?;
                    } else {
                        self.note_duplicate_open_path(path_id, &control)?;
                    }
                }
                SessionControlEntry::Cancel(cancel) => self.cancel_flow_local(cancel.flow).await?,
            }
            self.ack_session_controls(path_id).await?;
            return Ok(false);
        }
        if self.remote_closing {
            return Err(SessionRuntimeError::UnexpectedFrame(
                FrameType::SessionControl,
            ));
        }
        if sequence.saturating_sub(self.next_session_control) >= MAX_SESSION_CONTROL_MESSAGES as u64
        {
            return Err(SessionRuntimeError::InvalidRuntimeLimit);
        }
        if let Some((paths, prior)) = self.queued_session_controls.get_mut(&sequence) {
            match (&*prior, &entry) {
                (SessionControlEntry::Control(a), SessionControlEntry::Control(b)) if a == b => {}
                (SessionControlEntry::Cancel(a), SessionControlEntry::Cancel(b)) if a == b => {}
                (SessionControlEntry::Control(a), SessionControlEntry::Cancel(b))
                    if session_control_flow(a, self.limits)? == Some(b.flow) =>
                {
                    *prior = entry
                }
                (SessionControlEntry::Cancel(a), SessionControlEntry::Control(b))
                    if session_control_flow(b, self.limits)? == Some(a.flow) => {}
                _ => return Err(SessionRuntimeError::InvalidRuntimeLimit),
            }
            paths.insert(path_id);
        } else {
            self.queued_session_controls
                .insert(sequence, (BTreeSet::from([path_id]), entry));
        }
        while let Some((paths, entry)) = self
            .queued_session_controls
            .remove(&self.next_session_control)
        {
            let path = *paths.first().expect("a received control has a Path");
            let close = match entry {
                SessionControlEntry::Cancel(cancel) => {
                    self.cancel_flow_local(cancel.flow).await?;
                    false
                }
                SessionControlEntry::Control(control) => {
                    let inner = Message::decode(control.frame_type, &control.payload, self.limits)?;
                    self.trace_frame(
                        path,
                        "apply_control",
                        &inner,
                        control.payload.len(),
                        None,
                        None,
                    );
                    let flow_open = matches!(
                        control.frame_type,
                        FrameType::StreamOpen | FrameType::UdpOpen
                    );
                    let close = if matches!(self.role, ActorRole::Egress { .. })
                        && flow_open
                        && !control.eligible_paths.is_empty()
                    {
                        self.reject_retired_open(path, inner).await?;
                        false
                    } else {
                        let result = self.handle_message(path, inner).await;
                        self.active_control_eligible = None;
                        let close = result?;
                        self.configure_open_paths(&control)?;
                        close
                    };
                    for duplicate_path in paths.into_iter().skip(1) {
                        self.note_duplicate_open_path(duplicate_path, &control)?;
                    }
                    close
                }
            };
            self.next_session_control = self
                .next_session_control
                .checked_add(1)
                .ok_or(SessionRuntimeError::FrameSequenceExhausted)?;
            if close {
                self.remote_closing = true;
                break;
            }
        }
        self.ack_session_controls(path_id).await?;
        Ok(false)
    }

    async fn reject_retired_open(
        &mut self,
        _received_path_id: PathId,
        message: Message,
    ) -> Result<(), SessionRuntimeError> {
        match message {
            Message::StreamOpen(request) => {
                self.send_open_error(
                    request.stream_id,
                    ErrorClass::LocalPolicy,
                    b"per-flow eligible Path lists are retired; use the Session Path pool".to_vec(),
                )
                .await
            }
            Message::UdpOpen(request) => {
                self.send_udp_message(
                    request.association_id,
                    Message::UdpOpenErr(UdpOpenErr {
                        association_id: request.association_id,
                        error: ErrorClass::LocalPolicy,
                        reason:
                            b"per-flow eligible Path lists are retired; use the Session Path pool"
                                .to_vec(),
                    }),
                )
                .await
            }
            _ => Err(SessionRuntimeError::InvalidRuntimeLimit),
        }
    }

    fn configure_open_paths(
        &mut self,
        control: &SessionControl,
    ) -> Result<(), SessionRuntimeError> {
        if !matches!(self.role, ActorRole::Egress { .. }) {
            return Ok(());
        }
        let message = Message::decode(control.frame_type, &control.payload, self.limits)?;
        let unrestricted = control.eligible_paths.is_empty();
        let paths = if unrestricted {
            self.multipath.ready_path_ids()
        } else {
            control.eligible_paths.clone()
        };
        match message {
            Message::StreamOpen(open) => {
                if let Some(cached) = self.egress_requests.get_mut(&open.request_id) {
                    cached.unrestricted_paths = unrestricted;
                }
            }
            _ => return Ok(()),
        }
        for path in paths {
            self.note_duplicate_open_path(path, control)?;
        }
        Ok(())
    }

    fn note_duplicate_open_path(
        &mut self,
        path_id: PathId,
        control: &SessionControl,
    ) -> Result<(), SessionRuntimeError> {
        let message = Message::decode(control.frame_type, &control.payload, self.limits)?;
        let request = match &message {
            Message::StreamOpen(open) => Some((open, None)),
            _ => None,
        };
        if let Some((open, class)) = request
            && let Some(cached) = self.egress_requests.get_mut(&open.request_id)
            && cached.request == *open
            && cached.traffic_class.as_ref() == class
        {
            cached.eligible_paths.entry(path_id).or_insert(100);
            if let Some(stream) = self.streams.get_mut(&open.stream_id)
                && let Some(eligible) = stream.eligible_paths.as_mut()
            {
                eligible.entry(path_id).or_insert(100);
            }
        }
        Ok(())
    }

    async fn ack_session_controls(&mut self, path_id: PathId) -> Result<(), SessionRuntimeError> {
        if let Some(highest_contiguous) = self.next_session_control.checked_sub(1) {
            // A Path may fail after delivering the control record. A failed
            // ACK must not kill the Session: the sender will retry on an
            // eligible surviving Path and receive an ACK there.
            let _ = self
                .send_raw_message_on(
                    path_id,
                    Message::SessionControlAck(ControlAck {
                        highest_contiguous,
                        ranges: Vec::new(),
                    }),
                )
                .await;
        }
        Ok(())
    }

    async fn handle_message(
        &mut self,
        path_id: PathId,
        message: Message,
    ) -> Result<bool, SessionRuntimeError> {
        match message {
            Message::StreamOpen(request) => self.handle_egress_open(path_id, request, None).await?,
            Message::StreamOpenOk(response) => self.handle_ingress_open_ok(response).await?,
            Message::StreamOpenErr(response) => self.handle_ingress_open_err(response),
            Message::StreamData(data) => self.handle_stream_data(path_id, data).await?,
            Message::StreamAck(ack) => self.handle_stream_ack(ack).await?,
            Message::StreamWindow(window) => self.handle_stream_window(window).await?,
            Message::StreamFin(fin) => self.handle_stream_fin(fin, None).await?,
            Message::StreamRst(rst) => self.handle_stream_rst(rst).await,
            Message::PathDrain(drain) => {
                self.paths_changed = true;
                self.multipath.drain_path(path_id)?;
                if let Some(health) = self.path_health.get_mut(&path_id) {
                    health.exclusion_reason = Some(PathExclusionReason::Draining);
                    if drain.deadline_ms != 0 {
                        let deadline = Instant::now()
                            .checked_add(Duration::from_millis(drain.deadline_ms))
                            .ok_or(SessionRuntimeError::InvalidRuntimeLimit)?;
                        health.drain_deadline = Some(
                            health
                                .drain_deadline
                                .map_or(deadline, |current| current.min(deadline)),
                        );
                    }
                }
            }
            Message::PathClose(_) => return self.handle_path_failure(path_id).await,
            Message::SessionClose(_) => return Ok(true),
            Message::StatusReport(report) => {
                let capacity_bps = if report.effective_capacity_bps > 0 {
                    report.effective_capacity_bps
                } else {
                    report.configured_capacity_bps
                };
                self.paths_changed = true;
                let disposition = self
                    .multipath
                    .apply_status_report(path_id, report.clone())?;
                if disposition == StatusReportDisposition::Accepted
                    && (!report.connected || report.service_state == EgressServiceState::Down)
                {
                    return Err(SessionRuntimeError::EgressHardFailure);
                }
                if disposition == StatusReportDisposition::Accepted
                    && let Some(health) = self.path_health.get_mut(&path_id)
                {
                    health.last_status_received = Instant::now();
                    self.egress_aggregate_capacity_bps = capacity_bps;
                    if self
                        .latest_egress_status
                        .as_ref()
                        .is_none_or(|(previous, _)| report.report_seqno > previous.report_seqno)
                    {
                        self.latest_egress_status = Some((report, Instant::now()));
                    }
                }
            }
            message @ (Message::UdpOpen(_)
            | Message::UdpOpenOk(_)
            | Message::UdpOpenErr(_)
            | Message::UdpDatagram(_)
            | Message::UdpClose(_)) => self.handle_udp_message(message).await?,
            Message::Heartbeat(heartbeat) => self.handle_heartbeat(path_id, heartbeat).await?,
            Message::ControlAck(ack) => self.handle_control_ack(path_id, ack),
            other => return Err(SessionRuntimeError::UnexpectedFrame(other.frame_type())),
        }
        Ok(false)
    }

    async fn handle_egress_open(
        &mut self,
        received_path_id: PathId,
        request: StreamOpen,
        traffic_class: Option<TrafficClassConfig>,
    ) -> Result<(), SessionRuntimeError> {
        let factory = match &self.role {
            ActorRole::Egress { factory } => Arc::clone(factory),
            ActorRole::Ingress => {
                return Err(SessionRuntimeError::UnexpectedFrame(FrameType::StreamOpen));
            }
        };
        if self.capabilities & CAPABILITY_TCP_STREAM == 0 {
            return self
                .send_open_error(
                    request.stream_id,
                    ErrorClass::EgressFailure,
                    b"TCP capability was not negotiated".to_vec(),
                )
                .await;
        }
        if let Some(cached) = self.egress_requests.get_mut(&request.request_id) {
            if cached.request != request || cached.traffic_class != traffic_class {
                return self
                    .send_open_error(
                        request.stream_id,
                        ErrorClass::EgressFailure,
                        b"RequestID conflicts with an existing Stream".to_vec(),
                    )
                    .await;
            }
            cached.eligible_paths.entry(received_path_id).or_insert(100);
            if let Some(stream) = self.streams.get_mut(&request.stream_id)
                && let Some(eligible) = stream.eligible_paths.as_mut()
            {
                eligible.entry(received_path_id).or_insert(100);
            }
            match cached.result.clone() {
                CachedOpenResult::Pending => return Ok(()),
                CachedOpenResult::Opened { metadata } => {
                    self.send_stream_message(
                        request.stream_id,
                        Message::StreamOpenOk(StreamOpenOk {
                            stream_id: request.stream_id,
                            result_metadata: metadata,
                        }),
                    )
                    .await?;
                    return Ok(());
                }
                CachedOpenResult::Rejected { error, reason } => {
                    return self.send_open_error(request.stream_id, error, reason).await;
                }
            }
        }
        if self.egress_streams.contains_key(&request.stream_id)
            || self.streams.contains_key(&request.stream_id)
            || self.opening_tasks.contains_key(&request.stream_id)
        {
            return self
                .send_open_error(
                    request.stream_id,
                    ErrorClass::EgressFailure,
                    b"StreamID or Session capacity is unavailable".to_vec(),
                )
                .await;
        }
        if self.streams.len() + self.opening_tasks.len() >= MAX_SESSION_STREAMS {
            return self
                .send_open_error(
                    request.stream_id,
                    ErrorClass::ResourceLimit,
                    b"Egress Stream capacity is exhausted".to_vec(),
                )
                .await;
        }
        if !self.reserve_egress_request_slot() {
            return self
                .send_open_error(
                    request.stream_id,
                    ErrorClass::ResourceLimit,
                    b"Egress open request cache is full".to_vec(),
                )
                .await;
        }
        let target_permit = match &self.target_open_slots {
            Some(slots) => match Arc::clone(slots).try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    return self
                        .send_open_error(
                            request.stream_id,
                            ErrorClass::ResourceLimit,
                            b"global inbound target-connection limit reached".to_vec(),
                        )
                        .await;
                }
            },
            None => None,
        };
        self.observe_open(
            request.stream_id,
            request.target.clone(),
            traffic_class.clone(),
        );
        self.egress_streams
            .insert(request.stream_id, request.request_id);
        self.egress_requests.insert(
            request.request_id,
            CachedEgressOpen {
                traffic_class,
                request: request.clone(),
                result: CachedOpenResult::Pending,
                eligible_paths: BTreeMap::from([(received_path_id, 100)]),
                unrestricted_paths: true,
            },
        );
        let result_tx = self.factory_result_tx.clone();
        let stream_id = request.stream_id;
        let request_id = request.request_id;
        let target = request.target;
        let task = tokio::spawn(async move {
            let started = Instant::now();
            let result = match tokio::time::timeout(
                TARGET_OPEN_TIMEOUT,
                factory.open_with_permit(target, target_permit),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => Err(EgressStreamOpenError::new(
                    ErrorClass::TargetFailure,
                    b"target open timed out".to_vec(),
                )),
            };
            let _ = result_tx
                .send(FactoryCompletion {
                    stream_id,
                    request_id,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    result,
                })
                .await;
        });
        self.opening_tasks.insert(stream_id, task);
        Ok(())
    }

    /// Keep idempotency state bounded without evicting an open operation whose
    /// result has not been published yet. Completed requests are no longer
    /// needed once their Stream closes and are safe eviction candidates.
    fn reserve_egress_request_slot(&mut self) -> bool {
        while self.egress_requests.len() >= MAX_EGRESS_REQUEST_CACHE {
            let Some(request_id) = self
                .egress_requests
                .iter()
                .find_map(|(request_id, cached)| {
                    if matches!(cached.result, CachedOpenResult::Pending) {
                        return None;
                    }
                    let active = self.streams.contains_key(&cached.request.stream_id)
                        || self.opening_tasks.contains_key(&cached.request.stream_id);
                    (!active).then_some(*request_id)
                })
            else {
                return false;
            };
            self.egress_requests.remove(&request_id);
            self.egress_streams
                .retain(|_, cached| *cached != request_id);
        }
        true
    }

    fn remove_egress_request_for_stream(&mut self, stream_id: StreamId) {
        if let Some(task) = self.opening_tasks.remove(&stream_id) {
            task.abort();
        }
        if let Some(request_id) = self.egress_streams.get(&stream_id).copied() {
            // Keep a bounded completed tombstone so a delayed duplicate
            // STREAM_OPEN remains idempotent after the target Stream closes.
            // The cache eviction path removes inactive tombstones when space
            // is needed.
            if let Some(cached) = self.egress_requests.get_mut(&request_id) {
                if matches!(cached.result, CachedOpenResult::Pending) {
                    cached.result = CachedOpenResult::Rejected {
                        error: ErrorClass::PathFailure,
                        reason: b"Stream closed before target admission".to_vec(),
                    };
                }
                cached.eligible_paths.clear();
                cached.unrestricted_paths = true;
            }
        }
    }

    async fn handle_factory_completion(
        &mut self,
        completion: FactoryCompletion,
    ) -> Result<(), SessionRuntimeError> {
        // RST or cancellation can retire the request after the factory has
        // queued its completion. Drop its target (and permit) in that case.
        if self.egress_streams.get(&completion.stream_id) != Some(&completion.request_id) {
            return Ok(());
        }
        if let Some(task) = self.opening_tasks.remove(&completion.stream_id) {
            task.await
                .map_err(|error| SessionRuntimeError::Task(error.to_string()))?;
        }
        let Some(cached) = self.egress_requests.get(&completion.request_id) else {
            return Ok(());
        };
        if cached.request.stream_id != completion.stream_id
            || !matches!(cached.result, CachedOpenResult::Pending)
        {
            return Ok(());
        }
        let eligible_paths = (!cached.unrestricted_paths).then(|| cached.eligible_paths.clone());
        let traffic_class = cached.traffic_class.clone();
        if let Some(diagnostics) = &self.diagnostics {
            diagnostics.history.log(if completion.result.is_ok() { DiagnosticLevel::Debug } else { DiagnosticLevel::Warn }, "target_connect", || serde_json::json!({
                "session_id":self.session_id.to_string(),"stream_id":completion.stream_id.to_string(),
                "request_id":completion.request_id.to_string(),"elapsed_ms":completion.elapsed_ms,
                "outcome":if completion.result.is_ok() {"success"} else {"error"},
                "error_class":completion.result.as_ref().err().map(|error| error.error.code()),
            }));
        }
        match completion.result {
            Ok(io) => {
                let replication_budget = FlowReplicationBudget {
                    stream_bytes: self.multipath.session_replication_budget_bytes(),
                    class_bytes: self.multipath.session_replication_budget_bytes(),
                };
                self.spawn_active_stream(
                    completion.stream_id,
                    io,
                    eligible_paths,
                    traffic_class,
                    replication_budget,
                )?;
                if let Some(cached) = self.egress_requests.get_mut(&completion.request_id) {
                    cached.result = CachedOpenResult::Opened {
                        metadata: Vec::new(),
                    };
                }
                self.send_stream_message(
                    completion.stream_id,
                    Message::StreamOpenOk(StreamOpenOk {
                        stream_id: completion.stream_id,
                        result_metadata: Vec::new(),
                    }),
                )
                .await?;
                self.send_window(completion.stream_id).await?;
            }
            Err(mut error) => {
                self.observe_closed(completion.stream_id, "target_rejected", StreamState::Reset);
                error.reason.truncate(self.limits.max_control_payload());
                if let Some(cached) = self.egress_requests.get_mut(&completion.request_id) {
                    cached.result = CachedOpenResult::Rejected {
                        error: error.error,
                        reason: error.reason.clone(),
                    };
                }
                self.send_open_error(completion.stream_id, error.error, error.reason)
                    .await?;
            }
        }
        Ok(())
    }

    async fn handle_ingress_open_ok(
        &mut self,
        response: StreamOpenOk,
    ) -> Result<(), SessionRuntimeError> {
        if !matches!(self.role, ActorRole::Ingress) {
            return Err(SessionRuntimeError::UnexpectedFrame(
                FrameType::StreamOpenOk,
            ));
        }
        let Some(pending) = self.pending_ingress.remove(&response.stream_id) else {
            if self.streams.contains_key(&response.stream_id) {
                return Ok(());
            }
            return Err(SessionRuntimeError::UnexpectedFrame(
                FrameType::StreamOpenOk,
            ));
        };
        let demand_key = pending.demand_key.clone();
        let replication_budget = pending.replication_budget;
        self.spawn_active_stream(
            response.stream_id,
            pending.io,
            pending.eligible_paths,
            pending.traffic_class,
            replication_budget,
        )?;
        if let Some(stream) = self.streams.get_mut(&response.stream_id) {
            stream.demand_key = demand_key;
        }
        if let Err(error) = self.send_window(response.stream_id).await {
            let _ = pending.reply.send(Err(OpenStreamError::SessionClosed));
            return Err(error);
        }
        let _ = pending.reply.send(Ok(()));
        Ok(())
    }

    fn handle_ingress_open_err(&mut self, response: StreamOpenErr) {
        self.observe_closed(response.stream_id, "open_rejected", StreamState::Reset);
        if let Some(pending) = self.pending_ingress.remove(&response.stream_id) {
            let _ = pending.reply.send(Err(OpenStreamError::Rejected {
                error: response.error,
                reason: response.reason,
            }));
        }
    }

    fn spawn_active_stream(
        &mut self,
        stream_id: StreamId,
        io: BoxedSessionStream,
        eligible_paths: Option<BTreeMap<PathId, u32>>,
        traffic_class: Option<TrafficClassConfig>,
        replication_budget: FlowReplicationBudget,
    ) -> Result<(), SessionRuntimeError> {
        self.changed_streams.insert(stream_id);
        if let Some(snapshot) = self.stream_observations.get_mut(&stream_id) {
            snapshot.state = StreamState::Open;
        }
        let receive = StreamReceiveBuffer::new(self.buffer_limit)?;
        let (commands, command_rx) = mpsc::channel(STREAM_COMMAND_QUEUE_CAPACITY);
        let events = self.stream_event_tx.clone();
        let budget = Arc::clone(&self.send_budget);
        let chunk_size = self.chunk_size;
        let task = tokio::spawn(run_stream_io(
            stream_id,
            io,
            command_rx,
            events,
            budget,
            chunk_size,
            matches!(self.role, ActorRole::Egress { .. }),
        ));
        self.streams.insert(
            stream_id,
            ActiveStream {
                traffic_class,
                demand_key: None,
                replication_budget,
                fin_sent: false,
                io_finished: false,
                commands,
                task,
                receive,
                inbound_permits: Vec::new(),
                next_send_offset: 0,
                emitted: Arc::default(),
                acknowledged: Vec::new(),
                pending: VecDeque::new(),
                retained: BTreeMap::new(),
                remote_receive_limit: self.buffer_limit as u64,
                local_receive_limit: self.buffer_limit as u64,
                local_fin: false,
                remote_fin: false,
                remote_fin_offset: None,
                eligible_paths,
            },
        );
        Ok(())
    }

    async fn handle_stream_event(&mut self, event: StreamEvent) -> Result<(), SessionRuntimeError> {
        match event {
            StreamEvent::Data {
                stream_id,
                data,
                permit,
            } => {
                if let Some(diagnostics) = &self.diagnostics {
                    diagnostics
                        .history
                        .log(DiagnosticLevel::Trace, "stream_local_read", || {
                            serde_json::json!({
                                "session_id": self.session_id.to_string(),
                                "stream_id": stream_id.to_string(),
                                "bytes": data.len(),
                                "send_buffer_credit_bytes": self.send_budget.available_permits(),
                            })
                        });
                }
                self.queue_stream_data(stream_id, data, permit).await?;
            }
            StreamEvent::LocalFin { stream_id } => {
                if let Some(diagnostics) = &self.diagnostics {
                    diagnostics.history.log(DiagnosticLevel::Debug, "stream_local_eof", || serde_json::json!({
                        "session_id":self.session_id.to_string(),"stream_id":stream_id.to_string(),
                    }));
                }
                self.changed_streams.insert(stream_id);
                let should_send = self.streams.get_mut(&stream_id).is_some_and(|stream| {
                    if stream.local_fin {
                        false
                    } else {
                        stream.local_fin = true;
                        true
                    }
                });
                let _ = should_send;
            }
            StreamEvent::IoFailed {
                stream_id,
                operation,
                kind,
                reason,
            } => {
                if let Some(diagnostics) = &self.diagnostics {
                    diagnostics.history.log(DiagnosticLevel::Warn, "stream_local_io_error", || serde_json::json!({
                        "session_id":self.session_id.to_string(),"stream_id":stream_id.to_string(),
                        "operation":operation,"io_kind":format!("{kind:?}"),
                    }));
                }
                let error = match self.role {
                    ActorRole::Egress { .. } => ErrorClass::TargetFailure,
                    ActorRole::Ingress => ErrorClass::PathFailure,
                };
                self.reset_stream_with_error(stream_id, true, error, reason.into_bytes())
                    .await?;
            }
            StreamEvent::Delivered { stream_id, bytes } => {
                if let Some(diagnostics) = &self.diagnostics {
                    diagnostics.history.log(DiagnosticLevel::Trace, "stream_local_write", || serde_json::json!({
                        "session_id":self.session_id.to_string(),"stream_id":stream_id.to_string(),"bytes":bytes,
                    }));
                }
                let Some(stream) = self.streams.get_mut(&stream_id) else {
                    return Ok(());
                };
                stream.local_receive_limit = stream
                    .local_receive_limit
                    .checked_add(bytes as u64)
                    .filter(|limit| *limit <= MAX_VARINT)
                    .ok_or(SessionRuntimeError::InvalidRuntimeLimit)?;
                self.local_session_limit = self
                    .local_session_limit
                    .checked_add(bytes as u64)
                    .filter(|limit| *limit <= MAX_VARINT)
                    .ok_or(SessionRuntimeError::InvalidRuntimeLimit)?;
                self.send_window(stream_id).await?;
            }
            StreamEvent::Finished { stream_id } => {
                if let Some(stream) = self.streams.get_mut(&stream_id) {
                    stream.io_finished = true;
                }
            }
        }
        Ok(())
    }

    async fn queue_stream_data(
        &mut self,
        stream_id: StreamId,
        data: Vec<u8>,
        permit: OwnedSemaphorePermit,
    ) -> Result<(), SessionRuntimeError> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };
        if stream.local_fin {
            drop(permit);
            return Ok(());
        }
        let offset = stream.next_send_offset;
        let demand_key = stream.demand_key.clone();
        let demand_bytes = data.len() as u64;
        stream.next_send_offset = offset
            .checked_add(data.len() as u64)
            .filter(|end| *end <= MAX_VARINT)
            .ok_or(SessionRuntimeError::FrameSequenceExhausted)?;
        self.changed_streams.insert(stream_id);
        stream.pending.push_back(OutboundChunk {
            offset,
            data,
            _permit: permit,
        });
        self.record_demand(demand_key, demand_bytes);
        Ok(())
    }

    async fn flush_stream(&mut self, stream_id: StreamId) -> Result<(), SessionRuntimeError> {
        let direction = self.outbound_direction();
        let next = {
            let Some(stream) = self.streams.get_mut(&stream_id) else {
                return Ok(());
            };
            let Some(front) = stream.pending.front() else {
                return Ok(());
            };
            let end = front.offset + front.data.len() as u64;
            if end > stream.remote_receive_limit
                || self.session_sent_total + front.data.len() as u64 > self.remote_session_limit
            {
                if let Some(diagnostics) = &self.diagnostics {
                    diagnostics.history.log(DiagnosticLevel::Trace, "stream_flow_control_wait", || serde_json::json!({
                        "session_id":self.session_id.to_string(),"stream_id":stream_id.to_string(),
                        "direction":match direction { ScheduleDirection::Upstream => "upstream", ScheduleDirection::Downstream => "downstream" },
                        "pending_chunks":stream.pending.len(),"next_chunk_bytes":front.data.len(),
                        "stream_end":end,"stream_limit":stream.remote_receive_limit,
                        "session_sent":self.session_sent_total,"session_limit":self.remote_session_limit,
                        "stream_blocked":end > stream.remote_receive_limit,
                        "session_blocked":self.session_sent_total + front.data.len() as u64 > self.remote_session_limit,
                    }));
                }
                return Ok(());
            }
            stream.pending.pop_front()
        };
        let Some(chunk) = next else {
            return Ok(());
        };
        let length = chunk.data.len();
        let data = StreamData {
            stream_id,
            offset: chunk.offset,
            flags: 0,
            data: chunk.data.clone(),
        };
        let eligible = self
            .streams
            .get(&stream_id)
            .and_then(|stream| stream.eligible_paths.clone());
        let selection = self.schedule_business_path(direction, length, eligible.as_ref());
        if matches!(selection, Err(SessionRuntimeError::WireBudgetExhausted)) {
            self.streams
                .get_mut(&stream_id)
                .expect("pending Stream")
                .pending
                .push_front(chunk);
            self.writer_backpressured = true;
            return Ok(());
        }
        if let Some(diagnostics) = &self.diagnostics {
            diagnostics.history.log(DiagnosticLevel::Trace, "path_selection", || serde_json::json!({
                "session_id":self.session_id.to_string(),"stream_id":stream_id.to_string(),
                "offset":chunk.offset,"bytes":length,"ready_paths":self.multipath.ready_path_count(),
                "eligible_paths":eligible.as_ref().map(BTreeMap::len),
                "path_id":selection.as_ref().ok().map(|selected| selected.path_id.to_string()),
                "score":selection.as_ref().ok().map(|selected| selected.score.to_string()),
            }));
        }
        let path_id = selection?.path_id;
        let traffic_class = self
            .streams
            .get(&stream_id)
            .and_then(|stream| stream.traffic_class.as_ref())
            .map_or("default", |class| class.name.as_str())
            .to_owned();
        let replication_budget = self.streams.get(&stream_id).map_or_else(
            || FlowReplicationBudget::unlimited(self.multipath.session_replication_budget_bytes()),
            |stream| stream.replication_budget,
        );
        self.multipath.retain_stream_data_with_budget(
            data.clone(),
            traffic_class,
            path_id,
            replication_budget.stream_bytes,
            replication_budget.class_bytes,
        )?;
        let send_result = self
            .send_message_on(path_id, Message::StreamData(data))
            .await;
        if matches!(&send_result, Err(SessionRuntimeError::WireBudgetExhausted)) {
            self.writer_backpressured = true;
            self.multipath.forget_retained(stream_id, chunk.offset);
            if let Some(stream) = self.streams.get_mut(&stream_id) {
                stream.pending.push_front(chunk);
            }
            return Ok(());
        }
        self.session_sent_total += length as u64;
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.retained.insert(
                chunk.offset,
                RetainedChunk {
                    data: chunk.data,
                    queued_seq: send_result
                        .as_ref()
                        .ok()
                        .and_then(|_| self.path_io.get(&path_id))
                        .map(|io| io.next_frame_seq - 1),
                    _permit: chunk._permit,
                    last_path: path_id,
                    last_sent_at: Instant::now(),
                    attempts: 0,
                },
            );
        }
        if let Err(error) = send_result
            && self.retire_write_failure(path_id, &error).await?
        {
            return Err(error);
        }
        Ok(())
    }

    fn ack_range_is_emitted(emitted: &[AckRange], target: AckRange) -> bool {
        let mut cursor = target.start;
        for range in emitted {
            if range.end < cursor {
                continue;
            }
            if range.start > cursor {
                return false;
            }
            cursor = range.end.saturating_add(1);
            if cursor > target.end {
                return true;
            }
        }
        false
    }

    async fn retry_session_controls(&mut self) -> Result<(), SessionRuntimeError> {
        self.cancel_unroutable_flows().await?;
        let now = Instant::now();
        let mut retry = Vec::new();
        for (_, pending) in self.session_control_sender.pending_mut() {
            if now.duration_since(pending.last_sent_at) >= MIN_RETRANSMISSION_TIMEOUT {
                pending.last_sent_at = now;
                pending.retry_round = pending.retry_round.wrapping_add(1);
                retry.push((
                    pending.message.clone(),
                    pending.eligible_paths.clone(),
                    pending.retry_round,
                ));
            }
        }
        for (message, eligible, retry_round) in retry {
            if let Err(error) = self
                .send_control_copies(message.message(), eligible.as_ref(), retry_round)
                .await
                && !error.is_flow_recoverable()
            {
                return Err(error);
            }
        }
        Ok(())
    }

    /// Replace inaccessible controls with an opaque, sequenced cancellation.
    /// No target, credentials, or business bytes cross another flow's Path.
    fn cancel_pending_flow_controls(
        &mut self,
        flow: SessionControlFlow,
    ) -> Result<bool, SessionRuntimeError> {
        let mut replaced = false;
        for (sequence, pending) in self.session_control_sender.pending_mut() {
            match &pending.message {
                SessionControlEntry::Control(control)
                    if session_control_flow(control, self.limits)? == Some(flow) =>
                {
                    pending.message =
                        SessionControlEntry::Cancel(SessionControlCancel { sequence, flow });
                    pending.eligible_paths = None;
                    pending.last_sent_at = Instant::now()
                        .checked_sub(MIN_RETRANSMISSION_TIMEOUT)
                        .unwrap_or_else(Instant::now);
                    replaced = true;
                }
                SessionControlEntry::Cancel(cancel) if cancel.flow == flow => replaced = true,
                _ => {}
            }
        }
        Ok(replaced)
    }

    async fn cancel_flow_local(
        &mut self,
        flow: SessionControlFlow,
    ) -> Result<(), SessionRuntimeError> {
        self.cancel_pending_flow_controls(flow)?;
        match flow {
            SessionControlFlow::Stream(id) => {
                self.observe_closed(id, "path_failure", StreamState::Reset);
                if let Some(pending) = self.pending_ingress.remove(&id) {
                    let _ = pending.reply.send(Err(OpenStreamError::Rejected {
                        error: ErrorClass::PathFailure,
                        reason: b"no eligible Path remains".to_vec(),
                    }));
                }
                if let Some(task) = self.opening_tasks.remove(&id) {
                    task.abort();
                    let _ = task.await;
                }
                if let Some(request_id) = self.egress_streams.get(&id)
                    && let Some(cached) = self.egress_requests.get_mut(request_id)
                {
                    cached.result = CachedOpenResult::Rejected {
                        error: ErrorClass::PathFailure,
                        reason: b"no eligible Path remains".to_vec(),
                    };
                }
                self.discard_stream_io(id).await?;
                self.remove_egress_request_for_stream(id);
            }
            SessionControlFlow::Udp(id) => {
                if let Some(pending) = self.pending_ingress_udp.remove(&id) {
                    let _ = pending.reply.send(Err(OpenUdpError::Rejected {
                        error: ErrorClass::PathFailure,
                        reason: b"no eligible Path remains".to_vec(),
                    }));
                }
                if let Some(waiters) = self.closing_udp.remove(&id) {
                    for waiter in waiters {
                        let _ = waiter.send(Err(OpenUdpError::SessionClosed));
                    }
                }
                self.clear_udp_metadata(id);
            }
        }
        Ok(())
    }

    async fn cancel_unroutable_flows(&mut self) -> Result<(), SessionRuntimeError> {
        let ready: BTreeSet<_> = self.multipath.existing_path_ids().into_iter().collect();
        if ready.is_empty() {
            return Ok(());
        }
        let unavailable =
            |paths: &BTreeMap<PathId, u32>| !paths.keys().any(|path| ready.contains(path));
        let mut flows = BTreeSet::new();
        for (_, pending) in self.session_control_sender.pending() {
            if pending.eligible_paths.as_ref().is_some_and(&unavailable)
                && let SessionControlEntry::Control(control) = &pending.message
                && let Some(flow) = session_control_flow(control, self.limits)?
            {
                flows.insert(flow);
            }
        }
        for (id, pending) in &self.pending_ingress {
            if pending.eligible_paths.as_ref().is_some_and(&unavailable) {
                flows.insert(SessionControlFlow::Stream(*id));
            }
        }
        for (id, stream) in &self.streams {
            if stream.eligible_paths.as_ref().is_some_and(&unavailable) {
                flows.insert(SessionControlFlow::Stream(*id));
            }
        }
        for (id, pending) in &self.pending_ingress_udp {
            if pending.eligible_paths.as_ref().is_some_and(&unavailable) {
                flows.insert(SessionControlFlow::Udp(*id));
            }
        }
        for (id, association) in &self.ingress_udp {
            if association
                .eligible_paths
                .as_ref()
                .is_some_and(&unavailable)
            {
                flows.insert(SessionControlFlow::Udp(*id));
            }
        }
        for flow in flows {
            let replaced = self.cancel_pending_flow_controls(flow)?;
            // A sender retains every Session control until its ACK, and an ACK
            // means the peer has applied it. Therefore a flow with no pending
            // opening control is already known remotely; creating a fresh
            // cancel sequence here would introduce a strict-sequence hole if
            // the old operation had only been observed through a stale view.
            // Clean the local flow and let its normal RST/close control (if
            // any) carry the peer-side cleanup.
            let _ = replaced;
            self.cancel_flow_local(flow).await?;
        }
        Ok(())
    }

    fn observe_open(
        &mut self,
        id: StreamId,
        target: TargetEndpoint,
        traffic_class: Option<TrafficClassConfig>,
    ) {
        self.changed_streams.insert(id);
        self.stream_observations
            .entry(id)
            .or_insert(StreamSnapshot {
                stream_id: id,
                state: StreamState::Opening,
                target,
                traffic_class,
                bytes_sent: 0,
                bytes_received: 0,
                bytes_acked: 0,
                retransmissions: 0,
                reorder_buffer_bytes: 0,
                receive_window: self.buffer_limit as u64,
                opened_at_ms: wall_clock_ms(),
                closed_at_ms: None,
                close_reason: None,
            });
    }
    fn observe_closed(&mut self, id: StreamId, reason: &str, state: StreamState) {
        self.changed_streams.insert(id);
        if let Some(snapshot) = self.stream_observations.get_mut(&id)
            && snapshot.closed_at_ms.is_none()
        {
            snapshot.state = state;
            snapshot.closed_at_ms = Some(wall_clock_ms());
            snapshot.close_reason = Some(reason.to_owned());
            self.closed_streams.push_back(id);
            if let Some(diagnostics) = &self.diagnostics {
                diagnostics.history.log(DiagnosticLevel::Debug, "stream_closed", || serde_json::json!({
                    "session_id":self.session_id.to_string(),"stream_id":id.to_string(),
                    "state":format!("{state:?}"),"reason":reason,
                    "bytes_sent":snapshot.bytes_sent,"bytes_received":snapshot.bytes_received,
                    "bytes_acked":snapshot.bytes_acked,"retransmissions":snapshot.retransmissions,
                }));
            }
        }
        while self.closed_streams.len() > 128 {
            if let Some(id) = self.closed_streams.pop_front() {
                self.changed_streams.insert(id);
                self.stream_observations.remove(&id);
            }
        }
    }
    fn queue_udp(
        &mut self,
        datagram: UdpDatagram,
        reply: Option<oneshot::Sender<Result<(), OpenUdpError>>>,
    ) {
        let demand_key = self
            .ingress_udp
            .get(&datagram.association_id)
            .and_then(|association| association.demand_key.clone());
        let demand_bytes = datagram.payload.len() as u64;
        let permit = Arc::clone(&self.send_budget)
            .try_acquire_many_owned(datagram.payload.len().max(1) as u32);
        let queue = self.pending_udp.entry(datagram.association_id).or_default();
        if queue.len() >= STREAM_COMMAND_QUEUE_CAPACITY || permit.is_err() {
            if let Some(reply) = reply {
                let _ = reply.send(Err(OpenUdpError::ResourceLimit));
            }
            return;
        }
        queue.push_back(PendingUdpSend {
            datagram,
            reply,
            _permit: permit.unwrap(),
        });
        self.record_demand(demand_key, demand_bytes);
    }
    fn ready_business(
        &self,
    ) -> Vec<(
        crate::traffic_queue::FlowKey,
        Option<TrafficClassConfig>,
        usize,
    )> {
        let mut ready = Vec::new();
        for (id, stream) in &self.streams {
            if let Some(front) = stream.pending.front()
                && front.offset + front.data.len() as u64 <= stream.remote_receive_limit
                && self.session_sent_total + front.data.len() as u64 <= self.remote_session_limit
            {
                ready.push((
                    crate::traffic_queue::FlowKey::Tcp(id.get()),
                    stream.traffic_class.clone(),
                    front.data.len(),
                ));
            }
        }
        for (id, queue) in &self.pending_udp {
            if let Some(front) = queue.front() {
                ready.push((
                    crate::traffic_queue::FlowKey::Udp(*id),
                    self.udp_classes.get(id).cloned(),
                    front.datagram.payload.len(),
                ));
            }
        }
        ready
    }
    fn business_ready(&self) -> bool {
        !self.ready_business().is_empty()
    }
    async fn flush_business(&mut self) -> Result<(), SessionRuntimeError> {
        if self.is_closing() {
            return Ok(());
        }
        for _ in 0..8 {
            if self.writer_backpressured {
                break;
            }
            let ready = self.ready_business();
            let Some(flow) = self.traffic_queue.select(&ready, self.chunk_size) else {
                break;
            };
            match flow {
                crate::traffic_queue::FlowKey::Tcp(id) => {
                    self.flush_stream(
                        StreamId::new(id).map_err(|_| SessionRuntimeError::InvalidRuntimeLimit)?,
                    )
                    .await?
                }
                crate::traffic_queue::FlowKey::Udp(id) => {
                    if let Some(chunk) = self.pending_udp.get_mut(&id).and_then(VecDeque::pop_front)
                    {
                        let mut completion = Some(UdpWrite {
                            reply: chunk.reply,
                            _permit: chunk._permit,
                            association: Some(Arc::clone(self.udp_writes.entry(id).or_default())),
                            drained: Arc::clone(&self.udp_drained),
                        });
                        let result = self
                            .send_udp_now(id, Message::UdpDatagram(chunk.datagram), &mut completion)
                            .await;
                        if let Some(reply) =
                            completion.as_mut().and_then(|write| write.reply.take())
                        {
                            let reply_result = match &result {
                                Ok(()) => Ok(()),
                                Err(SessionRuntimeError::WireBudgetExhausted) => {
                                    Err(OpenUdpError::ResourceLimit)
                                }
                                Err(_) => Err(OpenUdpError::SessionClosed),
                            };
                            let _ = reply.send(reply_result);
                        }
                        if let Err(error) = result
                            && !matches!(error, SessionRuntimeError::WireBudgetExhausted)
                        {
                            return Err(error);
                        }
                    }
                }
            }
        }
        let finished: Vec<_> = self
            .streams
            .iter()
            .filter_map(|(id, stream)| {
                (stream.local_fin
                    && !stream.fin_sent
                    && stream.pending.is_empty()
                    && stream.retained.is_empty()
                    && self
                        .stream_observations
                        .get(id)
                        .is_none_or(|snapshot| snapshot.bytes_acked >= snapshot.bytes_sent))
                .then_some(*id)
            })
            .collect();
        for id in finished {
            self.send_stream_message(
                id,
                Message::StreamFin(StreamFin {
                    stream_id: id,
                    flags: STREAM_FLAG_FIN,
                }),
            )
            .await?;
            if let Some(stream) = self.streams.get_mut(&id) {
                stream.fin_sent = true;
            }
        }
        let complete: Vec<_> = self
            .streams
            .iter()
            .filter_map(|(id, stream)| {
                (stream.io_finished
                    && stream.fin_sent
                    && stream.pending.is_empty()
                    && stream.retained.is_empty())
                .then_some(*id)
            })
            .collect();
        for id in complete {
            self.observe_closed(id, "finished", StreamState::Closed);
            if let Some(stream) = self.streams.remove(&id) {
                stream
                    .task
                    .await
                    .map_err(|error| SessionRuntimeError::Task(error.to_string()))?;
            }
            self.multipath.discard_stream(id);
            self.remove_egress_request_for_stream(id);
        }
        Ok(())
    }

    async fn handle_stream_data(
        &mut self,
        path_id: PathId,
        data: StreamData,
    ) -> Result<(), SessionRuntimeError> {
        if data.flags & STREAM_FLAG_RST != 0 {
            self.reset_stream(data.stream_id, false, b"peer reset Stream".to_vec())
                .await?;
            return Ok(());
        }
        if data.data.is_empty() {
            if data.flags & STREAM_FLAG_FIN != 0 {
                self.handle_stream_fin(
                    StreamFin {
                        stream_id: data.stream_id,
                        flags: data.flags,
                    },
                    Some(data.offset),
                )
                .await?;
            }
            return Ok(());
        }
        let Some(stream) = self.streams.get_mut(&data.stream_id) else {
            self.send_message(Message::StreamRst(StreamRst {
                stream_id: data.stream_id,
                error: ErrorClass::PathFailure,
                reason: b"unknown Stream".to_vec(),
            }))
            .await?;
            return Ok(());
        };
        let demand_key = stream.demand_key.clone();
        if let Some(health) = self.path_health.get_mut(&path_id) {
            health.data_events = health.data_events.saturating_add(1);
            if matches!(&self.role, ActorRole::Ingress) {
                health.downstream_bytes_since_observation = health
                    .downstream_bytes_since_observation
                    .saturating_add(data.data.len() as u64);
            } else {
                health.upstream_bytes_since_observation = health
                    .upstream_bytes_since_observation
                    .saturating_add(data.data.len() as u64);
            }
            if data.offset != stream.receive.next_offset() {
                self.paths_changed = true;
                health.reordering_events = health.reordering_events.saturating_add(1);
            }
        }
        let end = data
            .offset
            .checked_add(data.data.len() as u64)
            .ok_or(SessionRuntimeError::InvalidRuntimeLimit)?;
        if stream.remote_fin_offset.is_some_and(|offset| end > offset)
            || (stream.remote_fin && stream.remote_fin_offset.is_none())
        {
            self.reset_stream(
                data.stream_id,
                true,
                b"data exceeds the final Stream offset".to_vec(),
            )
            .await?;
            return Ok(());
        }
        let missing = match stream.receive.missing_ranges(data.offset, &data.data) {
            Ok(missing) => missing,
            Err(ReliabilityError::QueueFull { .. }) => {
                self.reset_stream(
                    data.stream_id,
                    true,
                    b"Stream receive buffer is full".to_vec(),
                )
                .await?;
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        let new_bytes: usize = missing
            .iter()
            .map(|(start, end)| (end - start) as usize)
            .sum();
        if end > stream.local_receive_limit
            || self.session_received_total.saturating_add(new_bytes as u64)
                > self.local_session_limit
        {
            self.reset_stream(
                data.stream_id,
                true,
                b"peer exceeded advertised receive window".to_vec(),
            )
            .await?;
            return Ok(());
        }
        let mut permit = if new_bytes == 0 {
            None
        } else {
            match Arc::clone(&self.inbound_budget).try_acquire_many_owned(new_bytes as u32) {
                Ok(permit) => Some(permit),
                Err(_) => {
                    self.reset_stream(
                        data.stream_id,
                        true,
                        b"Session receive buffer is full".to_vec(),
                    )
                    .await?;
                    return Ok(());
                }
            }
        };
        let result = stream.receive.insert(data.offset, &data.data)?;
        for (start, end) in missing {
            let part = permit
                .as_mut()
                .expect("non-empty ranges have a permit")
                .split((end - start) as usize)
                .expect("reserved exact unique byte count");
            stream
                .inbound_permits
                .push(InboundPermit { end, permit: part });
        }
        let next_offset = stream.receive.next_offset();
        let mut permits = Vec::new();
        let mut remaining = Vec::new();
        for entry in std::mem::take(&mut stream.inbound_permits) {
            if entry.end <= next_offset {
                permits.push(entry.permit);
            } else {
                remaining.push(entry);
            }
        }
        stream.inbound_permits = remaining;
        let commands = stream.commands.clone();
        let delivered = result.delivered;
        self.changed_streams.insert(data.stream_id);
        if let Some(snapshot) = self.stream_observations.get_mut(&data.stream_id) {
            snapshot.bytes_received = snapshot
                .bytes_received
                .saturating_add(delivered.len() as u64);
        }
        self.session_received_total += new_bytes as u64;
        self.bytes_received += new_bytes as u64;
        self.record_demand(demand_key, new_bytes as u64);
        self.send_stream_message(
            data.stream_id,
            Message::StreamAck(StreamAck {
                stream_id: data.stream_id,
                ranges: vec![AckRange {
                    start: data.offset,
                    end: end - 1,
                }],
            }),
        )
        .await?;
        if delivered.is_empty() {
            drop(permits);
        } else if commands
            .try_send(StreamIoCommand::Data {
                bytes: delivered,
                permits,
            })
            .is_err()
        {
            self.reset_stream(
                data.stream_id,
                true,
                b"Stream target writer is stalled".to_vec(),
            )
            .await?;
        }
        if data.flags & STREAM_FLAG_FIN != 0 {
            self.handle_stream_fin(
                StreamFin {
                    stream_id: data.stream_id,
                    flags: data.flags,
                },
                Some(end),
            )
            .await?;
        } else {
            self.finish_pending_stream_fin(data.stream_id).await?;
        }
        Ok(())
    }

    async fn handle_stream_ack(&mut self, ack: StreamAck) -> Result<(), SessionRuntimeError> {
        let Some(stream) = self.streams.get(&ack.stream_id) else {
            if self
                .stream_observations
                .get(&ack.stream_id)
                .is_some_and(|snapshot| snapshot.closed_at_ms.is_some())
            {
                return Ok(());
            }
            return Err(SessionRuntimeError::SessionTrustFailure);
        };
        {
            let emitted = stream
                .emitted
                .lock()
                .map_err(|_| SessionRuntimeError::InvalidRuntimeLimit)?;
            if ack
                .ranges
                .iter()
                .copied()
                .any(|range| !Self::ack_range_is_emitted(&emitted, range))
            {
                return Err(SessionRuntimeError::SessionTrustFailure);
            }
        }
        self.multipath.acknowledge(&ack);
        let Some(stream) = self.streams.get_mut(&ack.stream_id) else {
            return Ok(());
        };
        stream.acknowledged.extend(ack.ranges.iter().copied());
        stream.acknowledged.sort_by_key(|range| range.start);
        let mut merged: Vec<AckRange> = Vec::new();
        for range in std::mem::take(&mut stream.acknowledged) {
            if let Some(last) = merged.last_mut()
                && range.start <= last.end.saturating_add(1)
            {
                last.end = last.end.max(range.end);
            } else {
                merged.push(range);
            }
        }
        if merged.len() > ProtocolLimits::HARD_MAX_ACK_RANGES {
            return Err(SessionRuntimeError::InvalidRuntimeLimit);
        }
        let acked = merged.iter().map(|range| range.end - range.start + 1).sum();
        stream.acknowledged = merged;
        stream.retained.retain(|offset, chunk| {
            let end = *offset + chunk.data.len() as u64 - 1;
            !stream
                .acknowledged
                .iter()
                .any(|range| range.contains(*offset) && range.contains(end))
        });
        self.changed_streams.insert(ack.stream_id);
        if let Some(snapshot) = self.stream_observations.get_mut(&ack.stream_id) {
            snapshot.bytes_acked = acked;
        }
        Ok(())
    }

    async fn handle_stream_window(
        &mut self,
        window: StreamWindow,
    ) -> Result<(), SessionRuntimeError> {
        let Some(stream) = self.streams.get_mut(&window.stream_id) else {
            self.remote_session_limit = self.remote_session_limit.max(window.session_limit);
            return Ok(());
        };
        if window.stream_limit < stream.remote_receive_limit
            || window.session_limit < self.remote_session_limit
        {
            self.reset_stream(
                window.stream_id,
                true,
                b"peer decreased an absolute receive window".to_vec(),
            )
            .await?;
            return Ok(());
        }
        self.changed_streams.insert(window.stream_id);
        stream.remote_receive_limit = window.stream_limit;
        self.remote_session_limit = self.remote_session_limit.max(window.session_limit);
        Ok(())
    }

    async fn handle_stream_fin(
        &mut self,
        fin: StreamFin,
        fin_offset: Option<u64>,
    ) -> Result<(), SessionRuntimeError> {
        if fin.flags & STREAM_FLAG_FIN == 0 {
            return self
                .reset_stream(fin.stream_id, true, b"invalid FIN flags".to_vec())
                .await;
        }
        let invalid_offset = self.streams.get(&fin.stream_id).is_some_and(|stream| {
            fin_offset.is_some_and(|offset| {
                offset > stream.local_receive_limit
                    || offset < stream.receive.next_offset()
                    || stream
                        .remote_fin_offset
                        .is_some_and(|previous| previous != offset)
            })
        });
        if invalid_offset {
            return self
                .reset_stream(fin.stream_id, true, b"invalid final Stream offset".to_vec())
                .await;
        }
        let commands = {
            let Some(stream) = self.streams.get_mut(&fin.stream_id) else {
                return Ok(());
            };
            if let Some(offset) = fin_offset {
                stream.remote_fin_offset = Some(offset);
            }
            let ready = stream
                .remote_fin_offset
                .map_or(fin_offset.is_none(), |offset| {
                    stream.receive.next_offset() >= offset
                });
            if stream.remote_fin || !ready {
                None
            } else {
                self.changed_streams.insert(fin.stream_id);
                stream.remote_fin = true;
                Some(stream.commands.clone())
            }
        };
        if let Some(commands) = commands
            && commands.try_send(StreamIoCommand::Fin).is_err()
        {
            self.reset_stream(
                fin.stream_id,
                true,
                b"Stream target writer is unavailable".to_vec(),
            )
            .await?;
        }
        Ok(())
    }

    async fn finish_pending_stream_fin(
        &mut self,
        stream_id: StreamId,
    ) -> Result<(), SessionRuntimeError> {
        let commands = {
            let Some(stream) = self.streams.get_mut(&stream_id) else {
                return Ok(());
            };
            let ready = !stream.remote_fin
                && stream
                    .remote_fin_offset
                    .is_some_and(|offset| stream.receive.next_offset() >= offset);
            if !ready {
                None
            } else {
                self.changed_streams.insert(stream_id);
                stream.remote_fin = true;
                Some(stream.commands.clone())
            }
        };
        if let Some(commands) = commands
            && commands.try_send(StreamIoCommand::Fin).is_err()
        {
            self.reset_stream(
                stream_id,
                true,
                b"Stream target writer is unavailable".to_vec(),
            )
            .await?;
        }
        Ok(())
    }

    async fn handle_stream_rst(&mut self, rst: StreamRst) {
        let _ = self
            .reset_stream_with_error(rst.stream_id, false, rst.error, rst.reason)
            .await;
    }

    async fn reset_stream(
        &mut self,
        stream_id: StreamId,
        notify_peer: bool,
        reason: Vec<u8>,
    ) -> Result<(), SessionRuntimeError> {
        self.reset_stream_with_error(stream_id, notify_peer, ErrorClass::PathFailure, reason)
            .await
    }

    async fn reset_stream_with_error(
        &mut self,
        stream_id: StreamId,
        notify_peer: bool,
        error: ErrorClass,
        mut reason: Vec<u8>,
    ) -> Result<(), SessionRuntimeError> {
        reason.truncate(self.limits.max_control_payload());
        let close_reason = if error == ErrorClass::TargetFailure {
            "target_failure"
        } else {
            "reset"
        };
        self.observe_closed(stream_id, close_reason, StreamState::Reset);
        if notify_peer {
            self.send_stream_message(
                stream_id,
                Message::StreamRst(StreamRst {
                    stream_id,
                    error,
                    reason: reason.clone(),
                }),
            )
            .await?;
        }
        if let Some(pending) = self.pending_ingress.remove(&stream_id) {
            let _ = pending.reply.send(Err(OpenStreamError::SessionClosed));
        }
        self.discard_stream_io(stream_id).await?;
        self.remove_egress_request_for_stream(stream_id);
        Ok(())
    }

    async fn discard_stream_io(&mut self, stream_id: StreamId) -> Result<(), SessionRuntimeError> {
        self.multipath.discard_stream(stream_id);
        if let Some(stream) = self.streams.remove(&stream_id) {
            // Every unique byte is either behind next_offset or in the reorder
            // buffer. Delivered events already applied to the window are the only
            // credit previously returned. Late Delivered events find no Stream.
            let received = stream.receive.next_offset() + stream.receive.buffered_bytes() as u64;
            let credited = stream.local_receive_limit - self.buffer_limit as u64;
            let discarded = received
                .checked_sub(credited)
                .ok_or(SessionRuntimeError::InvalidRuntimeLimit)?;
            stream.task.abort();
            let _ = stream.task.await;
            if discarded != 0 {
                self.local_session_limit = self
                    .local_session_limit
                    .checked_add(discarded)
                    .filter(|limit| *limit <= MAX_VARINT)
                    .ok_or(SessionRuntimeError::InvalidRuntimeLimit)?;
                // Any surviving Stream may advertise the absolute Session limit.
                // If this was the last Stream, the next OPEN sends a WINDOW.
                self.released_session_credit = true;
            }
        }
        Ok(())
    }

    async fn send_window(&mut self, stream_id: StreamId) -> Result<(), SessionRuntimeError> {
        let Some(stream) = self.streams.get(&stream_id) else {
            return Ok(());
        };
        self.send_stream_message(
            stream_id,
            Message::StreamWindow(StreamWindow {
                stream_id,
                stream_limit: stream.local_receive_limit,
                session_limit: self.local_session_limit,
            }),
        )
        .await?;
        self.released_session_credit = false;
        Ok(())
    }

    async fn send_open_error(
        &mut self,
        stream_id: StreamId,
        error: ErrorClass,
        mut reason: Vec<u8>,
    ) -> Result<(), SessionRuntimeError> {
        reason.truncate(self.limits.max_control_payload());
        self.send_stream_message(
            stream_id,
            Message::StreamOpenErr(StreamOpenErr {
                stream_id,
                error,
                reason,
            }),
        )
        .await
    }

    async fn send_stream_message(
        &mut self,
        stream_id: StreamId,
        message: Message,
    ) -> Result<(), SessionRuntimeError> {
        let eligible = self.active_control_eligible.clone().unwrap_or_else(|| {
            match self.streams.get(&stream_id) {
                Some(stream) => stream.eligible_paths.clone(),
                None => self
                    .egress_requests
                    .values()
                    .find(|cached| {
                        cached.request.stream_id == stream_id && !cached.unrestricted_paths
                    })
                    .map(|cached| cached.eligible_paths.clone()),
            }
        });
        if message.frame_type().is_session_control() {
            self.send_session_control(message, eligible).await?;
            return Ok(());
        }
        if let Some(eligible) = eligible {
            let path_id = self
                .multipath
                .schedule_existing_eligible(self.outbound_direction(), 0, &eligible)?
                .path_id;
            self.send_message_on(path_id, message).await
        } else {
            self.send_message(message).await
        }
    }

    async fn send_udp_message(
        &mut self,
        association_id: u64,
        message: Message,
    ) -> Result<(), SessionRuntimeError> {
        if let Message::UdpDatagram(datagram) = message {
            self.queue_udp(datagram, None);
            Ok(())
        } else {
            self.send_udp_now(association_id, message, &mut None).await
        }
    }

    async fn send_udp_now(
        &mut self,
        association_id: u64,
        message: Message,
        completion: &mut Option<UdpWrite>,
    ) -> Result<(), SessionRuntimeError> {
        // UDP Associations retain their own policy snapshot even though the
        // current v1 scheduler does not create optional datagram replicas.
        // Keeping the read here prevents a later Session-wide policy update
        // from silently changing that flow's accounting context.
        let _flow_replication_budget = self
            .ingress_udp
            .get(&association_id)
            .map(|association| association.replication_budget);
        let eligible = self.active_control_eligible.clone().unwrap_or_else(|| {
            self.ingress_udp
                .get(&association_id)
                .and_then(|association| association.eligible_paths.clone())
        });
        if message.frame_type().is_session_control() {
            self.send_session_control(message, eligible).await?;
            return Ok(());
        }
        let bytes = match &message {
            Message::UdpDatagram(datagram) => datagram.payload.len(),
            _ => 0,
        };
        let direction = self.outbound_direction();
        let path = self.schedule_business_path(direction, bytes, eligible.as_ref())?;
        self.queue_path_write(
            path.path_id,
            message,
            WirePriority::Primary,
            completion,
            &mut None,
        )
    }

    async fn send_message(&mut self, message: Message) -> Result<(), SessionRuntimeError> {
        if message.frame_type().is_session_control() {
            self.send_session_control(message, None).await?;
            return Ok(());
        }
        let bytes = match &message {
            Message::StreamData(data) => data.data.len(),
            Message::UdpDatagram(datagram) => datagram.payload.len(),
            _ => 0,
        };
        let direction = match &self.role {
            ActorRole::Ingress => ScheduleDirection::Upstream,
            ActorRole::Egress { .. } => ScheduleDirection::Downstream,
        };
        let path_id = self.multipath.schedule_existing(direction, bytes)?.path_id;
        self.send_message_on(path_id, message).await
    }

    async fn send_message_on(
        &mut self,
        path_id: PathId,
        message: Message,
    ) -> Result<(), SessionRuntimeError> {
        if message.frame_type().is_session_control() {
            self.send_session_control(message, Some(BTreeMap::from([(path_id, 1)])))
                .await?;
            return Ok(());
        }
        self.send_raw_message_on(path_id, message).await
    }

    fn is_closing(&self) -> bool {
        self.local_close_sequence.is_some() || self.remote_closing
    }

    async fn send_session_control(
        &mut self,
        message: Message,
        _eligible_paths: Option<BTreeMap<PathId, u32>>,
    ) -> Result<(), SessionRuntimeError> {
        // SESSION_CLOSE ends this sender's ordered control sequence. Late
        // Stream/UDP events must not append a FIN or WINDOW past that point.
        // Retries of pending controls and their ACKs use the raw writer.
        if self.is_closing() {
            return Ok(());
        }
        let closing = matches!(message, Message::SessionClose(_));
        let sequence = self.session_control_sender.next_sequence();
        let control = SessionControl {
            sequence,
            depends_on: sequence.checked_sub(1),
            frame_type: message.frame_type(),
            // A Session owns one common Path pool. The registered field stays
            // in the envelope for profile compatibility, but new opens never
            // install a per-flow restriction.
            eligible_paths: Vec::new(),
            payload: message.encode(self.limits)?,
        };
        // Check the outer bound before consuming a sequence number.
        Message::SessionControl(control.clone()).encode(self.limits)?;
        let actual = self.session_control_sender.enqueue(PendingSessionControl {
            emitted: Arc::default(),
            retry_round: 0,
            message: SessionControlEntry::Control(control.clone()),
            eligible_paths: None,
            last_sent_at: Instant::now(),
        })?;
        debug_assert_eq!(actual, sequence);
        if closing {
            self.local_close_sequence = Some(sequence);
        }
        if let Err(error) = self
            .send_control_copies(Message::SessionControl(control), None, 0)
            .await
        {
            if !matches!(
                error,
                SessionRuntimeError::PathClosed
                    | SessionRuntimeError::Multipath(MultipathError::NoSchedulablePath)
            ) {
                return Err(error);
            }
            self.cancel_unroutable_flows().await?;
        }
        Ok(())
    }

    async fn send_control_copies(
        &mut self,
        message: Message,
        eligible: Option<&BTreeMap<PathId, u32>>,
        retry_round: usize,
    ) -> Result<(), SessionRuntimeError> {
        let mut paths: Vec<_> = self
            .multipath
            .existing_path_ids()
            .into_iter()
            .filter(|path| eligible.is_none_or(|eligible| eligible.contains_key(path)))
            .collect();
        if paths.is_empty() {
            return Err(MultipathError::NoSchedulablePath.into());
        }
        // A required retry may use another ready Path even when the Session
        // has no budget for optional copies in this transmission round.
        let start = retry_round % paths.len();
        paths.rotate_left(start);
        let copy_size = message.encode(self.limits)?.len().saturating_add(128) as u64;
        let mut sent = false;
        for path in paths {
            if sent && !self.multipath.charge_control_replication(copy_size) {
                break;
            }
            if self
                .send_raw_message_on_priority(path, message.clone(), WirePriority::RequiredControl)
                .await
                .is_ok()
            {
                sent = true;
            }
        }
        if sent {
            Ok(())
        } else {
            Err(SessionRuntimeError::PathClosed)
        }
    }

    async fn send_raw_message_on(
        &mut self,
        path_id: PathId,
        message: Message,
    ) -> Result<(), SessionRuntimeError> {
        self.send_raw_message_on_priority(path_id, message, WirePriority::Primary)
            .await
    }

    async fn send_raw_message_on_priority(
        &mut self,
        path_id: PathId,
        message: Message,
        priority: WirePriority,
    ) -> Result<(), SessionRuntimeError> {
        self.queue_path_write(path_id, message, priority, &mut None, &mut None)
    }

    fn path_queue_reserve(&self, bytes: usize) -> usize {
        // One backed-up Path cannot occupy both halves of a multipath Session's
        // writer allowance. A maximum-size legal datagram can still be sent.
        if self.path_io.len() <= 1 {
            0
        } else {
            (self.buffer_limit / 2).min(self.buffer_limit.saturating_sub(bytes))
        }
    }

    fn schedule_business_path(
        &mut self,
        direction: ScheduleDirection,
        bytes: usize,
        eligible: Option<&BTreeMap<PathId, u32>>,
    ) -> Result<crate::PathSchedule, SessionRuntimeError> {
        let charge = bytes.max(1);
        if self.writer_budget.available_permits() < charge {
            return Err(SessionRuntimeError::WireBudgetExhausted);
        }
        let required = charge + self.path_queue_reserve(charge);
        let mut blocked = false;
        let result = self
            .multipath
            .schedule_existing_writable(direction, bytes, eligible, |id| {
                let accept = self.path_io.get(&id).is_some_and(|io| {
                    io.sender.capacity() > RESERVED_PATH_CONTROL_SLOTS
                        && io.queue_budget.available_permits() >= required
                });
                blocked |= !accept;
                accept
            });
        match result {
            Err(MultipathError::NoSchedulablePath) if blocked => {
                Err(SessionRuntimeError::WireBudgetExhausted)
            }
            result => Ok(result?),
        }
    }

    fn queue_path_write(
        &mut self,
        path_id: PathId,
        message: Message,
        priority: WirePriority,
        udp: &mut Option<UdpWrite>,
        drain: &mut Option<oneshot::Sender<Result<(), SessionRuntimeError>>>,
    ) -> Result<(), SessionRuntimeError> {
        let path = self
            .path_io
            .get(&path_id)
            .ok_or(MultipathError::UnknownPath(path_id))?;
        let seq = path.next_frame_seq;
        let sender = path.sender.clone();
        let data_bytes = match &message {
            Message::StreamData(data) => Some(data.data.len()),
            Message::UdpDatagram(datagram) => Some(datagram.payload.len()),
            _ => None,
        };
        let business_charge = data_bytes.map(|size| size.max(1));
        // Even an empty datagram uses a business slot and one byte of credit.
        if let Some(bytes) = business_charge
            && (sender.capacity() <= RESERVED_PATH_CONTROL_SLOTS
                || path.queue_budget.available_permits() < bytes + self.path_queue_reserve(bytes))
        {
            return Err(SessionRuntimeError::WireBudgetExhausted);
        }
        let slot = sender.try_reserve().map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => SessionRuntimeError::WireBudgetExhausted,
            mpsc::error::TrySendError::Closed(_) => SessionRuntimeError::PathWrite {
                path_id,
                source: Box::new(SessionRuntimeError::PathClosed),
            },
        })?;
        let emission = match &message {
            Message::StreamData(data) if !data.data.is_empty() => {
                self.streams.get(&data.stream_id).map(|stream| {
                    RecordEmission::Stream(StreamEmission {
                        stream_id: data.stream_id,
                        completed_bytes: Arc::clone(&self.completed_stream_bytes),
                        intervals: Arc::clone(&stream.emitted),
                        range: AckRange {
                            start: data.offset,
                            end: data.offset + data.data.len() as u64 - 1,
                        },
                    })
                })
            }
            Message::SessionControl(control) => self
                .session_control_sender
                .get_pending(control.sequence)
                .map(|op| RecordEmission::Control(Arc::clone(&op.emitted))),
            Message::SessionControlCancel(control) => self
                .session_control_sender
                .get_pending(control.sequence)
                .map(|op| RecordEmission::Control(Arc::clone(&op.emitted))),
            Message::PathClose(_) => self
                .closing_paths
                .get(&path_id)
                .map(|closing| RecordEmission::Control(Arc::clone(&closing.emitted))),
            _ => None,
        };
        let payload = message.encode(self.limits)?;
        self.trace_frame(
            path_id,
            "send_attempt",
            &message,
            payload.len(),
            Some(seq),
            Some(priority),
        );
        let frame = PathFrame::new(
            message.frame_type(),
            FrameFlags::empty(),
            self.session_id,
            path_id,
            seq,
            payload,
            self.limits,
        )?;
        let wire_bytes =
            frame.encode(self.limits)?.len() + RECORD_ENVELOPE_HEADER_LEN + TRANSPORT_TAG_LEN;
        let (session_credit, path_credit) = if let Some(bytes) = business_charge {
            (
                Arc::clone(&self.writer_budget).try_acquire_many_owned(bytes as u32),
                Some(
                    Arc::clone(&path.queue_budget)
                        .try_acquire_many_owned(bytes as u32)
                        .map_err(|_| SessionRuntimeError::WireBudgetExhausted)?,
                ),
            )
        } else {
            (
                Arc::clone(&self.writer_control_budget).try_acquire_many_owned(wire_bytes as u32),
                None,
            )
        };
        let session_credit =
            session_credit.map_err(|_| SessionRuntimeError::WireBudgetExhausted)?;
        if !self
            .status_provider
            .try_reserve_wire(priority, wire_bytes as u64)
        {
            if let Some(diagnostics) = &self.diagnostics {
                diagnostics.history.log(DiagnosticLevel::Trace, "wire_budget_blocked", || serde_json::json!({
                    "session_id": self.session_id.to_string(), "path_id": path_id.to_string(),
                    "frame_type": message.frame_type() as u64, "wire_bytes": wire_bytes, "priority": format!("{priority:?}"),
                }));
            }
            return Err(SessionRuntimeError::WireBudgetExhausted);
        }
        self.path_io
            .get_mut(&path_id)
            .expect("reserved Path writer")
            .next_frame_seq = seq
            .checked_add(1)
            .ok_or(SessionRuntimeError::FrameSequenceExhausted)?;
        let credits = WriteCredits {
            session: Some(session_credit),
            path: path_credit,
            available: Arc::clone(&self.writer_available),
        };
        slot.send(PathWrite {
            frame,
            emission,
            data_bytes: data_bytes.unwrap_or_default() as u64,
            udp: udp.take(),
            drain: drain.take(),
            credits,
        });
        Ok(())
    }

    fn retained_outbound_bytes(&self) -> usize {
        self.buffer_limit
            .saturating_sub(self.send_budget.available_permits())
    }

    fn stream_snapshot(&self, id: StreamId) -> Option<StreamSnapshot> {
        let snapshot = self.stream_observations.get(&id)?;
        let mut snapshot = snapshot.clone();
        if let Some(stream) = self.streams.get(&id) {
            snapshot.reorder_buffer_bytes = stream.receive.buffered_bytes();
            snapshot.receive_window = stream
                .remote_receive_limit
                .saturating_sub(stream.next_send_offset);
            snapshot.state = match (stream.local_fin, stream.remote_fin, &self.role) {
                (true, true, _) => StreamState::Closed,
                (true, false, ActorRole::Ingress) | (false, true, ActorRole::Egress { .. }) => {
                    StreamState::IngressHalfClosed
                }
                (true, false, ActorRole::Egress { .. }) | (false, true, ActorRole::Ingress) => {
                    StreamState::EgressHalfClosed
                }
                _ => StreamState::Open,
            };
        }
        Some(snapshot)
    }

    fn update_path_snapshot(&self, target: &mut SessionSnapshot) {
        let path_quality = self
            .path_health
            .iter()
            .map(|(path_id, health)| {
                let loss_ppm = health
                    .retransmitted_controls
                    .saturating_mul(1_000_000)
                    .checked_div(health.sent_controls.max(1))
                    .unwrap_or(0)
                    .min(1_000_000) as u32;
                (
                    *path_id,
                    PathQualitySnapshot {
                        attribution: if *path_id == self.path_id {
                            self.diagnostics.as_ref().and_then(|context| context.attribution.clone())
                        } else {
                            health.attribution.clone()
                        },
                        rtt_ms: health.rtt_ms,
                        jitter_ms: health.jitter_ms,
                        loss_ppm,
                        throughput_bps: health.throughput_bps,
                        effective_capacity_bps: health.effective_capacity_bps,
                        upstream_effective_capacity_bps: health.upstream_effective_capacity_bps,
                        downstream_effective_capacity_bps: health.downstream_effective_capacity_bps,
                        upstream_throughput_bps: health.upstream_throughput_bps,
                        downstream_throughput_bps: health.downstream_throughput_bps,
                        control_pending: health.sender.pending_len(),
                        control_retransmissions: health.retransmitted_controls,
                        reordering_events: health.reordering_events,
                        exclusion_reason: health.exclusion_reason.or_else(|| self.multipath.quality_exclusion(*path_id).ok().flatten().map(|reason| match reason {
                            crate::PathQualityExclusionReason::IncrementalCapacityBelowOverhead => PathExclusionReason::IncrementalCapacityBelowOverhead,
                            crate::PathQualityExclusionReason::CongestionWindowExhausted => PathExclusionReason::CongestionWindowExhausted,
                        })),
                    },
                )
            })
            .collect();
        let lifecycle = self.multipath.lifecycle();
        let mut path_lifecycles = self.retired_path_states.clone();
        path_lifecycles.extend(lifecycle.path_observations());
        let path_states = path_lifecycles
            .iter()
            .map(|(id, path)| (*id, path.state))
            .collect();
        let (created_at_ms, last_change_at_ms) = lifecycle.session_timestamps();
        target.ready_paths = self.multipath.ready_path_count();
        target.ready_path_ids = self.multipath.ready_path_ids();
        target.path_states = path_states;
        target.path_lifecycles = path_lifecycles;
        target.state = lifecycle.session_state();
        target.created_at_ms = created_at_ms;
        target.last_change_at_ms = last_change_at_ms;
        target.degraded_paths = self.multipath.degraded_path_count();
        target.effective_capacity_bps = self.multipath.effective_capacity_bps();
        target.egress_aggregate_capacity_bps = self.egress_aggregate_capacity_bps;
        target.target_path_count = self.target_path_count;
        target.path_quality = path_quality;
        target.demand = self
            .demand_ewma_bps
            .keys()
            .map(|key| {
                (
                    key.clone(),
                    DemandSnapshot {
                        bytes_per_second: self.demand_last_bps.get(key).copied().unwrap_or(0),
                        ewma_bps: self.demand_ewma_bps.get(key).copied().unwrap_or(0),
                    },
                )
            })
            .collect();
    }

    fn update_summary(&self, target: &mut SessionSnapshot, closed: bool) {
        target.active_streams = self.streams.len();
        target.active_udp_associations = if matches!(self.role, ActorRole::Ingress) {
            self.ingress_udp.len()
        } else {
            self.visible_udp_workers
        };
        target.pending_session_controls = self.session_control_sender.pending_len();
        target.egress_status =
            self.latest_egress_status
                .as_ref()
                .map(|(report, received)| {
                    let age_ms = report.sample_age_ms.saturating_add(
                        received.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
                    );
                    EgressStatusObservation {
                        report: report.clone(),
                        age_ms,
                        fresh: age_ms <= report.expires_after_ms,
                    }
                });
        target.pending_stream_opens = self.pending_ingress.len() + self.opening_tasks.len();
        target.retained_outbound_bytes = self.retained_outbound_bytes();
        target.bytes_sent = self.bytes_sent;
        target.bytes_received = self.bytes_received;
        target.closed = closed;
        target.trust_failure = self.trust_failure;
    }

    #[cfg(test)]
    fn current_snapshot(&self, closed: bool) -> SessionSnapshot {
        let mut snapshot = SessionSnapshot::initial(self.session_id, self.path_id);
        self.update_path_snapshot(&mut snapshot);
        self.update_summary(&mut snapshot, closed);
        snapshot.streams = self
            .stream_observations
            .keys()
            .filter_map(|id| self.stream_snapshot(*id).map(|stream| (*id, stream)))
            .collect();
        snapshot
    }

    fn publish_snapshot(&mut self, closed: bool) {
        let completed = std::mem::take(
            &mut *self
                .completed_stream_bytes
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        );
        for (stream_id, bytes) in completed {
            self.bytes_sent = self.bytes_sent.saturating_add(bytes);
            if let Some(stream) = self.stream_observations.get_mut(&stream_id) {
                stream.bytes_sent = stream.bytes_sent.saturating_add(bytes);
                self.changed_streams.insert(stream_id);
            }
        }
        let mut admission_changed = false;
        self.snapshots.send_modify(|snapshot| {
            let old = SessionAdmissionSummary::from(&*snapshot);
            if self.paths_changed || closed {
                self.update_path_snapshot(snapshot);
            }
            for id in &self.changed_streams {
                if let Some(stream) = self.stream_snapshot(*id) {
                    snapshot.streams.insert(*id, stream);
                } else {
                    snapshot.streams.remove(id);
                }
            }
            self.update_summary(snapshot, closed);
            admission_changed = old != SessionAdmissionSummary::from(&*snapshot);
        });
        self.paths_changed = false;
        self.changed_streams.clear();
        if admission_changed && let Some(observer) = &self.admission_observer {
            observer();
        }
    }

    fn record_demand(&mut self, key: Option<DemandKey>, bytes: u64) {
        let Some(key) = key else {
            return;
        };
        if bytes == 0 {
            return;
        }
        if !self.demand_bytes.contains_key(&key) && self.demand_bytes.len() >= MAX_DEMAND_KEYS {
            return;
        }
        let entry = self.demand_bytes.entry(key).or_insert(0);
        *entry = entry.saturating_add(bytes);
    }

    fn rotate_demand(&mut self, now: Instant) {
        let elapsed_ms = now
            .duration_since(self.demand_window_started)
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        if elapsed_ms < 1_000 {
            return;
        }
        let bytes = std::mem::take(&mut self.demand_bytes);
        for (key, value) in bytes {
            let bps = value.saturating_mul(8).saturating_mul(1_000) / elapsed_ms.max(1);
            if !self.demand_last_bps.contains_key(&key)
                && self.demand_last_bps.len() >= MAX_DEMAND_KEYS
                && let Some(oldest) = self.demand_last_bps.keys().next().cloned()
            {
                self.demand_last_bps.remove(&oldest);
                self.demand_ewma_bps.remove(&oldest);
            }
            self.demand_last_bps.insert(key.clone(), bps);
            let prior = self.demand_ewma_bps.get(&key).copied().unwrap_or(0);
            self.demand_ewma_bps
                .insert(key, prior.saturating_mul(3).saturating_add(bps) / 4);
        }
        while self.demand_ewma_bps.len() > MAX_DEMAND_KEYS {
            if let Some(oldest) = self.demand_ewma_bps.keys().next().cloned() {
                self.demand_ewma_bps.remove(&oldest);
                self.demand_last_bps.remove(&oldest);
            }
        }
        self.demand_window_started = now;
    }

    /// A terminal Session result closes every Path without attempting
    /// retransmission. Trust failures must not allow any Path to keep serving
    /// the retired Session while the Ingress constructs a fresh SessionID.
    async fn terminate_paths(&mut self) {
        for (_, path) in self.path_io.drain() {
            path.stop().await;
        }
        for path_id in self
            .multipath
            .path_states()
            .keys()
            .copied()
            .collect::<Vec<_>>()
        {
            let _ = self.multipath.mark_path_closed(path_id);
        }
        self.paths_changed = true;
        self.attached_paths.send_modify(BTreeSet::clear);
        for (path_id, health) in std::mem::take(&mut self.path_health) {
            let (reason, elapsed) = health
                .write_progress
                .failure
                .get()
                .copied()
                .unwrap_or((PathTerminationReason::SessionClosed, None));
            self.record_path_termination(path_id, &health, true, reason, elapsed);
        }
    }

    async fn cleanup(&mut self) {
        for id in self.stream_observations.keys().copied().collect::<Vec<_>>() {
            self.observe_closed(id, "session_closed", StreamState::Closed);
        }
        self.pending_udp.clear();
        for (_, waiters) in self.closing_udp.drain() {
            for waiter in waiters {
                let _ = waiter.send(Err(OpenUdpError::SessionClosed));
            }
        }
        for (_, pending) in self.pending_ingress.drain() {
            let _ = pending.reply.send(Err(OpenStreamError::SessionClosed));
        }
        for (_, pending) in self.pending_ingress_udp.drain() {
            let _ = pending.reply.send(Err(OpenUdpError::SessionClosed));
        }
        self.ingress_udp.clear();
        self.udp_workers.clear();
        self.visible_udp_workers = 0;
        self.udp_writes.clear();
        for (_, task) in self.opening_tasks.drain() {
            task.abort();
            let _ = task.await;
        }
        for (_, stream) in self.streams.drain() {
            let _ = stream.commands.try_send(StreamIoCommand::Reset);
            stream.task.abort();
            let _ = stream.task.await;
        }
        for (_, path) in self.path_io.drain() {
            path.stop().await;
        }
    }
}

impl Drop for SessionActor {
    fn drop(&mut self) {
        for task in self.opening_tasks.values() {
            task.abort();
        }
        for stream in self.streams.values() {
            stream.task.abort();
        }
    }
}

fn wall_clock_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_millis().min(u128::from(u64::MAX)) as u64
        })
}

async fn receive_command(
    commands: &mut Option<mpsc::Receiver<IngressCommand>>,
) -> Option<IngressCommand> {
    match commands {
        Some(commands) => commands.recv().await,
        None => pending().await,
    }
}

async fn shutdown_session(
    commands: &mpsc::Sender<IngressCommand>,
    task: Option<&mut JoinHandle<Result<SessionSnapshot, SessionRuntimeError>>>,
) -> Result<SessionSnapshot, SessionRuntimeError> {
    let task = task.ok_or(SessionRuntimeError::PathClosed)?;
    let graceful = async {
        commands
            .send(IngressCommand::Shutdown)
            .await
            .map_err(|_| SessionRuntimeError::PathClosed)?;
        (&mut *task)
            .await
            .map_err(|error| SessionRuntimeError::Task(error.to_string()))?
    };
    match tokio::time::timeout(SESSION_SHUTDOWN_TIMEOUT, graceful).await {
        Ok(result) => result,
        Err(_) => {
            task.abort();
            let _ = task.await;
            Err(SessionRuntimeError::ShutdownTimeout)
        }
    }
}

async fn send_path_command(
    commands: &mpsc::Sender<IngressCommand>,
    path_id: PathId,
    close: bool,
) -> Result<(), SessionRuntimeError> {
    let (reply, result) = oneshot::channel();
    commands
        .send(IngressCommand::PathControl {
            path_id,
            close,
            reply,
        })
        .await
        .map_err(|_| SessionRuntimeError::PathClosed)?;
    result.await.map_err(|_| SessionRuntimeError::PathClosed)?
}

async fn send_udp_close(
    commands: &mpsc::Sender<IngressCommand>,
    association_id: u64,
) -> Result<(), OpenUdpError> {
    let (reply, result) = oneshot::channel();
    commands
        .send(IngressCommand::CloseUdp {
            association_id,
            reply,
        })
        .await
        .map_err(|_| OpenUdpError::SessionClosed)?;
    result.await.map_err(|_| OpenUdpError::SessionClosed)?
}

fn target_flags(target: &TargetEndpoint) -> u64 {
    let mut flags = 0;
    if !target.hostname.is_empty() {
        flags |= 1;
    }
    if !target.resolved_addresses.is_empty() {
        flags |= 2;
    }
    flags
}

fn session_control_flow(
    control: &SessionControl,
    limits: ProtocolLimits,
) -> Result<Option<SessionControlFlow>, SessionRuntimeError> {
    let message = Message::decode(control.frame_type, &control.payload, limits)?;
    Ok(match message {
        Message::StreamOpen(value) => Some(SessionControlFlow::Stream(value.stream_id)),
        Message::StreamOpenOk(value) => Some(SessionControlFlow::Stream(value.stream_id)),
        Message::StreamOpenErr(value) => Some(SessionControlFlow::Stream(value.stream_id)),
        Message::StreamAck(value) => Some(SessionControlFlow::Stream(value.stream_id)),
        Message::StreamWindow(value) => Some(SessionControlFlow::Stream(value.stream_id)),
        Message::StreamFin(value) => Some(SessionControlFlow::Stream(value.stream_id)),
        Message::StreamRst(value) => Some(SessionControlFlow::Stream(value.stream_id)),
        Message::UdpOpen(value) => Some(SessionControlFlow::Udp(value.association_id)),
        Message::UdpOpenOk(value) => Some(SessionControlFlow::Udp(value.association_id)),
        Message::UdpOpenErr(value) => Some(SessionControlFlow::Udp(value.association_id)),
        Message::UdpClose(value) => Some(SessionControlFlow::Udp(value.association_id)),
        _ => None,
    })
}

fn runtime_buffer_limit(ready: &pathchord_core::PathReady) -> Result<usize, SessionRuntimeError> {
    usize::try_from(ready.max_session_buffering)
        .ok()
        .filter(|limit| *limit > 0 && *limit <= ProtocolLimits::HARD_MAX_SESSION_BUFFERING)
        .ok_or(SessionRuntimeError::InvalidRuntimeLimit)
}

async fn run_stream_io(
    stream_id: StreamId,
    io: BoxedSessionStream,
    mut commands: mpsc::Receiver<StreamIoCommand>,
    events: mpsc::Sender<StreamEvent>,
    send_budget: Arc<Semaphore>,
    chunk_size: usize,
    egress_target: bool,
) {
    let (read, mut write) = split(io);
    let mut read_future = Box::pin(stream_read_loop(
        stream_id,
        read,
        events.clone(),
        send_budget,
        chunk_size,
    ));
    let mut local_done = false;
    let mut remote_done = false;
    loop {
        tokio::select! {
            () = &mut read_future, if !local_done => {
                local_done = true;
                if remote_done {
                    break;
                }
            }
            command = commands.recv() => {
                match command {
                    Some(StreamIoCommand::Data { bytes, permits }) => {
                        let result = if egress_target {
                            write_with_idle_timeout(&mut write, &bytes).await
                        } else {
                            write.write_all(&bytes).await
                        };
                        if let Err(error) = result {
                            drop(permits);
                            let _ = events.send(StreamEvent::IoFailed {
                                stream_id,
                                operation: "write",
                                kind: error.kind(),
                                reason: error.to_string(),
                            }).await;
                            break;
                        }
                        let length = bytes.len();
                        drop(permits);
                        if events.send(StreamEvent::Delivered {
                            stream_id,
                            bytes: length,
                        }).await.is_err() {
                            break;
                        }
                    }
                    Some(StreamIoCommand::Fin) => {
                        let shutdown_result = if egress_target {
                            tokio::time::timeout(TARGET_WRITE_TIMEOUT, write.shutdown()).await
                                .unwrap_or_else(|_| Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "target shutdown timed out")))
                        } else {
                            write.shutdown().await
                        };
                        if let Err(error) = shutdown_result {
                            let _ = events.send(StreamEvent::IoFailed {
                                stream_id,
                                operation: "shutdown",
                                kind: error.kind(),
                                reason: error.to_string(),
                            }).await;
                            break;
                        }
                        remote_done = true;
                        if local_done {
                            break;
                        }
                    }
                    Some(StreamIoCommand::Reset) | None => break,
                }
            }
        }
    }
    let _ = events.send(StreamEvent::Finished { stream_id }).await;
}

async fn write_with_idle_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut bytes: &[u8],
) -> std::io::Result<()> {
    while !bytes.is_empty() {
        let written = tokio::time::timeout(TARGET_WRITE_TIMEOUT, writer.write(bytes))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "target write timed out")
            })??;
        if written == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[written..];
    }
    Ok(())
}

async fn stream_read_loop(
    stream_id: StreamId,
    mut read: ReadHalf<BoxedSessionStream>,
    events: mpsc::Sender<StreamEvent>,
    send_budget: Arc<Semaphore>,
    chunk_size: usize,
) {
    loop {
        let mut data = vec![0_u8; chunk_size];
        let read_count = match read.read(&mut data).await {
            Ok(count) => count,
            Err(error) => {
                let _ = events
                    .send(StreamEvent::IoFailed {
                        stream_id,
                        operation: "read",
                        kind: error.kind(),
                        reason: error.to_string(),
                    })
                    .await;
                return;
            }
        };
        if read_count == 0 {
            let _ = events.send(StreamEvent::LocalFin { stream_id }).await;
            return;
        }
        data.truncate(read_count);
        let Ok(used) = Arc::clone(&send_budget)
            .acquire_many_owned(read_count as u32)
            .await
        else {
            return;
        };
        if events
            .send(StreamEvent::Data {
                stream_id,
                data,
                permit: used,
            })
            .await
            .is_err()
        {
            return;
        }
    }
}

#[cfg(test)]
#[path = "runtime_alignment_tests.rs"]
mod alignment_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CompleteFrameTransport;
    use crate::{
        AuthorizationState, EgressPathAdmissionConfig, IngressPathAdmissionConfig,
        PathAdmissionOutcome, PathAuthorization, accept_path, dial_path,
    };
    use pathchord_core::PathReady;
    use pathchord_noise::{StaticKeypair, generate_static_keypair};
    use std::net::IpAddr;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, copy};

    pub(super) fn keys() -> (StaticKeypair, StaticKeypair) {
        (
            generate_static_keypair().expect("Ingress key"),
            generate_static_keypair().expect("Egress key"),
        )
    }

    pub(super) fn ingress_config() -> IngressPathAdmissionConfig {
        IngressPathAdmissionConfig {
            egress_identity: b"PathChord/wire-v1/egress/runtime-egress".to_vec(),
            egress_id: b"runtime-egress".to_vec(),
            ingress_id: b"runtime-ingress".to_vec(),
            session_id: SessionId::new(0x1234),
            path_id: PathId::new(0x5678),
            offered_capabilities: CAPABILITY_TCP_STREAM | CAPABILITY_UDP_SESSION,
            required_capabilities: 1,
            replication_budget_bytes_per_second: 8 * 1024 * 1024,
            local_limits: ProtocolLimits::default(),
        }
    }

    pub(super) fn egress_config() -> EgressPathAdmissionConfig {
        EgressPathAdmissionConfig {
            egress_identity: b"PathChord/wire-v1/egress/runtime-egress".to_vec(),
            egress_id: b"runtime-egress".to_vec(),
            required_capabilities: 1,
            supported_capabilities: CAPABILITY_TCP_STREAM | CAPABILITY_UDP_SESSION,
            max_replication_budget_bytes_per_second: 8 * 1024 * 1024,
            local_limits: ProtocolLimits::default(),
            ready_limits: PathReady {
                max_frame_payload: 4096,
                max_control_payload: 1024,
                max_session_buffering: 64 * 1024,
            },
        }
    }

    pub(super) fn authorization(ingress: &StaticKeypair) -> PathAuthorization {
        PathAuthorization {
            ingress_id: b"runtime-ingress".to_vec(),
            public_key: *ingress.public(),
            state: AuthorizationState::Enabled,
            generation: 3,
        }
    }

    async fn admitted_pair() -> (
        IngressAdmittedPath<DuplexStream>,
        EgressAdmittedPath<DuplexStream>,
    ) {
        admitted_pair_with_classes(false).await
    }

    #[tokio::test]
    async fn duplicate_authenticated_record_does_not_stop_the_path_reader() {
        let (ingress, egress) = admitted_pair().await;
        let session_id = ingress.session_id();
        let path_id = ingress.path_id();
        let (mut ingress_io, mut send_noise) = ingress.into_transport().into_parts();
        let (egress_io, receive_noise) = egress.into_transport().into_parts();
        let limits = ProtocolLimits::default();
        let (events_tx, mut events) = mpsc::channel(8);
        let reader_task = tokio::spawn(record_reader_loop(
            path_id,
            RecordReader {
                io: egress_io,
                noise: Some(Arc::new(Mutex::new(receive_noise))),
                limits,
            },
            events_tx,
        ));

        let mut seal = |value: u64| {
            let nonce = send_noise.next_send_nonce().unwrap();
            let message = Message::Heartbeat(Heartbeat { control_seq: value });
            let frame = PathFrame::new(
                message.frame_type(),
                FrameFlags::empty(),
                session_id,
                path_id,
                nonce,
                message.encode(limits).unwrap(),
                limits,
            )
            .unwrap();
            send_noise.seal_frame(&frame, limits).unwrap().encode()
        };
        let first = seal(10);
        let second = seal(11);
        ingress_io.write_all(&first).await.unwrap();
        ingress_io.write_all(&first).await.unwrap();
        ingress_io.write_all(&second).await.unwrap();
        for expected in [10, 11] {
            let Some(PathEvent::Frame { frame, .. }) = events.recv().await else {
                panic!("duplicate unexpectedly stopped reader");
            };
            assert_eq!(
                Message::decode(frame.header().frame_type(), frame.payload(), limits).unwrap(),
                Message::Heartbeat(Heartbeat {
                    control_seq: expected
                })
            );
        }
        drop(ingress_io);
        assert!(matches!(
            events.recv().await,
            Some(PathEvent::Closed { .. })
        ));
        reader_task.await.unwrap();
    }

    #[tokio::test]
    async fn reordered_data_fin_waits_for_all_preceding_bytes() {
        let (path, _peer) = admitted_pair().await;
        let session_id = path.session_id();
        let path_id = path.path_id();
        let ready = path.limits().clone();
        let initial = SessionSnapshot::initial(session_id, path_id);
        let (snapshots, _) = watch::channel(initial);
        let mut actor = SessionActor::new(
            path.into_transport(),
            SessionActorInit {
                diagnostics: None,
                role: ActorRole::Ingress,
                udp_factory: None,
                session_id,
                path_id,
                ready,
                commands: None,
                snapshots,
                egress_status: Default::default(),
                status_provider: None,
                capabilities: 0,
                session_replication_budget_bytes: 8 * 1024 * 1024,
                target_open_slots: None,
            },
        )
        .unwrap();
        let stream_id = StreamId::new(1).unwrap();
        let (io, mut target) = duplex(1024);
        actor
            .spawn_active_stream(
                stream_id,
                Box::new(io),
                None,
                None,
                FlowReplicationBudget::unlimited(8 * 1024 * 1024),
            )
            .unwrap();
        actor
            .handle_stream_data(
                path_id,
                StreamData {
                    stream_id,
                    offset: 3,
                    flags: STREAM_FLAG_FIN,
                    data: b"def".to_vec(),
                },
            )
            .await
            .unwrap();
        let mut byte = [0_u8; 1];
        assert!(
            tokio::time::timeout(Duration::from_millis(20), target.read(&mut byte))
                .await
                .is_err()
        );
        actor
            .handle_stream_data(
                path_id,
                StreamData {
                    stream_id,
                    offset: 0,
                    flags: 0,
                    data: b"abc".to_vec(),
                },
            )
            .await
            .unwrap();
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), target.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, b"abcdef");
        actor.cleanup().await;
    }

    #[tokio::test]
    async fn future_stream_ack_does_not_release_retained_data() {
        let (path, _peer) = admitted_pair().await;
        let session_id = path.session_id();
        let path_id = path.path_id();
        let ready = path.limits().clone();
        let initial = SessionSnapshot::initial(session_id, path_id);
        let (snapshots, _) = watch::channel(initial);
        let mut actor = SessionActor::new(
            path.into_transport(),
            SessionActorInit {
                diagnostics: None,
                role: ActorRole::Ingress,
                udp_factory: None,
                session_id,
                path_id,
                ready,
                commands: None,
                snapshots,
                egress_status: Default::default(),
                status_provider: None,
                capabilities: 0,
                session_replication_budget_bytes: 8 * 1024 * 1024,
                target_open_slots: None,
            },
        )
        .unwrap();
        let stream_id = StreamId::new(1).unwrap();
        let (io, _peer) = duplex(1024);
        actor
            .spawn_active_stream(
                stream_id,
                Box::new(io),
                None,
                None,
                FlowReplicationBudget::unlimited(8 * 1024 * 1024),
            )
            .unwrap();
        let permit = actor.send_budget.clone().try_acquire_many_owned(5).unwrap();
        actor
            .queue_stream_data(stream_id, b"hello".to_vec(), permit)
            .await
            .unwrap();
        actor.flush_stream(stream_id).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while actor.streams[&stream_id].emitted.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            *actor.streams[&stream_id].emitted.lock().unwrap(),
            [AckRange { start: 0, end: 4 }]
        );
        assert_eq!(actor.streams[&stream_id].retained.len(), 1);
        assert!(matches!(
            actor
                .handle_stream_ack(StreamAck {
                    stream_id,
                    ranges: vec![AckRange { start: 0, end: 5 }],
                })
                .await,
            Err(SessionRuntimeError::SessionTrustFailure)
        ));
        assert_eq!(actor.streams[&stream_id].retained.len(), 1);
        actor
            .handle_stream_ack(StreamAck {
                stream_id,
                ranges: vec![AckRange { start: 0, end: 4 }],
            })
            .await
            .unwrap();
        assert!(actor.streams[&stream_id].retained.is_empty());
        actor.cleanup().await;
    }

    #[tokio::test]
    async fn future_stream_ack_closes_every_path_and_publishes_trust_failure() {
        let (ingress_path, egress_path) = admitted_pair().await;
        let session_id = ingress_path.session_id();
        let path_id = ingress_path.path_id();
        let ready = ingress_path.limits().clone();
        let (mut peer_io, mut peer_noise) = egress_path.into_transport().into_parts();
        let initial = SessionSnapshot::initial(session_id, path_id);
        let (snapshots, _snapshot_rx) = watch::channel(initial);
        let mut actor = SessionActor::new(
            ingress_path.into_transport(),
            SessionActorInit {
                diagnostics: None,
                role: ActorRole::Ingress,
                udp_factory: None,
                session_id,
                path_id,
                ready,
                commands: None,
                snapshots,
                egress_status: Default::default(),
                status_provider: None,
                capabilities: 0,
                session_replication_budget_bytes: 8 * 1024 * 1024,
                target_open_slots: None,
            },
        )
        .unwrap();
        let stream_id = StreamId::new(1).unwrap();
        let (io, _target) = duplex(1024);
        actor
            .spawn_active_stream(
                stream_id,
                Box::new(io),
                None,
                None,
                FlowReplicationBudget::unlimited(8 * 1024 * 1024),
            )
            .unwrap();
        let demand_key = DemandKey {
            rule_id: "rule-a".into(),
            policy_id: "policy-a".into(),
            traffic_class: Some("interactive".into()),
        };
        actor.streams.get_mut(&stream_id).unwrap().demand_key = Some(demand_key.clone());
        let permit = actor.send_budget.clone().try_acquire_many_owned(5).unwrap();
        actor
            .queue_stream_data(stream_id, b"hello".to_vec(), permit)
            .await
            .unwrap();
        actor.flush_stream(stream_id).await.unwrap();
        actor.demand_window_started = Instant::now() - Duration::from_secs(1);
        actor.rotate_demand(Instant::now());
        let demand_snapshot = actor.current_snapshot(false);
        let demand = demand_snapshot
            .demand
            .get(&demand_key)
            .expect("bounded demand key");
        assert!(demand.bytes_per_second > 0);
        assert!(demand.ewma_bps > 0);

        let task = tokio::spawn(actor.run());
        let inner = Message::StreamAck(StreamAck {
            stream_id,
            ranges: vec![AckRange { start: 0, end: 5 }],
        });
        let message = Message::SessionControl(SessionControl {
            sequence: 0,
            depends_on: None,
            frame_type: inner.frame_type(),
            eligible_paths: Vec::new(),
            payload: inner.encode(ProtocolLimits::default()).unwrap(),
        });
        let limits = ProtocolLimits::default();
        let frame = PathFrame::new(
            message.frame_type(),
            FrameFlags::empty(),
            session_id,
            path_id,
            peer_noise.next_send_nonce().unwrap(),
            message.encode(limits).unwrap(),
            limits,
        )
        .unwrap();
        peer_io
            .write_all(&peer_noise.seal_frame(&frame, limits).unwrap().encode())
            .await
            .unwrap();

        let snapshot = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("trust failure should terminate the Session")
            .expect("Session task should not panic")
            .expect_err("trust failure must be surfaced to the Session owner");
        assert!(
            matches!(snapshot, SessionRuntimeError::SessionTrustFailure),
            "unexpected terminal error: {snapshot:?}"
        );
        let snapshot = _snapshot_rx.borrow().clone();
        assert!(snapshot.closed);
        assert!(snapshot.trust_failure);
        assert_eq!(snapshot.ready_paths, 0);
        assert!(snapshot.ready_path_ids.is_empty());
        assert!(
            snapshot
                .path_states
                .values()
                .all(|state| *state == pathchord_core::PathState::Closed)
        );
    }

    #[tokio::test]
    async fn overlapping_retransmissions_ack_only_after_all_unique_bytes_are_buffered() {
        let (path, mut peer) = admitted_pair().await;
        let session_id = path.session_id();
        let path_id = path.path_id();
        let ready = path.limits().clone();
        let initial = SessionSnapshot::initial(session_id, path_id);
        let (snapshots, _) = watch::channel(initial);
        let mut actor = SessionActor::new(
            path.into_transport(),
            SessionActorInit {
                diagnostics: None,
                role: ActorRole::Ingress,
                udp_factory: None,
                session_id,
                path_id,
                ready,
                commands: None,
                snapshots,
                egress_status: Default::default(),
                status_provider: None,
                capabilities: 0,
                session_replication_budget_bytes: 8 * 1024 * 1024,
                target_open_slots: None,
            },
        )
        .unwrap();
        actor.inbound_budget = Arc::new(Semaphore::new(10));
        let id = StreamId::new(1).unwrap();
        let (io, mut target) = duplex(1024);
        actor
            .spawn_active_stream(
                id,
                Box::new(io),
                None,
                None,
                FlowReplicationBudget::unlimited(8 * 1024 * 1024),
            )
            .unwrap();
        for (offset, bytes, ack_end) in [
            (2, b"cd".as_slice(), 3),
            (6, b"gh".as_slice(), 7),
            (2, b"cd".as_slice(), 3),
            (0, b"abcdefghij".as_slice(), 9),
        ] {
            actor
                .handle_stream_data(
                    path_id,
                    StreamData {
                        stream_id: id,
                        offset,
                        flags: 0,
                        data: bytes.to_vec(),
                    },
                )
                .await
                .unwrap();
            let frame = peer.transport_mut().receive_frame().await.unwrap().unwrap();
            let Message::SessionControl(control) = Message::decode(
                frame.header().frame_type(),
                frame.payload(),
                ProtocolLimits::default(),
            )
            .unwrap() else {
                panic!("expected reliable Stream ACK");
            };
            let Message::StreamAck(ack) = Message::decode(
                control.frame_type,
                &control.payload,
                ProtocolLimits::default(),
            )
            .unwrap() else {
                panic!("expected Stream ACK");
            };
            assert_eq!(
                ack.ranges,
                [AckRange {
                    start: offset,
                    end: ack_end
                }]
            );
            if offset == 2 {
                assert!(actor.inbound_budget.available_permits() >= 6);
            }
        }
        assert_eq!(actor.session_received_total, 10);
        assert!(actor.streams.contains_key(&id));
        let mut bytes = [0_u8; 10];
        tokio::time::timeout(Duration::from_secs(1), target.read_exact(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes, b"abcdefghij");
        actor.cleanup().await;
    }

    #[tokio::test]
    async fn shared_session_keeps_independent_replication_policies() {
        for _reverse in [false, true] {
            let (path, _peer) = admitted_pair().await;
            let session_id = path.session_id();
            let path_id = path.path_id();
            let ready = path.limits().clone();
            let initial = SessionSnapshot {
                session_id,
                path_id,
                ready_paths: 1,
                ready_path_ids: vec![path_id],
                path_states: BTreeMap::from([(path_id, pathchord_core::PathState::Active)]),
                path_lifecycles: BTreeMap::new(),
                state: pathchord_core::SessionState::Active,
                created_at_ms: None,
                last_change_at_ms: None,
                degraded_paths: 0,
                effective_capacity_bps: 0,
                egress_aggregate_capacity_bps: 0,
                target_path_count: 1,
                path_quality: BTreeMap::new(),
                demand: BTreeMap::new(),
                active_streams: 0,
                active_udp_associations: 0,
                pending_session_controls: 0,
                egress_status: None,
                streams: BTreeMap::new(),
                pending_stream_opens: 0,
                retained_outbound_bytes: 0,
                bytes_sent: 0,
                bytes_received: 0,
                closed: false,
                trust_failure: false,
            };
            let (snapshots, _) = watch::channel(initial);
            let mut actor = SessionActor::new(
                path.into_transport(),
                SessionActorInit {
                    diagnostics: None,
                    role: ActorRole::Ingress,
                    udp_factory: None,
                    session_id,
                    path_id,
                    ready,
                    commands: None,
                    snapshots,
                    egress_status: Default::default(),
                    status_provider: None,
                    capabilities: 0,
                    session_replication_budget_bytes: 8 * 1024 * 1024,
                    target_open_slots: None,
                },
            )
            .unwrap();
            let small = MultipathConfig {
                session_replication_budget_bytes: 1_000,
                default_stream_replication_budget_bytes: 500,
                class_replication_budget_bytes: BTreeMap::from([("a".to_owned(), 400)]),
                ..Default::default()
            };
            let large = MultipathConfig {
                session_replication_budget_bytes: 2_000,
                default_stream_replication_budget_bytes: 1_000,
                class_replication_budget_bytes: BTreeMap::from([
                    ("a".to_owned(), 800),
                    ("b".to_owned(), 1_700),
                ]),
                ..Default::default()
            };
            let small_budget = actor.flow_replication_budget(&small).unwrap();
            let large_budget = actor.flow_replication_budget(&large).unwrap();
            assert_eq!(small_budget.stream_bytes, 500);
            assert_eq!(small_budget.class_bytes, 500);
            assert_eq!(large_budget.stream_bytes, 1_000);
            assert_eq!(large_budget.class_bytes, 1_000);
            assert_eq!(
                actor.multipath.session_replication_budget_bytes(),
                8 * 1024 * 1024
            );
            actor.cleanup().await;
        }
    }
    async fn admitted_pair_with_classes(
        classes: bool,
    ) -> (
        IngressAdmittedPath<DuplexStream>,
        EgressAdmittedPath<DuplexStream>,
    ) {
        let (ingress_key, egress_key) = keys();
        let ingress_config = ingress_config();
        let egress_config = egress_config();
        let _ = classes;
        let authorization = authorization(&ingress_key);
        let (ingress_io, egress_io) = duplex(512 * 1024);
        let (ingress, egress) = tokio::join!(
            dial_path(
                ingress_io,
                ingress_key.private(),
                egress_key.public(),
                &ingress_config,
            ),
            accept_path(
                egress_io,
                egress_key.private(),
                &egress_config,
                &authorization,
            ),
        );
        let PathAdmissionOutcome::Ready(ingress) = ingress.expect("Ingress admission") else {
            panic!("Ingress Path should be ready");
        };
        let PathAdmissionOutcome::Ready(egress) = egress.expect("Egress admission") else {
            panic!("Egress Path should be ready");
        };
        (ingress, egress)
    }

    pub(super) async fn admitted_pair_for(
        ingress_key: &StaticKeypair,
        egress_key: &StaticKeypair,
        path_id: u128,
    ) -> (
        IngressAdmittedPath<DuplexStream>,
        EgressAdmittedPath<DuplexStream>,
    ) {
        let mut config = ingress_config();
        config.path_id = PathId::new(path_id);
        admit_duplex_pair(ingress_key, egress_key, config, duplex(512 * 1024)).await
    }

    async fn admit_duplex_pair(
        ingress_key: &StaticKeypair,
        egress_key: &StaticKeypair,
        ingress_config: IngressPathAdmissionConfig,
        (ingress_io, egress_io): (DuplexStream, DuplexStream),
    ) -> (
        IngressAdmittedPath<DuplexStream>,
        EgressAdmittedPath<DuplexStream>,
    ) {
        let egress_config = egress_config();
        let authorization = authorization(ingress_key);
        let (ingress, egress) = tokio::join!(
            dial_path(
                ingress_io,
                ingress_key.private(),
                egress_key.public(),
                &ingress_config,
            ),
            accept_path(
                egress_io,
                egress_key.private(),
                &egress_config,
                &authorization,
            ),
        );
        let PathAdmissionOutcome::Ready(ingress) = ingress.expect("Ingress admission") else {
            panic!("Ingress Path should be ready");
        };
        let PathAdmissionOutcome::Ready(egress) = egress.expect("Egress admission") else {
            panic!("Egress Path should be ready");
        };
        (ingress, egress)
    }

    struct DropNextWrite<S> {
        inner: S,
        drop_next: Arc<AtomicBool>,
    }

    struct DropAllWrites<S> {
        inner: S,
        drop_all: Arc<AtomicBool>,
    }

    struct FailWrites<S> {
        inner: S,
        fail: Arc<AtomicBool>,
        stall: bool,
        flush_only: bool,
    }

    impl<S> AsyncRead for DropAllWrites<S>
    where
        S: AsyncRead + Unpin,
    {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(context, buffer)
        }
    }

    impl<S> AsyncWrite for DropAllWrites<S>
    where
        S: AsyncWrite + Unpin,
    {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.drop_all.load(Ordering::Acquire) {
                return Poll::Ready(Ok(buffer.len()));
            }
            Pin::new(&mut self.inner).poll_write(context, buffer)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(context)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(context)
        }
    }

    impl<S> AsyncRead for DropNextWrite<S>
    where
        S: AsyncRead + Unpin,
    {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(context, buffer)
        }
    }

    impl<S> AsyncWrite for DropNextWrite<S>
    where
        S: AsyncWrite + Unpin,
    {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.drop_next.swap(false, Ordering::AcqRel) {
                return Poll::Ready(Ok(buffer.len()));
            }
            Pin::new(&mut self.inner).poll_write(context, buffer)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(context)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(context)
        }
    }

    impl<S> AsyncRead for FailWrites<S>
    where
        S: AsyncRead + Unpin,
    {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(context, buffer)
        }
    }

    impl<S> AsyncWrite for FailWrites<S>
    where
        S: AsyncWrite + Unpin,
    {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if !self.flush_only && self.fail.load(Ordering::Acquire) {
                if self.stall {
                    return Poll::Pending;
                }
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "test Path write failure",
                )));
            }
            Pin::new(&mut self.inner).poll_write(context, buffer)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.flush_only && self.fail.load(Ordering::Acquire) {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_flush(context)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(context)
        }
    }

    async fn admitted_pair_with_dropped_egress_write(
        drop_next: Arc<AtomicBool>,
    ) -> (
        IngressAdmittedPath<DuplexStream>,
        EgressAdmittedPath<DropNextWrite<DuplexStream>>,
    ) {
        let (ingress_key, egress_key) = keys();
        let ingress_config = ingress_config();
        let egress_config = egress_config();
        let authorization = authorization(&ingress_key);
        let (ingress_io, egress_io) = duplex(512 * 1024);
        let egress_io = DropNextWrite {
            inner: egress_io,
            drop_next,
        };
        let (ingress, egress) = tokio::join!(
            dial_path(
                ingress_io,
                ingress_key.private(),
                egress_key.public(),
                &ingress_config,
            ),
            accept_path(
                egress_io,
                egress_key.private(),
                &egress_config,
                &authorization,
            ),
        );
        let PathAdmissionOutcome::Ready(ingress) = ingress.expect("Ingress admission") else {
            panic!("Ingress Path should be ready");
        };
        let PathAdmissionOutcome::Ready(egress) = egress.expect("Egress admission") else {
            panic!("Egress Path should be ready");
        };
        (ingress, egress)
    }

    async fn admitted_pair_with_partition(
        drop_all: Arc<AtomicBool>,
    ) -> (
        IngressAdmittedPath<DuplexStream>,
        EgressAdmittedPath<DropAllWrites<DuplexStream>>,
    ) {
        let (ingress_key, egress_key) = keys();
        let ingress_config = ingress_config();
        let egress_config = egress_config();
        let authorization = authorization(&ingress_key);
        let (ingress_io, egress_io) = duplex(512 * 1024);
        let egress_io = DropAllWrites {
            inner: egress_io,
            drop_all,
        };
        let (ingress, egress) = tokio::join!(
            dial_path(
                ingress_io,
                ingress_key.private(),
                egress_key.public(),
                &ingress_config,
            ),
            accept_path(
                egress_io,
                egress_key.private(),
                &egress_config,
                &authorization,
            ),
        );
        let PathAdmissionOutcome::Ready(ingress) = ingress.expect("Ingress admission") else {
            panic!("Ingress Path should be ready");
        };
        let PathAdmissionOutcome::Ready(egress) = egress.expect("Egress admission") else {
            panic!("Egress Path should be ready");
        };
        (ingress, egress)
    }

    async fn admitted_pair_for_with_dropped_ingress_write(
        ingress_key: &StaticKeypair,
        egress_key: &StaticKeypair,
        path_id: u128,
        drop_next: Arc<AtomicBool>,
    ) -> (
        IngressAdmittedPath<DropNextWrite<DuplexStream>>,
        EgressAdmittedPath<DuplexStream>,
    ) {
        let mut ingress_config = ingress_config();
        ingress_config.path_id = PathId::new(path_id);
        let egress_config = egress_config();
        let authorization = authorization(ingress_key);
        let (ingress_io, egress_io) = duplex(512 * 1024);
        let ingress_io = DropNextWrite {
            inner: ingress_io,
            drop_next,
        };
        let (ingress, egress) = tokio::join!(
            dial_path(
                ingress_io,
                ingress_key.private(),
                egress_key.public(),
                &ingress_config,
            ),
            accept_path(
                egress_io,
                egress_key.private(),
                &egress_config,
                &authorization,
            ),
        );
        let PathAdmissionOutcome::Ready(ingress) = ingress.expect("Ingress admission") else {
            panic!("Ingress Path should be ready");
        };
        let PathAdmissionOutcome::Ready(egress) = egress.expect("Egress admission") else {
            panic!("Egress Path should be ready");
        };
        (ingress, egress)
    }

    async fn admitted_pair_for_with_failing_egress_write(
        ingress_key: &StaticKeypair,
        egress_key: &StaticKeypair,
        path_id: u128,
        fail: Arc<AtomicBool>,
        stall: bool,
        flush_only: bool,
    ) -> (
        IngressAdmittedPath<DuplexStream>,
        EgressAdmittedPath<FailWrites<DuplexStream>>,
    ) {
        let mut ingress_config = ingress_config();
        ingress_config.path_id = PathId::new(path_id);
        let egress_config = egress_config();
        let authorization = authorization(ingress_key);
        let (ingress_io, egress_io) = duplex(512 * 1024);
        let egress_io = FailWrites {
            inner: egress_io,
            fail,
            stall,
            flush_only,
        };
        let (ingress, egress) = tokio::join!(
            dial_path(
                ingress_io,
                ingress_key.private(),
                egress_key.public(),
                &ingress_config,
            ),
            accept_path(
                egress_io,
                egress_key.private(),
                &egress_config,
                &authorization,
            ),
        );
        let PathAdmissionOutcome::Ready(ingress) = ingress.expect("Ingress admission") else {
            panic!("Ingress Path should be ready");
        };
        let PathAdmissionOutcome::Ready(egress) = egress.expect("Egress admission") else {
            panic!("Egress Path should be ready");
        };
        (ingress, egress)
    }

    pub(super) fn target(name: &str) -> TargetEndpoint {
        TargetEndpoint {
            hostname: name.as_bytes().to_vec(),
            port: 443,
            resolved_addresses: Vec::<IpAddr>::new(),
        }
    }

    #[derive(Clone, Default)]
    pub(super) struct EchoFactory {
        tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    }

    impl EchoFactory {
        pub(super) async fn join(&self) {
            let tasks = std::mem::take(&mut *self.tasks.lock().expect("echo task lock"));
            for task in tasks {
                task.await.expect("echo task");
            }
        }

        pub(super) fn opened_count(&self) -> usize {
            self.tasks.lock().expect("echo task lock").len()
        }
    }

    #[async_trait]
    impl EgressStreamFactory for EchoFactory {
        async fn open(
            &self,
            _target: TargetEndpoint,
        ) -> Result<BoxedSessionStream, EgressStreamOpenError> {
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

    #[derive(Debug)]
    struct SwitchableStatus(AtomicBool);

    impl EgressStatusProvider for SwitchableStatus {
        fn sample(&self) -> EgressStatusSample {
            let mut sample = StaticEgressStatusProvider(EgressStatusConfig::default()).sample();
            if !self.0.load(Ordering::Acquire) {
                sample.service_state = EgressServiceState::Degraded;
                sample.admission_allowed = false;
                sample.admission_reason = AdmissionReason::ResourceLimit;
                sample.effective_capacity_bps = 0;
                sample.capacity_state = CapacityState::Stale;
            }
            sample
        }
    }

    struct RejectFactory;

    #[async_trait]
    impl EgressStreamFactory for RejectFactory {
        async fn open(
            &self,
            _target: TargetEndpoint,
        ) -> Result<BoxedSessionStream, EgressStreamOpenError> {
            Err(EgressStreamOpenError::new(
                ErrorClass::TargetFailure,
                b"target refused".to_vec(),
            ))
        }
    }

    #[tokio::test]
    async fn public_runtime_carries_echo_payload_and_half_close() {
        let (ingress_path, egress_path) = admitted_pair().await;
        let factory = EchoFactory::default();
        let egress_factory = factory.clone();
        let egress =
            tokio::spawn(async move { run_egress_session(egress_path, egress_factory).await });
        let ingress = IngressSessionHandle::start(ingress_path).expect("Ingress runtime");
        let mut stream = ingress
            .open_tcp(target("echo.test"))
            .await
            .expect("open Stream");

        let payload = vec![0x5a; 48 * 1024];
        stream.write_all(&payload).await.expect("write payload");
        stream.shutdown().await.expect("half close");
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.expect("read echo");
        assert_eq!(echoed, payload);

        let ingress_snapshot = ingress.shutdown().await.expect("Ingress shutdown");
        assert!(ingress_snapshot.closed);
        let egress_snapshot = egress.await.expect("Egress task").expect("Egress runtime");
        assert!(egress_snapshot.closed);
        assert_eq!(egress_snapshot.bytes_received, payload.len() as u64);
        factory.join().await;
    }

    #[tokio::test(start_paused = true)]
    async fn existing_stream_keeps_transferring_when_egress_denies_new_admission() {
        let (ingress_path, egress_path) = admitted_pair().await;
        let factory = EchoFactory::default();
        let status = Arc::new(SwitchableStatus(AtomicBool::new(true)));
        let egress = EgressSessionHandle::start_inner(
            egress_path,
            factory.clone(),
            Some(Arc::new(EchoUdpFactory)),
            EgressStatusConfig::default(),
            Some(status.clone()),
            None,
            None,
        )
        .unwrap();
        let ingress = IngressSessionHandle::start(ingress_path).unwrap();
        let mut stream = ingress.open_tcp(target("existing.test")).await.unwrap();
        stream.write_all(b"before").await.unwrap();
        let mut before = [0; 6];
        stream.read_exact(&mut before).await.unwrap();
        assert_eq!(&before, b"before");
        let mut udp = ingress.open_udp(target("existing-udp.test")).await.unwrap();
        udp.send(b"before-udp".to_vec()).await.unwrap();
        assert_eq!(udp.receive().await.unwrap(), b"before-udp");

        status.0.store(false, Ordering::Release);
        for _ in 0..20 {
            tokio::time::advance(Duration::from_millis(250)).await;
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            if ingress
                .snapshot()
                .egress_status
                .is_some_and(|value| !value.report.admission_allowed)
            {
                break;
            }
        }
        assert!(
            ingress
                .snapshot()
                .egress_status
                .is_some_and(|value| !value.report.admission_allowed),
            "Ingress must observe the denial before testing the existing Stream"
        );
        assert!(!ingress.snapshot().closed);
        assert!(!factory.tasks.lock().unwrap()[0].is_finished());
        stream.write_all(b"after").await.unwrap();
        let mut after = [0; 5];
        tokio::time::timeout(Duration::from_secs(1), stream.read_exact(&mut after))
            .await
            .expect("existing Stream must continue")
            .expect("existing Stream must remain open");
        assert_eq!(&after, b"after");
        udp.send(b"after-udp".to_vec()).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), udp.receive())
                .await
                .expect("existing UDP Association must continue")
                .unwrap(),
            b"after-udp"
        );
        udp.close().await.unwrap();

        assert!(matches!(
            ingress.open_tcp(target("new-tcp.test")).await,
            Err(OpenStreamError::ResourceLimit)
        ));
        assert!(matches!(
            ingress.open_udp(target("new-udp.test")).await,
            Err(OpenUdpError::ResourceLimit)
        ));
        assert_eq!(factory.tasks.lock().unwrap().len(), 1);
        assert!(!ingress.snapshot().closed);

        status.0.store(true, Ordering::Release);
        for _ in 0..20 {
            tokio::time::advance(Duration::from_millis(250)).await;
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            if ingress
                .snapshot()
                .egress_status
                .is_some_and(|value| value.report.admission_allowed)
            {
                break;
            }
        }
        assert!(
            ingress
                .snapshot()
                .egress_status
                .is_some_and(|value| value.report.admission_allowed)
        );
        let mut recovered = ingress.open_tcp(target("recovered.test")).await.unwrap();
        recovered.write_all(b"recovered").await.unwrap();
        let mut recovered_echo = [0; 9];
        recovered.read_exact(&mut recovered_echo).await.unwrap();
        assert_eq!(&recovered_echo, b"recovered");
        recovered.shutdown().await.unwrap();
        recovered.read_to_end(&mut Vec::new()).await.unwrap();

        stream.shutdown().await.unwrap();
        stream.read_to_end(&mut Vec::new()).await.unwrap();
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
        factory.join().await;
    }

    #[tokio::test(start_paused = true)]
    async fn existing_stream_retransmits_lost_data_while_admission_is_denied() {
        let (ingress_key, egress_key) = keys();
        let drop_next = Arc::new(AtomicBool::new(false));
        let (ingress_path, egress_path) = admitted_pair_for_with_dropped_ingress_write(
            &ingress_key,
            &egress_key,
            0x5678,
            Arc::clone(&drop_next),
        )
        .await;
        let factory = EchoFactory::default();
        let status = Arc::new(SwitchableStatus(AtomicBool::new(true)));
        let egress = EgressSessionHandle::start_inner(
            egress_path,
            factory.clone(),
            None,
            EgressStatusConfig::default(),
            Some(status.clone()),
            None,
            None,
        )
        .unwrap();
        let ingress = IngressSessionHandle::start(ingress_path).unwrap();
        let mut stream = ingress.open_tcp(target("loss.test")).await.unwrap();
        status.0.store(false, Ordering::Release);
        for _ in 0..20 {
            tokio::time::advance(Duration::from_millis(250)).await;
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            if ingress
                .snapshot()
                .egress_status
                .is_some_and(|value| !value.report.admission_allowed)
            {
                break;
            }
        }
        assert!(
            ingress
                .snapshot()
                .egress_status
                .is_some_and(|value| !value.report.admission_allowed)
        );
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        drop_next.store(true, Ordering::Release);
        stream.write_all(b"lost-and-retried").await.unwrap();
        let mut reply = [0; 16];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut reply))
            .await
            .expect("lost data should be retransmitted")
            .unwrap();
        assert!(!drop_next.load(Ordering::Acquire));
        assert_eq!(&reply, b"lost-and-retried");
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            ingress
                .snapshot()
                .streams
                .values()
                .any(|value| value.retransmissions > 0)
        );

        stream.shutdown().await.unwrap();
        stream.read_to_end(&mut Vec::new()).await.unwrap();
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
        factory.join().await;
    }

    #[tokio::test(start_paused = true)]
    async fn strict_admission_waits_for_a_fresh_status_without_closing_the_session() {
        let (ingress_path, egress_path) = admitted_pair().await;
        let factory = EchoFactory::default();
        let ingress = IngressSessionHandle::start(ingress_path).unwrap();
        assert!(ingress.snapshot().egress_status.is_none());
        let policy = MultipathConfig {
            require_fresh_status_report: true,
            ..Default::default()
        };
        let paths = BTreeMap::from([(PathId::new(0x5678), 1)]);
        assert!(matches!(
            ingress
                .open_tcp_routed_with_config(target("strict.test"), paths.clone(), policy.clone())
                .await,
            Err(OpenStreamError::ResourceLimit)
        ));
        assert!(!ingress.snapshot().closed);
        assert!(ingress.snapshot().egress_status.is_none());
        let egress = EgressSessionHandle::start(egress_path, factory.clone()).unwrap();
        let mut stream = tokio::time::timeout(
            Duration::from_secs(2),
            ingress.open_tcp_routed_with_config(target("strict.test"), paths, policy),
        )
        .await
        .expect("the first status should unblock admission")
        .unwrap();
        stream.write_all(b"fresh").await.unwrap();
        let mut reply = [0; 5];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"fresh");
        stream.shutdown().await.unwrap();
        stream.read_to_end(&mut Vec::new()).await.unwrap();
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
        factory.join().await;
    }

    #[tokio::test]
    async fn public_runtime_multiplexes_two_tcp_streams() {
        let (ingress_path, egress_path) = admitted_pair().await;
        let factory = EchoFactory::default();
        let egress_factory = factory.clone();
        let egress =
            tokio::spawn(async move { run_egress_session(egress_path, egress_factory).await });
        let ingress = IngressSessionHandle::start(ingress_path).expect("Ingress runtime");
        let (first, second) = tokio::join!(
            ingress.open_tcp(target("first.test")),
            ingress.open_tcp(target("second.test")),
        );
        let mut first = first.expect("first Stream");
        let mut second = second.expect("second Stream");
        let first_payload = b"first-stream-payload";
        let second_payload = b"second-stream-payload";
        let first_flow = async {
            first.write_all(first_payload).await.expect("first write");
            let mut echoed = vec![0_u8; first_payload.len()];
            first.read_exact(&mut echoed).await.expect("first read");
            assert_eq!(echoed, first_payload);
            first.shutdown().await.expect("first close");
            first.read_to_end(&mut Vec::new()).await.expect("first EOF");
        };
        let second_flow = async {
            second
                .write_all(second_payload)
                .await
                .expect("second write");
            let mut echoed = vec![0_u8; second_payload.len()];
            second.read_exact(&mut echoed).await.expect("second read");
            assert_eq!(echoed, second_payload);
            second.shutdown().await.expect("second close");
            second
                .read_to_end(&mut Vec::new())
                .await
                .expect("second EOF");
        };
        tokio::join!(first_flow, second_flow);

        ingress.shutdown().await.expect("Ingress shutdown");
        egress.await.expect("Egress task").expect("Egress runtime");
        factory.join().await;
    }

    #[tokio::test]
    async fn public_runtime_propagates_target_open_rejection() {
        let (ingress_path, egress_path) = admitted_pair().await;
        let egress =
            tokio::spawn(async move { run_egress_session(egress_path, RejectFactory).await });
        let ingress = IngressSessionHandle::start(ingress_path).expect("Ingress runtime");
        assert!(matches!(
            ingress.open_tcp(target("refused.test")).await,
            Err(OpenStreamError::Rejected {
                error: ErrorClass::TargetFailure,
                ..
            })
        ));
        ingress.shutdown().await.expect("Ingress shutdown");
        egress.await.expect("Egress task").expect("Egress runtime");
    }

    #[tokio::test]
    async fn hard_unavailable_path_is_retired_and_closes_single_path_session() {
        let (ingress_path, egress_path) = admitted_pair().await;
        let path_id = ingress_path.path_id();
        let egress =
            tokio::spawn(
                async move { run_egress_session(egress_path, EchoFactory::default()).await },
            );
        let ingress = IngressSessionHandle::start(ingress_path).expect("Ingress runtime");

        ingress
            .update_path_economic_status(
                path_id,
                PathEconomicStatus {
                    hard_available: false,
                    ..PathEconomicStatus::default()
                },
            )
            .await
            .expect("hard-unavailable update");

        let snapshot = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let snapshot = ingress.snapshot();
                if snapshot.closed {
                    break snapshot;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("single Path Session should close");
        assert!(snapshot.ready_path_ids.is_empty());
        assert_eq!(
            snapshot.path_states.get(&path_id),
            Some(&pathchord_core::PathState::Failed)
        );
        let _ = tokio::time::timeout(Duration::from_secs(1), egress).await;
    }

    #[tokio::test]
    async fn dynamic_second_path_drains_and_fails_without_closing_tcp_stream() {
        let (ingress_key, egress_key) = keys();
        let (ingress_primary, egress_primary) =
            admitted_pair_for(&ingress_key, &egress_key, 1).await;
        let (ingress_secondary, egress_secondary) =
            admitted_pair_for(&ingress_key, &egress_key, 2).await;
        let factory = EchoFactory::default();
        let egress = EgressSessionHandle::start(egress_primary, factory.clone())
            .expect("Egress multipath runtime");
        let egress_controller = egress.controller();
        let ingress =
            IngressSessionHandle::start(ingress_primary).expect("Ingress multipath runtime");
        let fast_path = MultipathPathObservation {
            effective_capacity_bps: 1_000_000,
            weight_basis_points: 10_000,
            rtt_ms: 5,
            jitter_ms: 1,
            loss_basis_points: 0,
            ..Default::default()
        };
        egress_controller
            .add_path(egress_secondary, fast_path.clone())
            .await
            .expect("add Egress Path");
        ingress
            .add_path(ingress_secondary, fast_path)
            .await
            .expect("add Ingress Path");
        let added = ingress.snapshot();
        assert_eq!(added.ready_paths, 2);
        assert!(added.created_at_ms.is_some());
        assert!(added.last_change_at_ms >= added.created_at_ms);
        let added_path = added.path_lifecycles[&PathId::new(2)];
        assert!(added_path.ready_since_ms.is_some());
        assert_eq!(egress_controller.snapshot().ready_paths, 2);

        let mut stream = ingress
            .open_tcp(target("multipath.test"))
            .await
            .expect("open multipath Stream");
        stream.write_all(b"before-drain").await.unwrap();
        let mut first = [0_u8; 12];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"before-drain");

        ingress.drain_path(PathId::new(2)).await.unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                ingress.wait_path_closed(PathId::new(2)),
            )
            .await
            .is_err(),
            "a draining Path still owns its carrier"
        );
        let drained = ingress.snapshot();
        assert_eq!(drained.created_at_ms, added.created_at_ms);
        let draining_path = drained.path_lifecycles[&PathId::new(2)];
        assert_eq!(draining_path.state, pathchord_core::PathState::Draining);
        assert_eq!(draining_path.ready_since_ms, added_path.ready_since_ms);
        assert!(draining_path.last_change_at_ms >= added_path.last_change_at_ms);
        stream.write_all(b"after-drain").await.unwrap();
        let mut second = [0_u8; 11];
        stream.read_exact(&mut second).await.unwrap();
        assert_eq!(&second, b"after-drain");
        ingress.close_path(PathId::new(2)).await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(1),
            egress_controller.wait_path_closed(PathId::new(2)),
        )
        .await
        .expect("the Egress Path owner observes carrier retirement");
        assert_eq!(ingress.snapshot().ready_paths, 1);

        stream.write_all(b"after-failure").await.unwrap();
        let mut third = [0_u8; 13];
        stream.read_exact(&mut third).await.unwrap();
        assert_eq!(&third, b"after-failure");
        stream.shutdown().await.unwrap();
        stream.read_to_end(&mut Vec::new()).await.unwrap();
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
        factory.join().await;
    }

    #[tokio::test]
    async fn rule_minimum_counts_only_eligible_paths_for_tcp_and_udp() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (ingress_key, egress_key) = keys();
            let (i1, e1) = admitted_pair_for(&ingress_key, &egress_key, 401).await;
            let (i2, e2) = admitted_pair_for(&ingress_key, &egress_key, 402).await;
            let factory = EchoFactory::default();
            let egress =
                EgressSessionHandle::start_with_udp(e1, factory.clone(), EchoUdpFactory).unwrap();
            let ingress = IngressSessionHandle::start(i1).unwrap();
            egress
                .controller()
                .add_path(e2, MultipathPathObservation::default())
                .await
                .unwrap();
            ingress
                .add_path(i2, MultipathPathObservation::default())
                .await
                .unwrap();
            let policy = MultipathConfig {
                minimum_usable_paths: 2,
                ..Default::default()
            };
            let only_one = BTreeMap::from([(PathId::new(401), 100)]);
            assert!(!ingress.snapshot().closed);
            let mut stream = ingress
                .open_tcp_routed_with_config(
                    target("minimum.test"),
                    only_one.clone(),
                    policy.clone(),
                )
                .await
                .unwrap();
            let mut udp = ingress
                .open_udp_routed_with_config(target("minimum-udp.test"), only_one, policy)
                .await
                .unwrap();
            ingress.close_path(PathId::new(401)).await.unwrap();
            stream.write_all(b"still-running").await.unwrap();
            let mut reply = [0; 13];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"still-running");
            udp.send(b"still-running".to_vec()).await.unwrap();
            assert_eq!(udp.receive().await.unwrap(), b"still-running");
            udp.close().await.unwrap();
            stream.shutdown().await.unwrap();
            stream.read_to_end(&mut Vec::new()).await.unwrap();
            ingress.shutdown().await.unwrap();
            egress.wait().await.unwrap();
            factory.join().await;
        })
        .await
        .unwrap();
    }

    #[test]
    fn admission_reads_at_128_paths_and_256_streams() {
        let mut snapshot = SessionSnapshot::initial(SessionId::new(1), PathId::new(1));
        snapshot.ready_paths = 128;
        for id in 1..=128 {
            snapshot
                .path_states
                .insert(PathId::new(id), pathchord_core::PathState::Active);
        }
        snapshot.ready_path_ids = snapshot.path_states.keys().copied().collect();
        for id in 1..=256 {
            let stream_id = StreamId::new(id).unwrap();
            snapshot.streams.insert(
                stream_id,
                StreamSnapshot {
                    stream_id,
                    state: StreamState::Open,
                    target: target("short-flow.test"),
                    traffic_class: None,
                    bytes_sent: 10,
                    bytes_received: 10,
                    bytes_acked: 10,
                    retransmissions: 0,
                    reorder_buffer_bytes: 0,
                    receive_window: 4096,
                    opened_at_ms: 0,
                    closed_at_ms: None,
                    close_reason: None,
                },
            );
        }
        let handle = IngressSessionHandle {
            attached_paths: watch::channel(BTreeSet::new()).1,
            commands: mpsc::channel(1).0,
            snapshots: watch::channel(snapshot).1,
            task: None,
            stream_capacity: 0,
        };
        let start = std::time::Instant::now();
        let mut ready = 0;
        for _ in 0..1024 {
            ready += std::hint::black_box(handle.snapshot()).ready_paths;
        }
        let full = start.elapsed();
        let start = std::time::Instant::now();
        let mut admission = 0;
        for _ in 0..1024 {
            admission += std::hint::black_box(handle.admission_summary()).ready_paths;
        }
        let lightweight = start.elapsed();
        assert_eq!(ready, 128 * 1024);
        assert_eq!(admission, ready);
        eprintln!(
            "1024 local Session reads, 128 Paths/256 Streams: full={full:?}, admission={lightweight:?}"
        );
    }

    fn writer_test_actor<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        path: EgressAdmittedPath<S>,
    ) -> SessionActor {
        let session_id = path.session_id();
        let path_id = path.path_id();
        let ready = path.limits().clone();
        let capabilities = path.negotiated_capabilities();
        let session_replication_budget_bytes = path.replication_budget_bytes_per_second();
        let (snapshots, _) = watch::channel(SessionSnapshot::initial(session_id, path_id));
        SessionActor::new(
            path.into_transport(),
            SessionActorInit {
                diagnostics: None,
                role: ActorRole::Ingress,
                udp_factory: None,
                session_id,
                path_id,
                ready,
                commands: None,
                snapshots,
                egress_status: Default::default(),
                status_provider: None,
                capabilities,
                session_replication_budget_bytes,
                target_open_slots: None,
            },
        )
        .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn refusing_a_local_writer_reservation_preserves_the_stream_retry_allowance() {
        let (peer, path) = admitted_pair().await;
        let mut peer = peer.into_transport();
        let mut actor = writer_test_actor(path);
        let id = StreamId::new(1).unwrap();
        let (stream, _local) = duplex(64);
        actor
            .spawn_active_stream(
                id,
                Box::new(stream),
                None,
                None,
                FlowReplicationBudget::unlimited(0),
            )
            .unwrap();
        let permit = Arc::clone(&actor.send_budget)
            .try_acquire_many_owned(3)
            .unwrap();
        actor
            .queue_stream_data(id, b"tcp".to_vec(), permit)
            .await
            .unwrap();
        actor.flush_stream(id).await.unwrap();
        assert_eq!(
            peer.receive_frame()
                .await
                .unwrap()
                .unwrap()
                .header()
                .frame_type(),
            FrameType::StreamData
        );
        let reservation = Arc::clone(&actor.writer_budget)
            .acquire_many_owned(actor.buffer_limit as u32)
            .await
            .unwrap();
        for _ in 0..=MAX_RETRANSMISSION_ATTEMPTS {
            tokio::time::advance(MAX_RETRANSMISSION_TIMEOUT).await;
            actor.handle_retransmission_timeouts().await.unwrap();
            assert_eq!(actor.streams[&id].retained[&0].attempts, 0);
        }
        drop(reservation);
        tokio::time::advance(MAX_RETRANSMISSION_TIMEOUT).await;
        actor.handle_retransmission_timeouts().await.unwrap();
        assert_eq!(actor.streams[&id].retained[&0].attempts, 1);
        let retry = peer.receive_frame().await.unwrap().unwrap();
        assert_eq!(
            Message::decode(retry.header().frame_type(), retry.payload(), actor.limits).unwrap(),
            Message::StreamData(StreamData {
                stream_id: id,
                offset: 0,
                flags: 0,
                data: b"tcp".to_vec()
            })
        );
        actor
            .handle_stream_ack(StreamAck {
                stream_id: id,
                ranges: vec![AckRange { start: 0, end: 2 }],
            })
            .await
            .unwrap();
        assert!(actor.streams[&id].retained.is_empty());
        actor.cleanup().await;
    }

    #[tokio::test(start_paused = true)]
    async fn queued_close_controls_do_not_acknowledge_or_finish_a_path_on_peer_eof() {
        let (ingress_key, egress_key) = keys();
        let fail = Arc::new(AtomicBool::new(false));
        let (_peer, path) = admitted_pair_for_with_failing_egress_write(
            &ingress_key,
            &egress_key,
            57,
            Arc::clone(&fail),
            true,
            false,
        )
        .await;
        let path_id = path.path_id();
        let mut actor = writer_test_actor(path);
        fail.store(true, Ordering::Release);
        actor
            .handle_command(IngressCommand::Shutdown)
            .await
            .unwrap();
        let stream_id = StreamId::new(1).unwrap();
        let (stream, _local) = duplex(64);
        actor
            .spawn_active_stream(
                stream_id,
                Box::new(stream),
                None,
                None,
                FlowReplicationBudget::unlimited(0),
            )
            .unwrap();
        actor
            .handle_stream_event(StreamEvent::LocalFin { stream_id })
            .await
            .unwrap();
        actor.flush_business().await.unwrap();
        assert_eq!(actor.session_control_sender.next_sequence(), 1);
        let control = Message::SessionControlAck(ControlAck {
            highest_contiguous: 0,
            ranges: vec![],
        });
        let ack = PathFrame::new(
            control.frame_type(),
            FrameFlags::empty(),
            actor.session_id,
            path_id,
            4,
            control.encode(actor.limits).unwrap(),
            actor.limits,
        )
        .unwrap();
        assert!(matches!(
            actor.handle_frame(path_id, ack).await,
            Err(SessionRuntimeError::InvalidRuntimeLimit)
        ));
        assert_eq!(actor.session_control_sender.pending_len(), 1);

        let before_empty = actor.writer_control_budget.available_permits();
        actor
            .send_message_on(
                path_id,
                Message::UdpDatagram(UdpDatagram {
                    association_id: 1,
                    datagram_seq: 0,
                    payload: vec![],
                }),
            )
            .await
            .unwrap();
        assert_eq!(
            actor.writer_control_budget.available_permits(),
            before_empty
        );
        assert_eq!(
            actor.writer_budget.available_permits(),
            actor.buffer_limit - 1
        );
        let (reply, closed) = oneshot::channel();
        actor
            .handle_command(IngressCommand::PathControl {
                path_id,
                close: true,
                reply,
            })
            .await
            .unwrap();
        actor
            .retire_path(path_id, false, PathTerminationReason::PeerEof, None)
            .await
            .unwrap();
        assert!(matches!(
            closed.await.unwrap(),
            Err(SessionRuntimeError::PathClosed)
        ));
        assert_eq!(actor.writer_budget.available_permits(), actor.buffer_limit);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn acknowledges_an_emitted_record_while_flush_is_pending_and_bounds_unsent_records() {
        let (ingress_key, egress_key) = keys();
        let fail = Arc::new(AtomicBool::new(false));
        let (peer, path) = admitted_pair_for_with_failing_egress_write(
            &ingress_key,
            &egress_key,
            55,
            Arc::clone(&fail),
            true,
            true,
        )
        .await;
        let mut peer = peer.into_transport();
        let path_id = path.path_id();
        let mut actor = writer_test_actor(path);
        let id = StreamId::new(1).unwrap();
        let (io, _local) = duplex(1024);
        actor.observe_open(id, target("flush.test"), None);
        actor
            .spawn_active_stream(
                id,
                Box::new(io),
                None,
                None,
                FlowReplicationBudget::unlimited(0),
            )
            .unwrap();
        let send_data = |offset, len| {
            Message::StreamData(StreamData {
                stream_id: id,
                offset,
                flags: 0,
                data: vec![7; len],
            })
        };
        let (healthy_peer, healthy) = admitted_pair_for(&ingress_key, &egress_key, 56).await;
        let healthy_id = healthy.path_id();
        let mut healthy_peer = healthy_peer.into_transport();
        actor
            .add_erased_path(
                ErasedAdmittedPath::from_egress(healthy),
                MultipathPathObservation::default(),
            )
            .unwrap();
        fail.store(true, Ordering::Release);
        let start = Instant::now();
        actor
            .send_message_on(path_id, send_data(0, 128))
            .await
            .unwrap();
        assert_eq!(
            peer.receive_frame()
                .await
                .unwrap()
                .unwrap()
                .header()
                .frame_type(),
            FrameType::StreamData
        );
        actor
            .handle_stream_ack(StreamAck {
                stream_id: id,
                ranges: vec![AckRange { start: 0, end: 127 }],
            })
            .await
            .unwrap();

        let mut offset = 128u64;
        while actor
            .send_message_on(path_id, send_data(offset, 2048))
            .await
            .is_ok()
        {
            offset += 2048;
        }
        assert!(offset > 128 && offset <= actor.buffer_limit as u64 / 2);
        let seq = actor.path_io[&path_id].next_frame_seq;
        assert!(matches!(
            actor
                .send_message_on(path_id, send_data(offset, 2048))
                .await,
            Err(SessionRuntimeError::WireBudgetExhausted)
        ));
        assert_eq!(actor.path_io[&path_id].next_frame_seq, seq);
        assert!(matches!(
            actor
                .handle_stream_ack(StreamAck {
                    stream_id: id,
                    ranges: vec![AckRange {
                        start: 128,
                        end: 128
                    }]
                })
                .await,
            Err(SessionRuntimeError::SessionTrustFailure)
        ));
        actor
            .handle_heartbeat(healthy_id, Heartbeat { control_seq: 0 })
            .await
            .unwrap();
        assert_eq!(
            healthy_peer
                .receive_frame()
                .await
                .unwrap()
                .unwrap()
                .header()
                .frame_type(),
            FrameType::ControlAck
        );
        actor
            .send_message_on(healthy_id, send_data(offset, 2048))
            .await
            .unwrap();
        assert_eq!(
            healthy_peer
                .receive_frame()
                .await
                .unwrap()
                .unwrap()
                .header()
                .frame_type(),
            FrameType::StreamData
        );
        actor
            .handle_stream_ack(StreamAck {
                stream_id: id,
                ranges: vec![AckRange {
                    start: offset,
                    end: offset + 2047,
                }],
            })
            .await
            .unwrap();
        actor.publish_snapshot(false);
        assert_eq!(actor.snapshots.borrow().bytes_sent, 128 + 2048);
        assert_eq!(
            actor.snapshots.borrow().streams[&id].bytes_acked,
            128 + 2048
        );
        assert!(start.elapsed() < PATH_WRITE_TIMEOUT);
        actor.cleanup().await;
        assert_eq!(actor.writer_budget.available_permits(), actor.buffer_limit);
    }

    #[tokio::test(start_paused = true)]
    async fn business_response_path_failure_keeps_the_other_path_alive() {
        for stall in [false, true] {
            tokio::time::timeout(Duration::from_secs(6), async {
                let (ingress_key, egress_key) = keys();
                let (ingress_primary, egress_primary) =
                    admitted_pair_for(&ingress_key, &egress_key, 302).await;
                let fail = Arc::new(AtomicBool::new(false));
                let (ingress_secondary, egress_secondary) =
                    admitted_pair_for_with_failing_egress_write(
                        &ingress_key,
                        &egress_key,
                        301,
                        Arc::clone(&fail),
                        stall,
                        false,
                    )
                    .await;
                let factory = EchoFactory::default();
                let history = Arc::new(
                    DiagnosticHistory::new(crate::diagnostics::DiagnosticRole::Egress).unwrap(),
                );
                let egress = EgressSessionHandle::start_inner(
                    egress_primary,
                    factory.clone(),
                    None,
                    EgressStatusConfig::default(),
                    None,
                    None,
                    Some(SessionDiagnostics {
                        history: Arc::clone(&history),
                        egress_id: "egress-test".to_owned(),
                        attribution: None,
                    }),
                )
                .unwrap();
                let egress_controller = egress.controller();
                let ingress = IngressSessionHandle::start(ingress_primary).unwrap();
                egress_controller
                    .add_path(egress_secondary, MultipathPathObservation::default())
                    .await
                    .unwrap();
                ingress
                    .add_path(ingress_secondary, MultipathPathObservation::default())
                    .await
                    .unwrap();

                // Path 301 is first in the control-copy order. Its writer fails
                // after admission, so the Egress response must be retried over
                // Path 302 instead of closing the Session.
                let started = Instant::now();
                fail.store(true, Ordering::Release);
                let mut stream = tokio::time::timeout(
                    Duration::from_secs(4),
                    ingress.open_tcp(target("response-failover.test")),
                )
                .await
                .expect("Stream open should fail over to the surviving Path")
                .expect("Stream should remain admissible");
                stream.write_all(b"surviving-path").await.unwrap();
                let mut echoed = [0_u8; 14];
                stream.read_exact(&mut echoed).await.unwrap();
                assert_eq!(&echoed, b"surviving-path");
                if stall {
                    assert!(
                        started.elapsed() < PATH_WRITE_TIMEOUT,
                        "healthy Path waited for the stalled writer"
                    );
                    assert_eq!(egress_controller.snapshot().ready_paths, 2);
                }
                tokio::join!(
                    ingress.wait_path_closed(PathId::new(301)),
                    egress_controller.wait_path_closed(PathId::new(301))
                );
                assert!(!ingress.snapshot().closed);
                assert_eq!(ingress.snapshot().ready_paths, 1);
                assert_eq!(egress_controller.snapshot().ready_paths, 1);

                let records = history.snapshot().records;
                assert_eq!(records.len(), 1);
                assert_eq!(records[0].ids.path_id, Some(PathId::new(301)));
                let expected_reason = if stall {
                    PathTerminationReason::WriteTimeout
                } else {
                    PathTerminationReason::WriteError
                };
                assert!(
                    matches!(
                        records[0].detail,
                        DiagnosticDetail::PathTermination { reason, write_elapsed_ms, .. }
                            if reason == expected_reason && write_elapsed_ms.is_some() == stall
                    ),
                    "{:?}",
                    records[0]
                );

                stream.shutdown().await.unwrap();
                stream.read_to_end(&mut Vec::new()).await.unwrap();
                ingress.shutdown().await.unwrap();
                egress.wait().await.unwrap();
                let records = history.snapshot().records;
                assert_eq!(records.len(), 3);
                assert_eq!(
                    records
                        .iter()
                        .filter(|record| record.ids.path_id == Some(PathId::new(301)))
                        .count(),
                    1
                );
                assert!(matches!(
                    records[2].detail,
                    DiagnosticDetail::SessionTermination { .. }
                ));
                factory.join().await;
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn bounded_rto_retransmits_after_a_lost_ack_without_duplicate_target_bytes() {
        let drop_next = Arc::new(AtomicBool::new(false));
        let (ingress_path, egress_path) =
            admitted_pair_with_dropped_egress_write(Arc::clone(&drop_next)).await;
        let factory = EchoFactory::default();
        let egress =
            EgressSessionHandle::start(egress_path, factory.clone()).expect("Egress runtime");
        let ingress = IngressSessionHandle::start(ingress_path).expect("Ingress runtime");
        let mut stream = ingress
            .open_tcp(target("rto.test"))
            .await
            .expect("open Stream");
        drop_next.store(true, Ordering::Release);
        stream.write_all(b"exactly-once").await.unwrap();
        let mut echoed = [0_u8; 12];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"exactly-once");
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert_eq!(ingress.snapshot().retained_outbound_bytes, 0);
        stream.shutdown().await.unwrap();
        stream.read_to_end(&mut Vec::new()).await.unwrap();
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
        factory.join().await;
    }

    #[tokio::test]
    async fn failed_path_reframes_retained_tcp_data_on_another_noise_path() {
        let (ingress_key, egress_key) = keys();
        let (ingress_primary, egress_primary) =
            admitted_pair_for(&ingress_key, &egress_key, 11).await;
        let drop_next = Arc::new(AtomicBool::new(false));
        let (ingress_secondary, egress_secondary) = admitted_pair_for_with_dropped_ingress_write(
            &ingress_key,
            &egress_key,
            12,
            Arc::clone(&drop_next),
        )
        .await;
        let factory = EchoFactory::default();
        let egress = EgressSessionHandle::start(egress_primary, factory.clone()).unwrap();
        let egress_controller = egress.controller();
        let ingress = IngressSessionHandle::start(ingress_primary).unwrap();
        let preferred = MultipathPathObservation {
            effective_capacity_bps: 10_000_000,
            weight_basis_points: 10_000,
            rtt_ms: 5,
            jitter_ms: 1,
            loss_basis_points: 0,
            ..Default::default()
        };
        egress_controller
            .add_path(egress_secondary, preferred.clone())
            .await
            .unwrap();
        ingress
            .add_path(ingress_secondary, preferred)
            .await
            .unwrap();
        let mut stream = ingress.open_tcp(target("cross-path.test")).await.unwrap();

        drop_next.store(true, Ordering::Release);
        stream.write_all(b"cross-path-retained").await.unwrap();
        for _ in 0..128 {
            if !drop_next.load(Ordering::Acquire) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(!drop_next.load(Ordering::Acquire));
        ingress.close_path(PathId::new(12)).await.unwrap();
        let mut echoed = [0_u8; 19];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"cross-path-retained");
        assert_eq!(ingress.snapshot().ready_paths, 1);

        stream.shutdown().await.unwrap();
        stream.read_to_end(&mut Vec::new()).await.unwrap();
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
        factory.join().await;
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_and_status_partition_degrades_then_recovers() {
        let drop_all = Arc::new(AtomicBool::new(false));
        let (ingress_path, egress_path) = admitted_pair_with_partition(Arc::clone(&drop_all)).await;
        let egress = EgressSessionHandle::start(egress_path, EchoFactory::default()).unwrap();
        let ingress = IngressSessionHandle::start(ingress_path).unwrap();
        assert!(ingress.snapshot().egress_status.is_none());
        tokio::time::advance(Duration::from_millis(2_100)).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert_eq!(ingress.snapshot().degraded_paths, 0);
        for _ in 0..20 {
            if ingress.snapshot().egress_status.is_some() {
                break;
            }
            tokio::time::advance(Duration::from_millis(100)).await;
            tokio::task::yield_now().await;
        }
        let sample = ingress
            .snapshot()
            .egress_status
            .expect("authenticated status report");
        assert!(sample.fresh);
        assert_eq!(
            sample.report.configured_capacity_bps,
            EgressStatusConfig::default().capacity_bps
        );
        assert!(ingress.snapshot().path_quality[&PathId::new(0x5678)].rtt_ms > 0);

        drop_all.store(true, Ordering::Release);
        tokio::time::advance(Duration::from_millis(3_100)).await;
        tokio::task::yield_now().await;
        assert_eq!(ingress.snapshot().degraded_paths, 1);
        assert!(!ingress.snapshot().closed);

        drop_all.store(false, Ordering::Release);
        for _ in 0..10 {
            tokio::time::advance(Duration::from_millis(250)).await;
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
        }
        assert_eq!(ingress.snapshot().degraded_paths, 0);
        assert!(!ingress.snapshot().closed, "{:?}", ingress.snapshot());
        assert!(ingress.snapshot().path_quality[&PathId::new(0x5678)].loss_ppm > 0);
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_heartbeat_acks_do_not_multiply_probes() {
        let (path, mut peer) = admitted_pair().await;
        let ingress = IngressSessionHandle::start(path).unwrap();
        for expected in [0, 0, 0, 0, 1] {
            let frame = tokio::time::timeout(
                HEARTBEAT_INTERVAL + MIN_RETRANSMISSION_TIMEOUT,
                peer.transport_mut().receive_frame(),
            )
            .await
            .expect("a Path must continue to send liveness probes")
            .unwrap()
            .unwrap();
            let message = Message::decode(
                frame.header().frame_type(),
                frame.payload(),
                ProtocolLimits::default(),
            )
            .unwrap();
            assert_eq!(
                message,
                Message::Heartbeat(Heartbeat {
                    control_seq: expected
                })
            );
        }
        let limits = peer.transport_mut().limits();
        let ack = Message::ControlAck(ControlAck {
            highest_contiguous: 1,
            ranges: Vec::new(),
        });
        let frame = PathFrame::new(
            ack.frame_type(),
            FrameFlags::empty(),
            peer.session_id(),
            peer.path_id(),
            peer.transport_mut().transport.next_send_nonce().unwrap(),
            ack.encode(limits).unwrap(),
            limits,
        )
        .unwrap();
        peer.transport_mut().send_frame(frame).await.unwrap();
        tokio::time::timeout(MIN_RETRANSMISSION_TIMEOUT, async {
            while ingress.snapshot().path_quality[&peer.path_id()].control_pending > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("late cumulative ACK must release both sequences");
        drop(peer);
        drop(ingress);
    }

    #[tokio::test(start_paused = true)]
    async fn sustained_control_partition_fails_the_last_ready_path() {
        let drop_all = Arc::new(AtomicBool::new(false));
        let (ingress_path, egress_path) = admitted_pair_with_partition(Arc::clone(&drop_all)).await;
        let egress = EgressSessionHandle::start(egress_path, EchoFactory::default()).unwrap();
        let ingress = IngressSessionHandle::start(ingress_path).unwrap();
        tokio::time::advance(Duration::from_millis(2_100)).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        drop_all.store(true, Ordering::Release);
        tokio::time::advance(Duration::from_secs(7)).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert!(ingress.snapshot().closed);
        drop(ingress);
        let _ = egress.wait().await;
    }

    #[tokio::test]
    async fn egress_status_config_does_not_enforce_per_ingress_stream_limit() {
        let (ingress_path, egress_path) = admitted_pair().await;
        let factory = EchoFactory::default();
        let egress = EgressSessionHandle::start_with_status(
            egress_path,
            factory.clone(),
            EgressStatusConfig {
                capacity_bps: 10_000_000,
                ..EgressStatusConfig::default()
            },
        )
        .unwrap();
        let ingress = IngressSessionHandle::start(ingress_path).unwrap();
        let mut first = ingress.open_tcp(target("first.test")).await.unwrap();
        let mut second = ingress.open_tcp(target("second.test")).await.unwrap();
        first.write_all(b"first").await.unwrap();
        second.write_all(b"second").await.unwrap();
        let mut first_echo = [0_u8; 5];
        let mut second_echo = [0_u8; 6];
        first.read_exact(&mut first_echo).await.unwrap();
        second.read_exact(&mut second_echo).await.unwrap();
        assert_eq!(&first_echo, b"first");
        assert_eq!(&second_echo, b"second");
        first.shutdown().await.unwrap();
        first.read_to_end(&mut Vec::new()).await.unwrap();
        second.shutdown().await.unwrap();
        second.read_to_end(&mut Vec::new()).await.unwrap();
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
        factory.join().await;
    }

    #[tokio::test]
    async fn routed_stream_uses_the_common_session_pool() {
        let (ingress_key, egress_key) = keys();
        let (ingress_primary, egress_primary) =
            admitted_pair_for(&ingress_key, &egress_key, 31).await;
        let blocked = Arc::new(AtomicBool::new(false));
        let (ingress_secondary, egress_secondary) = admitted_pair_for_with_dropped_ingress_write(
            &ingress_key,
            &egress_key,
            32,
            Arc::clone(&blocked),
        )
        .await;
        let factory = EchoFactory::default();
        let egress = EgressSessionHandle::start(egress_primary, factory.clone()).unwrap();
        let egress_controller = egress.controller();
        let ingress = IngressSessionHandle::start(ingress_primary).unwrap();
        let preferred = MultipathPathObservation {
            effective_capacity_bps: 100_000_000,
            weight_basis_points: 10_000,
            rtt_ms: 1,
            jitter_ms: 0,
            loss_basis_points: 0,
            ..Default::default()
        };
        egress_controller
            .add_path(egress_secondary, preferred.clone())
            .await
            .unwrap();
        ingress
            .add_path(ingress_secondary, preferred)
            .await
            .unwrap();
        blocked.store(true, Ordering::Release);
        let mut stream = ingress
            .open_tcp_routed(
                target("isolated-rule.test"),
                BTreeMap::from([(PathId::new(31), 1)]),
            )
            .await
            .unwrap();
        stream.write_all(b"eligible-only").await.unwrap();
        let mut echoed = [0_u8; 13];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"eligible-only");
        blocked.store(false, Ordering::Release);
        stream.shutdown().await.unwrap();
        stream.read_to_end(&mut Vec::new()).await.unwrap();
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
        factory.join().await;
    }
    async fn class_pair_dropping_first_business_frame(
        drop_next: Arc<AtomicBool>,
    ) -> (
        IngressAdmittedPath<DropNextWrite<DuplexStream>>,
        EgressAdmittedPath<DuplexStream>,
    ) {
        let (ingress_key, egress_key) = keys();
        let ingress = ingress_config();
        let egress = egress_config();
        let authorization = authorization(&ingress_key);
        let (a, b) = duplex(512 * 1024);
        let (i, e) = tokio::join!(
            dial_path(
                DropNextWrite {
                    inner: a,
                    drop_next
                },
                ingress_key.private(),
                egress_key.public(),
                &ingress
            ),
            accept_path(b, egress_key.private(), &egress, &authorization)
        );
        let PathAdmissionOutcome::Ready(i) = i.unwrap() else {
            panic!("Ingress")
        };
        let PathAdmissionOutcome::Ready(e) = e.unwrap() else {
            panic!("Egress")
        };
        (i, e)
    }

    #[tokio::test]
    async fn class_open_retries_a_lost_request_and_preserves_single_target_open() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let dropped = Arc::new(AtomicBool::new(false));
            let (i, e) = class_pair_dropping_first_business_frame(dropped.clone()).await;
            let factory = EchoFactory::default();
            let egress = EgressSessionHandle::start(e, factory.clone()).unwrap();
            let ingress = IngressSessionHandle::start(i).unwrap();
            dropped.store(true, Ordering::Release);
            let mut stream = ingress
                .open_tcp_routed_with_config(
                    target("retry-class.test"),
                    Default::default(),
                    MultipathConfig {
                        traffic_class: Some(class("priority", 10, 2)),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            stream.write_all(b"retry").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"retry");
            assert_eq!(factory.tasks.lock().unwrap().len(), 1);
            ingress.shutdown().await.unwrap();
            egress.wait().await.unwrap();
            factory.join().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn ordinary_stream_open_retries_a_lost_control_without_redialing() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (ingress_key, egress_key) = keys();
            let drop_next = Arc::new(AtomicBool::new(false));
            let (i, e) = admitted_pair_for_with_dropped_ingress_write(
                &ingress_key,
                &egress_key,
                77,
                Arc::clone(&drop_next),
            )
            .await;
            let factory = EchoFactory::default();
            let egress = EgressSessionHandle::start(e, factory.clone()).unwrap();
            let ingress = IngressSessionHandle::start(i).unwrap();
            drop_next.store(true, Ordering::Release);
            let mut stream = ingress.open_tcp(target("retry.test")).await.unwrap();
            assert!(!drop_next.load(Ordering::Acquire));
            stream.write_all(b"once").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, b"once");
            assert_eq!(factory.tasks.lock().unwrap().len(), 1);
            ingress.shutdown().await.unwrap();
            egress.wait().await.unwrap();
            factory.join().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn unacknowledged_control_retries_on_another_ready_path_without_replication() {
        let (ik, ek) = keys();
        let config = |id| IngressPathAdmissionConfig {
            path_id: PathId::new(id),
            replication_budget_bytes_per_second: 0,
            ..ingress_config()
        };
        let (i, mut left) = duplex(512 * 1024);
        let (mut right, e) = duplex(512 * 1024);
        let mut relay =
            Box::pin(async move { tokio::io::copy_bidirectional(&mut left, &mut right).await });
        let (i1, e1) = tokio::select! {
            pair = admit_duplex_pair(&ik, &ek, config(1), (i, e)) => pair,
            result = &mut relay => panic!("first Path closed during admission: {result:?}"),
        };
        let (i2, e2) = admit_duplex_pair(&ik, &ek, config(2), duplex(512 * 1024)).await;
        let factory = EchoFactory::default();
        let egress = EgressSessionHandle::start(e1, factory.clone()).unwrap();
        let ingress = IngressSessionHandle::start(i1).unwrap();
        egress
            .controller()
            .add_path(e2, Default::default())
            .await
            .unwrap();
        ingress.add_path(i2, Default::default()).await.unwrap();

        // Keep both Paths attached but delay all records on the first until
        // the second has delivered the retried open. No record is discarded.
        let mut open = Box::pin(ingress.open_tcp(target("slow-control.test")));
        assert!(
            tokio::time::timeout(MIN_RETRANSMISSION_TIMEOUT / 2, &mut open)
                .await
                .is_err()
        );
        let mut stream = tokio::time::timeout(MIN_RETRANSMISSION_TIMEOUT * 5, open)
            .await
            .expect("the open should complete while both Paths are still ready")
            .unwrap();
        assert_eq!(ingress.snapshot().ready_paths, 2);
        let relay_task = tokio::spawn(relay);
        stream.write_all(b"once").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"once");
        assert_eq!(factory.tasks.lock().unwrap().len(), 1);
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
        factory.join().await;
        relay_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn losing_one_path_does_not_cancel_other_flows_in_the_common_pool() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (ik, ek) = keys();
            let drop_next = Arc::new(AtomicBool::new(false));
            let (i1, e1) =
                admitted_pair_for_with_dropped_ingress_write(&ik, &ek, 201, drop_next.clone())
                    .await;
            let (i2, e2) = admitted_pair_for(&ik, &ek, 202).await;
            let factory = EchoFactory::default();
            let egress = EgressSessionHandle::start(e1, factory.clone()).unwrap();
            let ingress = IngressSessionHandle::start(i1).unwrap();
            egress
                .controller()
                .add_path(e2, MultipathPathObservation::default())
                .await
                .unwrap();
            ingress
                .add_path(i2, MultipathPathObservation::default())
                .await
                .unwrap();
            let mut healthy = ingress
                .open_tcp_routed(
                    target("healthy.test"),
                    BTreeMap::from([(PathId::new(202), 1)]),
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
            let mut pooled = ingress
                .open_tcp_routed(
                    target("pooled-lost.test"),
                    BTreeMap::from([(PathId::new(201), 1)]),
                )
                .await
                .expect("common pool open");
            pooled.write_all(b"pooled").await.unwrap();
            let mut pooled_echo = [0_u8; 6];
            pooled.read_exact(&mut pooled_echo).await.unwrap();
            assert_eq!(&pooled_echo, b"pooled");
            healthy.write_all(b"still-live").await.unwrap();
            let mut echoed = [0_u8; 10];
            healthy.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, b"still-live");
            let mut later = ingress
                .open_tcp_routed(
                    target("later.test"),
                    BTreeMap::from([(PathId::new(202), 1)]),
                )
                .await
                .unwrap();
            later.write_all(b"later").await.unwrap();
            let mut later_echo = [0_u8; 5];
            later.read_exact(&mut later_echo).await.unwrap();
            assert_eq!(&later_echo, b"later");
            assert_eq!(
                factory.tasks.lock().unwrap().len(),
                3,
                "all common-pool opens are admitted exactly once"
            );
            pooled.shutdown().await.unwrap();
            pooled.read_to_end(&mut Vec::new()).await.unwrap();
            healthy.shutdown().await.unwrap();
            later.shutdown().await.unwrap();
            healthy.read_to_end(&mut Vec::new()).await.unwrap();
            later.read_to_end(&mut Vec::new()).await.unwrap();
            ingress.shutdown().await.unwrap();
            egress.wait().await.unwrap();
            factory.join().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn losing_one_path_keeps_an_open_flow_on_the_common_pool() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (ik, ek) = keys();
            let (i1, e1) = admitted_pair_for(&ik, &ek, 203).await;
            let (i2, e2) = admitted_pair_for(&ik, &ek, 204).await;
            let factory = EchoFactory::default();
            let egress = EgressSessionHandle::start(e1, factory.clone()).unwrap();
            let ingress = IngressSessionHandle::start(i1).unwrap();
            egress
                .controller()
                .add_path(e2, MultipathPathObservation::default())
                .await
                .unwrap();
            ingress
                .add_path(i2, MultipathPathObservation::default())
                .await
                .unwrap();
            let mut healthy = ingress
                .open_tcp_routed(
                    target("healthy.test"),
                    BTreeMap::from([(PathId::new(204), 1)]),
                )
                .await
                .unwrap();
            let mut lost = ingress
                .open_tcp_routed(target("lost.test"), BTreeMap::from([(PathId::new(203), 1)]))
                .await
                .unwrap();
            lost.write_all(b"survives").await.unwrap();
            let mut lost_echo = [0_u8; 8];
            lost.read_exact(&mut lost_echo).await.unwrap();
            assert_eq!(&lost_echo, b"survives");
            healthy.write_all(b"alive").await.unwrap();
            let mut echoed = [0_u8; 5];
            healthy.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, b"alive");
            assert!(!factory.tasks.lock().unwrap()[1].is_finished());
            lost.shutdown().await.unwrap();
            lost.read_to_end(&mut Vec::new()).await.unwrap();
            healthy.shutdown().await.unwrap();
            healthy.read_to_end(&mut Vec::new()).await.unwrap();
            ingress.shutdown().await.unwrap();
            egress.wait().await.unwrap();
            factory.join().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn zero_replication_budget_still_recovers_lost_tcp_data() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (ik, ek) = keys();
            let drop_next = Arc::new(AtomicBool::new(false));
            let (i, e) =
                admitted_pair_for_with_dropped_ingress_write(&ik, &ek, 78, Arc::clone(&drop_next))
                    .await;
            let factory = EchoFactory::default();
            let egress = EgressSessionHandle::start(e, factory.clone()).unwrap();
            let ingress = IngressSessionHandle::start(i).unwrap();
            let mut stream = ingress
                .open_tcp_routed_with_config(
                    target("no-replication.test"),
                    BTreeMap::from([(PathId::new(78), 1)]),
                    MultipathConfig {
                        session_replication_budget_bytes: 0,
                        default_stream_replication_budget_bytes: 0,
                        retransmission_replication_enabled: false,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
            drop_next.store(true, Ordering::Release);
            stream.write_all(b"recover").await.unwrap();
            let mut echoed = [0_u8; 7];
            stream.read_exact(&mut echoed).await.unwrap();
            assert!(!drop_next.load(Ordering::Acquire));
            assert_eq!(&echoed, b"recover");
            stream.shutdown().await.unwrap();
            stream.read_to_end(&mut Vec::new()).await.unwrap();
            ingress.shutdown().await.unwrap();
            egress.wait().await.unwrap();
            factory.join().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn zero_replication_budget_preserves_eligible_failover() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (ik, ek) = keys();
            let drop_next = Arc::new(AtomicBool::new(false));
            let (i1, e1) =
                admitted_pair_for_with_dropped_ingress_write(&ik, &ek, 91, Arc::clone(&drop_next))
                    .await;
            let (i2, e2) = admitted_pair_for(&ik, &ek, 92).await;
            let factory = EchoFactory::default();
            let egress = EgressSessionHandle::start(e1, factory.clone()).unwrap();
            let ingress = IngressSessionHandle::start(i1).unwrap();
            egress
                .controller()
                .add_path(e2, MultipathPathObservation::default())
                .await
                .unwrap();
            ingress
                .add_path(i2, MultipathPathObservation::default())
                .await
                .unwrap();
            let mut stream = ingress
                .open_tcp_routed_with_config(
                    target("zero-budget-failover.test"),
                    BTreeMap::from([(PathId::new(91), 1), (PathId::new(92), 1)]),
                    MultipathConfig {
                        session_replication_budget_bytes: 0,
                        default_stream_replication_budget_bytes: 0,
                        retransmission_replication_enabled: false,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
            drop_next.store(true, Ordering::Release);
            stream.write_all(b"recovered").await.unwrap();
            for _ in 0..100 {
                if !drop_next.load(Ordering::Acquire) {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(!drop_next.load(Ordering::Acquire));
            ingress.close_path(PathId::new(91)).await.unwrap();
            let mut echoed = [0_u8; 9];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, b"recovered");
            stream.shutdown().await.unwrap();
            stream.read_to_end(&mut Vec::new()).await.unwrap();
            ingress.shutdown().await.unwrap();
            egress.wait().await.unwrap();
            factory.join().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn allowed_replication_sends_an_extra_copy_on_another_eligible_path() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (ik, ek) = keys();
            let drop_a = Arc::new(AtomicBool::new(false));
            let drop_b = Arc::new(AtomicBool::new(false));
            let (i1, e1) =
                admitted_pair_for_with_dropped_ingress_write(&ik, &ek, 101, drop_a.clone()).await;
            let (i2, e2) =
                admitted_pair_for_with_dropped_ingress_write(&ik, &ek, 102, drop_b.clone()).await;
            let factory = EchoFactory::default();
            let egress = EgressSessionHandle::start(e1, factory.clone()).unwrap();
            let ingress = IngressSessionHandle::start(i1).unwrap();
            egress
                .controller()
                .add_path(e2, MultipathPathObservation::default())
                .await
                .unwrap();
            ingress
                .add_path(i2, MultipathPathObservation::default())
                .await
                .unwrap();
            let mut stream = ingress
                .open_tcp_routed_with_config(
                    target("extra-replica.test"),
                    BTreeMap::from([(PathId::new(101), 1), (PathId::new(102), 1)]),
                    MultipathConfig {
                        session_replication_budget_bytes: 10_000,
                        default_stream_replication_budget_bytes: 10_000,
                        retransmission_replication_enabled: true,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
            drop_a.store(true, Ordering::Release);
            drop_b.store(true, Ordering::Release);
            stream.write_all(b"two-paths").await.unwrap();
            let mut echoed = [0_u8; 9];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, b"two-paths");
            assert!(!drop_a.load(Ordering::Acquire) && !drop_b.load(Ordering::Acquire));
            assert_eq!(
                ingress
                    .snapshot()
                    .streams
                    .values()
                    .next()
                    .unwrap()
                    .retransmissions,
                1
            );
            stream.shutdown().await.unwrap();
            stream.read_to_end(&mut Vec::new()).await.unwrap();
            ingress.shutdown().await.unwrap();
            egress.wait().await.unwrap();
            factory.join().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn session_close_retries_after_lost_control_or_ack() {
        for lose_ack in [false, true] {
            tokio::time::timeout(Duration::from_secs(3), async {
                let drop_next = Arc::new(AtomicBool::new(false));
                if lose_ack {
                    let (i, e) =
                        admitted_pair_with_dropped_egress_write(Arc::clone(&drop_next)).await;
                    let egress = EgressSessionHandle::start(e, EchoFactory::default()).unwrap();
                    let ingress = IngressSessionHandle::start(i).unwrap();
                    drop_next.store(true, Ordering::Release);
                    ingress.shutdown().await.unwrap();
                    assert!(!drop_next.load(Ordering::Acquire));
                    egress.wait().await.unwrap();
                } else {
                    let (ik, ek) = keys();
                    let (i, e) = admitted_pair_for_with_dropped_ingress_write(
                        &ik,
                        &ek,
                        79,
                        Arc::clone(&drop_next),
                    )
                    .await;
                    let egress = EgressSessionHandle::start(e, EchoFactory::default()).unwrap();
                    let ingress = IngressSessionHandle::start(i).unwrap();
                    drop_next.store(true, Ordering::Release);
                    ingress.shutdown().await.unwrap();
                    assert!(!drop_next.load(Ordering::Acquire));
                    egress.wait().await.unwrap();
                }
            })
            .await
            .unwrap();
        }
    }

    fn v2_actor_and_carrier() -> (SessionActor, DuplexStream, TlsPathAdmission, EchoFactory) {
        let limits = ProtocolLimits::default();
        let admission = TlsPathAdmission {
            session_id: SessionId::new(123),
            path_id: PathId::new(1),
            ready: PathReady {
                max_frame_payload: limits.max_frame_payload() as u64,
                max_control_payload: limits.max_control_payload() as u64,
                max_session_buffering: limits.max_session_buffering() as u64,
            },
            limits,
            next_frame_seq: 2,
            capabilities: CAPABILITY_TCP_STREAM | CAPABILITY_UDP_SESSION,
            replication_budget_bytes_per_second: 0,
        };
        let (peer, carrier) = duplex(64 * 1024);
        let path =
            ErasedAdmittedPath::from_tls(Box::new(carrier), admission.clone(), None, Vec::new());
        let (snapshots, _) = watch::channel(SessionSnapshot::initial(
            admission.session_id,
            admission.path_id,
        ));
        let factory = EchoFactory::default();
        let actor = SessionActor::new(
            path.records,
            SessionActorInit {
                diagnostics: None,
                role: ActorRole::Egress {
                    factory: Arc::new(factory.clone()),
                },
                udp_factory: None,
                session_id: admission.session_id,
                path_id: admission.path_id,
                ready: admission.ready.clone(),
                commands: None,
                snapshots,
                egress_status: Default::default(),
                status_provider: None,
                capabilities: admission.capabilities,
                session_replication_budget_bytes: 0,
                target_open_slots: None,
            },
        )
        .unwrap();
        (actor, peer, admission, factory)
    }

    #[tokio::test]
    async fn tls_join_and_final_path_loss_follow_owner_order() {
        for join_first in [false, true] {
            let (mut actor, _primary, initial, _) = v2_actor_and_carrier();
            let (_candidate, carrier) = duplex(64);
            let replacement = PathId::new(2);
            let pending = ErasedAdmittedPath::from_tls(
                Box::new(carrier),
                TlsPathAdmission {
                    path_id: replacement,
                    ..initial.clone()
                },
                None,
                Vec::new(),
            );
            let mut candidate = Some(pending);
            if join_first {
                actor
                    .add_erased_path(candidate.take().unwrap(), Default::default())
                    .unwrap();
            }
            let closed = actor
                .retire_path(initial.path_id, false, PathTerminationReason::PeerEof, None)
                .await
                .unwrap();
            assert_eq!(closed, !join_first);
            if let Some(candidate) = candidate {
                assert!(matches!(
                    actor.add_erased_path(candidate, Default::default()),
                    Err(SessionRuntimeError::Multipath(
                        MultipathError::SessionClosed
                    ))
                ));
                assert!(actor.attached_paths.borrow().is_empty());
            } else {
                assert_eq!(
                    actor
                        .attached_paths
                        .borrow()
                        .iter()
                        .copied()
                        .collect::<Vec<_>>(),
                    [replacement]
                );
            }
        }
    }

    #[tokio::test]
    async fn retries_a_pipelined_open_once_when_the_join_confirmation_is_lost() {
        let (mut actor, _primary, initial, factory) = v2_actor_and_carrier();
        let (candidate, carrier) = duplex(64 * 1024);
        let replacement = PathId::new(2);
        let attach = crate::TlsAttach {
            ingress_id: b"ingress".to_vec(),
            egress_id: b"egress".to_vec(),
            session_id: initial.session_id,
            path_id: replacement,
            capabilities: initial.capabilities,
            replication_budget_bytes_per_second: 0,
        };
        let limits = initial.limits;
        let mut sender = crate::TlsRecordStream::new(candidate, limits);
        let mut receiver = crate::TlsRecordStream::new(carrier, limits);
        let operation = Message::StreamOpen(StreamOpen {
            stream_id: StreamId::new(1).unwrap(),
            request_id: RequestId::new(7),
            target: target("pipeline.test"),
        });
        let retry = Message::SessionControl(SessionControl {
            sequence: 0,
            depends_on: None,
            frame_type: operation.frame_type(),
            eligible_paths: Vec::new(),
            payload: operation.encode(limits).unwrap(),
        });
        assert_eq!(
            attach
                .send_with_retries(&mut sender, limits, vec![retry.clone()])
                .await
                .unwrap(),
            3
        );
        assert!(matches!(
            crate::TlsAttach::receive(&mut receiver, limits, Some(SessionId::new(999))).await,
            Err(crate::PathAdmissionError::WrongPathIdentity)
        ));
        assert_eq!(factory.opened_count(), 0);
        drop(receiver);
        drop(sender);
        let (candidate, _) = duplex(64 * 1024);
        let mut records = crate::TlsRecordStream::new(candidate, limits);
        let udp = Message::UdpDatagram(UdpDatagram {
            association_id: 1,
            datagram_seq: 0,
            payload: b"unreliable".to_vec(),
        });
        assert!(matches!(
            attach
                .send_with_retries(&mut records, limits, vec![udp])
                .await,
            Err(crate::PathAdmissionError::UnexpectedMessage {
                actual: FrameType::UdpDatagram,
                ..
            })
        ));

        let (candidate, carrier) = duplex(64 * 1024);
        let mut sender = crate::TlsRecordStream::new(candidate, limits);
        let mut receiver = crate::TlsRecordStream::new(carrier, limits);
        attach
            .send_with_retries(&mut sender, limits, vec![retry.clone()])
            .await
            .unwrap();
        crate::TlsAttach::receive(&mut receiver, limits, Some(initial.session_id))
            .await
            .unwrap();
        let metadata = TlsPathAdmission {
            path_id: replacement,
            ..initial.clone()
        };
        let confirmation = attach.encode_ready(&metadata, 1).unwrap();
        actor
            .add_erased_path(
                ErasedAdmittedPath::from_tls(
                    Box::new(receiver.into_inner()),
                    metadata,
                    None,
                    confirmation,
                ),
                Default::default(),
            )
            .unwrap();
        let PathEvent::Frame { path_id, frame } = actor.path_events.recv().await.unwrap() else {
            panic!("pipelined business frame was not dispatched");
        };
        assert_eq!(path_id, replacement);
        actor.handle_frame(path_id, frame).await.unwrap();
        let completion = actor.factory_results.recv().await.unwrap();
        actor.handle_factory_completion(completion).await.unwrap();
        assert_eq!(factory.opened_count(), 1);

        let stream_id = StreamId::new(1).unwrap();
        let data = Message::StreamData(StreamData {
            stream_id,
            offset: 0,
            flags: 0,
            data: b"exactly once".to_vec(),
        });
        let data_frame = |path_id| {
            PathFrame::new(
                data.frame_type(),
                FrameFlags::empty(),
                initial.session_id,
                path_id,
                3,
                data.encode(limits).unwrap(),
                limits,
            )
            .unwrap()
        };
        actor
            .handle_frame(replacement, data_frame(replacement))
            .await
            .unwrap();
        let received = actor.session_received_total;
        assert_eq!(received, 12);
        // Drop the candidate without ever reading the readiness confirmation.
        drop(sender);
        assert!(
            !actor
                .retire_path(replacement, false, PathTerminationReason::PeerEof, None)
                .await
                .unwrap()
        );
        let original = PathFrame::new(
            retry.frame_type(),
            FrameFlags::empty(),
            initial.session_id,
            initial.path_id,
            2,
            retry.encode(limits).unwrap(),
            limits,
        )
        .unwrap();
        actor.handle_frame(initial.path_id, original).await.unwrap();
        assert_eq!(factory.opened_count(), 1);
        actor
            .handle_frame(initial.path_id, data_frame(initial.path_id))
            .await
            .unwrap();
        assert_eq!(actor.session_received_total, received);
        assert_eq!(actor.streams[&stream_id].receive.next_offset(), 12);
        assert!(actor.factory_results.try_recv().is_err());
    }

    #[tokio::test]
    async fn reordered_session_controls_wait_for_predecessors_and_deduplicate() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (i, e) = admitted_pair().await;
            let session_id = i.session_id();
            let path_id = i.path_id();
            let (mut io, mut noise) = i.into_transport().into_parts();
            let factory = EchoFactory::default();
            let egress = EgressSessionHandle::start(e, factory.clone()).unwrap();
            async fn send(
                io: &mut DuplexStream,
                noise: &mut NoiseTransport,
                session_id: SessionId,
                path_id: PathId,
                sequence: u64,
                inner: Message,
            ) {
                let limits = ProtocolLimits::default();
                let control = Message::SessionControl(SessionControl {
                    sequence,
                    depends_on: sequence.checked_sub(1),
                    frame_type: inner.frame_type(),
                    eligible_paths: Vec::new(),
                    payload: inner.encode(limits).unwrap(),
                });
                let frame = PathFrame::new(
                    control.frame_type(),
                    FrameFlags::empty(),
                    session_id,
                    path_id,
                    noise.next_send_nonce().unwrap(),
                    control.encode(limits).unwrap(),
                    limits,
                )
                .unwrap();
                io.write_all(&noise.seal_frame(&frame, limits).unwrap().encode())
                    .await
                    .unwrap();
            }
            let open = |id| {
                Message::StreamOpen(StreamOpen {
                    stream_id: StreamId::new(id).unwrap(),
                    request_id: RequestId::new(id as u128),
                    target: target("ordered.test"),
                })
            };
            send(&mut io, &mut noise, session_id, path_id, 1, open(2)).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(factory.tasks.lock().unwrap().is_empty());
            send(&mut io, &mut noise, session_id, path_id, 0, open(1)).await;
            for _ in 0..100 {
                if egress.controller().snapshot().active_streams == 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(factory.tasks.lock().unwrap().len(), 2);
            send(&mut io, &mut noise, session_id, path_id, 0, open(1)).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(factory.tasks.lock().unwrap().len(), 2);
            send(
                &mut io,
                &mut noise,
                session_id,
                path_id,
                2,
                Message::SessionClose(SessionClose {
                    error: ErrorClass::PathFailure,
                    reason: Vec::new(),
                }),
            )
            .await;
            // Wait for the peer to consume SessionClose before closing the
            // synthetic carrier. A fixed sleep races the actor on Windows and
            // can turn orderly Session shutdown into an unrelated PathClosed.
            let limits = ProtocolLimits::default();
            let mut peer = NoiseRecordStream::new(io, noise, limits);
            loop {
                let frame = crate::CompleteFrameTransport::receive_frame(&mut peer)
                    .await
                    .unwrap()
                    .expect("peer acknowledges SessionClose before carrier closure");
                if matches!(
                    Message::decode(frame.header().frame_type(), frame.payload(), limits).unwrap(),
                    Message::SessionControlAck(ack) if ack.highest_contiguous == 2
                ) {
                    break;
                }
            }
            drop(peer);
            egress.wait().await.unwrap();
            factory.join().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancellation_before_original_control_prevents_late_open() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (i, e) = admitted_pair().await;
            let session_id = i.session_id();
            let path_id = i.path_id();
            let (mut io, mut noise) = i.into_transport().into_parts();
            let factory = EchoFactory::default();
            let egress = EgressSessionHandle::start(e, factory.clone()).unwrap();
            async fn send(
                io: &mut DuplexStream,
                noise: &mut NoiseTransport,
                session: SessionId,
                path: PathId,
                message: Message,
            ) {
                let limits = ProtocolLimits::default();
                let frame = PathFrame::new(
                    message.frame_type(),
                    FrameFlags::empty(),
                    session,
                    path,
                    noise.next_send_nonce().unwrap(),
                    message.encode(limits).unwrap(),
                    limits,
                )
                .unwrap();
                io.write_all(&noise.seal_frame(&frame, limits).unwrap().encode())
                    .await
                    .unwrap();
            }
            let open = |sequence: u64, id: u64| {
                let inner = Message::StreamOpen(StreamOpen {
                    stream_id: StreamId::new(id).unwrap(),
                    request_id: RequestId::new(u128::from(id)),
                    target: target("never-open-cancelled.test"),
                });
                Message::SessionControl(SessionControl {
                    sequence,
                    depends_on: sequence.checked_sub(1),
                    frame_type: inner.frame_type(),
                    eligible_paths: Vec::new(),
                    payload: inner.encode(ProtocolLimits::default()).unwrap(),
                })
            };
            let cancel = Message::SessionControlCancel(SessionControlCancel {
                sequence: 1,
                flow: SessionControlFlow::Stream(StreamId::new(2).unwrap()),
            });
            send(&mut io, &mut noise, session_id, path_id, cancel).await;
            send(&mut io, &mut noise, session_id, path_id, open(1, 2)).await;
            send(&mut io, &mut noise, session_id, path_id, open(0, 1)).await;
            for _ in 0..100 {
                if egress.controller().snapshot().active_streams == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            send(&mut io, &mut noise, session_id, path_id, open(1, 2)).await;
            send(&mut io, &mut noise, session_id, path_id, open(2, 3)).await;
            for _ in 0..100 {
                if egress.controller().snapshot().active_streams == 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(factory.tasks.lock().unwrap().len(), 2);
            let close = Message::SessionClose(SessionClose {
                error: ErrorClass::PathFailure,
                reason: Vec::new(),
            });
            send(
                &mut io,
                &mut noise,
                session_id,
                path_id,
                Message::SessionControl(SessionControl {
                    sequence: 3,
                    depends_on: Some(2),
                    frame_type: close.frame_type(),
                    eligible_paths: Vec::new(),
                    payload: close.encode(ProtocolLimits::default()).unwrap(),
                }),
            )
            .await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(io);
            egress.wait().await.unwrap();
            factory.join().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn replicated_open_is_applied_once_and_survives_first_path_loss() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (ingress_key, egress_key) = keys();
            let (i1, e1) = admitted_pair_for(&ingress_key, &egress_key, 81).await;
            let (i2, e2) = admitted_pair_for(&ingress_key, &egress_key, 82).await;
            let factory = EchoFactory::default();
            let egress = EgressSessionHandle::start(e1, factory.clone()).unwrap();
            let ingress = IngressSessionHandle::start(i1).unwrap();
            egress
                .controller()
                .add_path(e2, MultipathPathObservation::default())
                .await
                .unwrap();
            ingress
                .add_path(i2, MultipathPathObservation::default())
                .await
                .unwrap();
            let mut stream = ingress
                .open_tcp_routed(
                    target("replicated.test"),
                    BTreeMap::from([(PathId::new(81), 1), (PathId::new(82), 1)]),
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!(factory.tasks.lock().unwrap().len(), 1);
            ingress.close_path(PathId::new(81)).await.unwrap();
            stream.write_all(b"survived").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, b"survived");
            ingress.shutdown().await.unwrap();
            egress.wait().await.unwrap();
            factory.join().await;
        })
        .await
        .unwrap();
    }

    fn class(name: &str, priority: u8, share: u32) -> TrafficClassConfig {
        TrafficClassConfig {
            name: name.to_owned(),
            priority,
            share,
        }
    }

    #[test]
    fn ack_ranges_must_be_covered_by_emitted_intervals() {
        let emitted = [
            AckRange { start: 0, end: 4 },
            AckRange { start: 10, end: 14 },
        ];
        assert!(SessionActor::ack_range_is_emitted(
            &emitted,
            AckRange { start: 1, end: 4 }
        ));
        assert!(SessionActor::ack_range_is_emitted(
            &emitted,
            AckRange { start: 10, end: 14 }
        ));
        assert!(!SessionActor::ack_range_is_emitted(
            &emitted,
            AckRange { start: 5, end: 10 }
        ));
        assert!(!SessionActor::ack_range_is_emitted(
            &emitted,
            AckRange { start: 0, end: 15 }
        ));
    }

    #[tokio::test]
    async fn class_metadata_stays_on_ingress_while_egress_uses_uniform_wire_open() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (ingress_path, egress_path) = admitted_pair_with_classes(true).await;
            let factory = EchoFactory::default();
            let egress = EgressSessionHandle::start(egress_path, factory.clone()).unwrap();
            let ingress = IngressSessionHandle::start(ingress_path).unwrap();
            let profile = class("interactive", 200, 3);
            let mut stream = ingress
                .open_tcp_routed_with_config(
                    target("class.test"),
                    BTreeMap::new(),
                    MultipathConfig {
                        traffic_class: Some(profile.clone()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let payload = vec![0x7a; 48 * 1024];
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload);
            for _ in 0..30 {
                if ingress
                    .snapshot()
                    .streams
                    .values()
                    .any(|stream| stream.closed_at_ms.is_some())
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let observed = ingress.snapshot().streams.values().next().unwrap().clone();
            assert_eq!(observed.traffic_class, Some(profile.clone()));
            assert_eq!(observed.bytes_sent, payload.len() as u64);
            assert_eq!(observed.bytes_received, payload.len() as u64);
            assert_eq!(observed.target.hostname, b"class.test");
            assert!(observed.opened_at_ms > 0);
            assert_eq!(
                egress
                    .controller()
                    .snapshot()
                    .streams
                    .values()
                    .next()
                    .unwrap()
                    .traffic_class,
                None
            );
            ingress.shutdown().await.unwrap();
            egress.wait().await.unwrap();
            factory.join().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn actual_pending_streams_are_arbitrated_by_class_share_not_flow_count() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (ingress_path, mut peer) = admitted_pair_with_classes(true).await;
            let id = ingress_path.session_id();
            let path = ingress_path.path_id();
            let ready = ingress_path.limits().clone();
            let initial = SessionSnapshot {
                session_id: id,
                path_id: path,
                ready_paths: 1,
                ready_path_ids: vec![path],
                path_states: BTreeMap::from([(path, pathchord_core::PathState::Active)]),
                path_lifecycles: BTreeMap::new(),
                state: pathchord_core::SessionState::Active,
                created_at_ms: None,
                last_change_at_ms: None,
                degraded_paths: 0,
                effective_capacity_bps: 0,
                egress_aggregate_capacity_bps: 0,
                target_path_count: 1,
                path_quality: Default::default(),
                demand: Default::default(),
                active_streams: 0,
                active_udp_associations: 0,
                pending_session_controls: 0,
                egress_status: None,
                streams: Default::default(),
                pending_stream_opens: 0,
                retained_outbound_bytes: 0,
                bytes_sent: 0,
                bytes_received: 0,
                closed: false,
                trust_failure: false,
            };
            let (snapshots, _) = watch::channel(initial);
            let mut actor = SessionActor::new(
                ingress_path.into_transport(),
                SessionActorInit {
                    diagnostics: None,
                    role: ActorRole::Ingress,
                    udp_factory: None,
                    session_id: id,
                    path_id: path,
                    ready,
                    commands: None,
                    snapshots,
                    egress_status: Default::default(),
                    status_provider: None,
                    capabilities: 0,
                    session_replication_budget_bytes: 8 * 1024 * 1024,
                    target_open_slots: None,
                },
            )
            .unwrap();
            actor.chunk_size = 128;
            let mut peers = Vec::new();
            for index in 1..=4 {
                let stream_id = StreamId::new(index).unwrap();
                let (io, peer) = duplex(1024);
                peers.push(peer);
                let profile = if index == 1 {
                    class("high", 255, 3)
                } else {
                    class("low", 0, 1)
                };
                actor.observe_open(stream_id, target("queued.test"), Some(profile.clone()));
                actor
                    .spawn_active_stream(
                        stream_id,
                        Box::new(io),
                        None,
                        Some(profile),
                        FlowReplicationBudget::unlimited(8 * 1024 * 1024),
                    )
                    .unwrap();
                let count = if index == 1 { 192 } else { 64 };
                for _ in 0..count {
                    let permit = actor
                        .send_budget
                        .clone()
                        .try_acquire_many_owned(128)
                        .unwrap();
                    actor
                        .queue_stream_data(stream_id, vec![index as u8; 128], permit)
                        .await
                        .unwrap();
                }
            }
            let mut counts = [0; 4];
            for _ in 0..12 {
                actor.flush_business().await.unwrap();
                for _ in 0..8 {
                    let frame = peer.transport_mut().receive_frame().await.unwrap().unwrap();
                    let message = Message::decode(
                        frame.header().frame_type(),
                        frame.payload(),
                        ProtocolLimits::default(),
                    )
                    .unwrap();
                    let Message::StreamData(data) = message else {
                        panic!("business arbitration emits DATA");
                    };
                    counts[data.stream_id.get() as usize - 1] += 1;
                }
            }
            assert!((70..=74).contains(&counts[0]), "{counts:?}");
            for low in &counts[1..] {
                assert!((7..=9).contains(low), "{counts:?}");
            }
            actor
                .send_message(Message::Heartbeat(Heartbeat { control_seq: 0 }))
                .await
                .unwrap();
            let frame = peer.transport_mut().receive_frame().await.unwrap().unwrap();
            assert_eq!(frame.header().frame_type(), FrameType::Heartbeat);
            actor.cleanup().await;
            drop(peers);
        })
        .await
        .unwrap();
    }
    #[derive(Clone)]
    pub(super) struct EchoUdpFactory;
    struct EchoUdpSocket {
        pending: VecDeque<Vec<u8>>,
    }

    struct CountingUdpFactory(Arc<std::sync::atomic::AtomicUsize>);
    struct CountingUdpSocket(Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for CountingUdpSocket {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    #[async_trait]
    impl crate::UdpTargetSocket for CountingUdpSocket {
        fn target_visible_port(&self) -> u16 {
            5353
        }
        async fn send_datagram(&mut self, _: &[u8]) -> Result<(), crate::UdpTargetError> {
            Ok(())
        }
        async fn receive_datagram(&mut self, _: usize) -> Result<Vec<u8>, crate::UdpTargetError> {
            pending().await
        }
    }
    #[async_trait]
    impl UdpTargetFactory for CountingUdpFactory {
        async fn open(
            &self,
            _: TargetEndpoint,
        ) -> Result<crate::BoxedUdpTargetSocket, crate::UdpTargetError> {
            Ok(Box::new(CountingUdpSocket(self.0.clone())))
        }
    }

    #[tokio::test]
    async fn egress_cache_preserves_active_opens_and_retires_pending_targets_on_reset() {
        let (_i, e) = admitted_pair().await;
        let session_id = e.session_id();
        let path_id = e.path_id();
        let ready = e.limits().clone();
        let factory = EchoFactory::default();
        let (snapshots, _) = watch::channel(SessionSnapshot::initial(session_id, path_id));
        let slots = Arc::new(Semaphore::new(2));
        let mut actor = SessionActor::new(
            e.into_transport(),
            SessionActorInit {
                diagnostics: None,
                role: ActorRole::Egress {
                    factory: Arc::new(factory.clone()),
                },
                udp_factory: None,
                session_id,
                path_id,
                ready,
                commands: None,
                snapshots,
                egress_status: Default::default(),
                status_provider: None,
                capabilities: CAPABILITY_TCP_STREAM,
                session_replication_budget_bytes: 0,
                target_open_slots: Some(slots.clone()),
            },
        )
        .unwrap();
        let open = |id| StreamOpen {
            stream_id: StreamId::new(id).unwrap(),
            request_id: RequestId::new(u128::from(id)),
            target: target("cache.test"),
        };
        let live = open(1);
        actor
            .handle_egress_open(path_id, live.clone(), None)
            .await
            .unwrap();
        let first = actor.factory_results.recv().await.unwrap();
        actor.handle_factory_completion(first).await.unwrap();
        for id in 2..=MAX_EGRESS_REQUEST_CACHE as u64 {
            let request = open(id);
            actor.egress_requests.insert(
                request.request_id,
                CachedEgressOpen {
                    traffic_class: None,
                    request,
                    result: CachedOpenResult::Pending,
                    eligible_paths: BTreeMap::new(),
                    unrestricted_paths: true,
                },
            );
        }
        assert!(!actor.reserve_egress_request_slot());
        actor
            .handle_egress_open(path_id, live.clone(), None)
            .await
            .unwrap();
        assert_eq!(factory.opened_count(), 1);
        actor
            .reset_stream(live.stream_id, false, Vec::new())
            .await
            .unwrap();
        actor
            .handle_egress_open(path_id, live.clone(), None)
            .await
            .unwrap();
        assert_eq!(
            factory.opened_count(),
            1,
            "replay after close must not redial"
        );
        assert!(actor.reserve_egress_request_slot());
        assert!(!actor.egress_requests.contains_key(&live.request_id));
        let reset = open(MAX_EGRESS_REQUEST_CACHE as u64 + 1);
        actor
            .handle_egress_open(path_id, reset.clone(), None)
            .await
            .unwrap();
        let completed = actor.factory_results.recv().await.unwrap();
        actor
            .reset_stream(reset.stream_id, false, Vec::new())
            .await
            .unwrap();
        actor.handle_factory_completion(completed).await.unwrap();
        assert!(actor.streams.is_empty());
        assert!(actor.opening_tasks.is_empty());
        assert_eq!(slots.available_permits(), 2);
        assert!(actor.reserve_egress_request_slot());
        actor.cleanup().await;
        factory.join().await;
    }

    #[tokio::test]
    async fn reset_releases_undelivered_and_reordered_bytes_once_and_forgets_retransmissions() {
        let (i, _peer) = admitted_pair().await;
        let path_id = i.path_id();
        let session_id = i.session_id();
        let ready = i.limits().clone();
        let (snapshots, _) = watch::channel(SessionSnapshot::initial(session_id, path_id));
        let mut actor = SessionActor::new(
            i.into_transport(),
            SessionActorInit {
                diagnostics: None,
                role: ActorRole::Ingress,
                udp_factory: None,
                session_id,
                path_id,
                ready,
                commands: None,
                snapshots,
                egress_status: Default::default(),
                status_provider: None,
                capabilities: CAPABILITY_TCP_STREAM,
                session_replication_budget_bytes: 0,
                target_open_slots: None,
            },
        )
        .unwrap();
        let initial_limit = actor.local_session_limit;
        let stream_id = StreamId::new(1).unwrap();
        let (io, _app) = duplex(128);
        actor
            .spawn_active_stream(
                stream_id,
                Box::new(io),
                None,
                None,
                FlowReplicationBudget::unlimited(0),
            )
            .unwrap();
        let data = |offset, bytes: &[u8]| StreamData {
            stream_id,
            offset,
            flags: 0,
            data: bytes.to_vec(),
        };
        actor
            .handle_stream_data(path_id, data(0, b"abc"))
            .await
            .unwrap();
        let delivered = actor.stream_events.recv().await.unwrap();
        actor.handle_stream_event(delivered).await.unwrap();
        actor
            .handle_stream_data(path_id, data(3, b"de"))
            .await
            .unwrap();
        let late_delivered = actor.stream_events.recv().await.unwrap();
        actor
            .handle_stream_data(path_id, data(8, b"xy"))
            .await
            .unwrap();
        let outbound = data(0, b"unacknowledged");
        actor
            .multipath
            .retain_stream_data(outbound, "default", path_id)
            .unwrap();

        actor
            .reset_stream(stream_id, false, Vec::new())
            .await
            .unwrap();
        // Three credited bytes plus two with their Delivered event in flight
        // and two held beyond the gap. No other Stream can publish a WINDOW yet.
        assert_eq!(actor.local_session_limit, initial_limit + 7);
        actor.handle_stream_event(late_delivered).await.unwrap();
        assert_eq!(actor.local_session_limit, initial_limit + 7);
        assert_eq!(actor.inbound_budget.available_permits(), actor.buffer_limit);
        assert!(actor.released_session_credit);
        assert!(matches!(
            actor
                .multipath
                .retransmit_range(stream_id, 0, None, ScheduleDirection::Upstream, None),
            Err(MultipathError::ConflictingRetainedRange)
        ));
        let (io, _new_app) = duplex(128);
        let next_id = StreamId::new(2).unwrap();
        actor
            .spawn_active_stream(
                next_id,
                Box::new(io),
                None,
                None,
                FlowReplicationBudget::unlimited(0),
            )
            .unwrap();
        actor.send_window(next_id).await.unwrap();
        assert!(!actor.released_session_credit);
        assert!(actor.session_control_sender.pending().any(|(_, pending)| {
            matches!(&pending.message, SessionControlEntry::Control(control)
                if matches!(Message::decode(control.frame_type, &control.payload,actor.limits),
                    Ok(Message::StreamWindow(window)) if window.stream_id == next_id && window.session_limit == initial_limit + 7))
        }));
    }

    #[tokio::test]
    async fn udp_terminal_controls_and_receive_overflow_release_all_association_state() {
        let (i, _peer) = admitted_pair().await;
        let path_id = i.path_id();
        let session_id = i.session_id();
        let ready = i.limits().clone();
        let (snapshots, _) = watch::channel(SessionSnapshot::initial(session_id, path_id));
        let mut actor = SessionActor::new(
            i.into_transport(),
            SessionActorInit {
                diagnostics: None,
                role: ActorRole::Ingress,
                udp_factory: None,
                session_id,
                path_id,
                ready,
                commands: None,
                snapshots,
                egress_status: Default::default(),
                status_provider: None,
                capabilities: CAPABILITY_UDP_SESSION,
                session_replication_budget_bytes: 0,
                target_open_slots: None,
            },
        )
        .unwrap();

        for action in ["open_failed", "overflow", "peer_close", "local_close"] {
            let id = actor.next_udp_association_id;
            let (datagrams, _consumer) = mpsc::channel(1);
            let (reply, opened) = oneshot::channel();
            actor
                .handle_command(IngressCommand::OpenUdp {
                    target: target("cleanup.test"),
                    datagrams,
                    eligible_paths: None,
                    multipath_config: Some(MultipathConfig {
                        traffic_class: Some(class("dns", 1, 1)),
                        ..Default::default()
                    }),
                    reply,
                })
                .await
                .unwrap();
            if action == "open_failed" {
                actor
                    .handle_udp_message(Message::UdpOpenErr(UdpOpenErr {
                        association_id: id,
                        error: ErrorClass::TargetFailure,
                        reason: Vec::new(),
                    }))
                    .await
                    .unwrap();
                assert!(opened.await.unwrap().is_err());
            } else {
                actor
                    .handle_udp_message(Message::UdpOpenOk(pathchord_core::UdpOpenOk {
                        association_id: id,
                        target_visible_port: 53,
                    }))
                    .await
                    .unwrap();
                assert_eq!(opened.await.unwrap(), Ok(id));
                let datagram = UdpDatagram {
                    association_id: id,
                    datagram_seq: 0,
                    payload: vec![7],
                };
                actor.queue_udp(datagram.clone(), None);
                match action {
                    "overflow" => {
                        actor
                            .handle_udp_message(Message::UdpDatagram(datagram.clone()))
                            .await
                            .unwrap();
                        actor
                            .handle_udp_message(Message::UdpDatagram(datagram))
                            .await
                            .unwrap();
                    }
                    "peer_close" => actor
                        .handle_udp_message(Message::UdpClose(UdpClose {
                            association_id: id,
                            error: ErrorClass::PathFailure,
                            reason: Vec::new(),
                        }))
                        .await
                        .unwrap(),
                    "local_close" => {
                        let (reply, closed) = oneshot::channel();
                        actor
                            .handle_command(IngressCommand::CloseUdp {
                                association_id: id,
                                reply,
                            })
                            .await
                            .unwrap();
                        actor.flush_business().await.unwrap();
                        actor.udp_drained.notified().await;
                        actor.finish_pending_udp_closes().await.unwrap();
                        assert_eq!(closed.await.unwrap(), Ok(()));
                    }
                    _ => unreachable!(),
                }
            }
            assert!(actor.pending_ingress_udp.is_empty() && actor.ingress_udp.is_empty());
            assert!(actor.udp_send_sequences.is_empty() && actor.udp_classes.is_empty());
            assert!(actor.pending_udp.is_empty() && actor.closing_udp.is_empty());
            assert_eq!(actor.send_budget.available_permits(), actor.buffer_limit);
        }
    }

    #[tokio::test]
    async fn datagram_framing_at_negotiated_limit_keeps_session_open() {
        let (i, e) = admitted_pair().await;
        let max = i.limits().max_frame_payload as usize;
        let egress =
            EgressSessionHandle::start_with_udp(e, EchoFactory::default(), EchoUdpFactory).unwrap();
        let ingress = IngressSessionHandle::start(i).unwrap();
        let mut udp = ingress.open_udp(target("boundary.test")).await.unwrap();
        assert_eq!(
            udp.send(vec![1; max - 3]).await,
            Err(OpenUdpError::ResourceLimit)
        );
        let payload = vec![2; max - 4]; // one-byte ID and sequence, two-byte length
        udp.send(payload.clone()).await.unwrap();
        assert_eq!(udp.receive().await.unwrap(), payload);
        udp.close().await.unwrap();
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
    }

    #[derive(Clone, Default)]
    struct StalledUdpTarget {
        open_started: Arc<tokio::sync::Notify>,
        send_started: Arc<tokio::sync::Notify>,
        read_started: Arc<tokio::sync::Notify>,
        release_open: Arc<tokio::sync::Notify>,
        release_send: Arc<tokio::sync::Notify>,
        socket_dropped: Arc<tokio::sync::Notify>,
    }

    struct StalledSocket(StalledUdpTarget);

    impl Drop for StalledSocket {
        fn drop(&mut self) {
            self.0.socket_dropped.notify_one();
        }
    }

    #[async_trait]
    impl UdpTargetFactory for StalledUdpTarget {
        async fn open(
            &self,
            _: TargetEndpoint,
        ) -> Result<crate::BoxedUdpTargetSocket, crate::UdpTargetError> {
            self.open_started.notify_one();
            self.release_open.notified().await;
            Ok(Box::new(StalledSocket(self.clone())))
        }
    }

    #[async_trait]
    impl crate::UdpTargetSocket for StalledSocket {
        fn target_visible_port(&self) -> u16 {
            53
        }
        async fn send_datagram(&mut self, _: &[u8]) -> Result<(), crate::UdpTargetError> {
            self.0.send_started.notify_one();
            self.0.release_send.notified().await;
            Ok(())
        }
        async fn receive_datagram(&mut self, _: usize) -> Result<Vec<u8>, crate::UdpTargetError> {
            self.0.read_started.notify_one();
            pending().await
        }
    }

    async fn tcp_round_trip(stream: &mut BoxedSessionStream) {
        stream.write_all(b"t").await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b't');
    }

    #[tokio::test(start_paused = true)]
    async fn slow_udp_target_io_allows_tcp_and_heartbeat_on_the_same_session() {
        let (i, e) = admitted_pair().await;
        let factory = StalledUdpTarget::default();
        let egress =
            EgressSessionHandle::start_with_udp(e, EchoFactory::default(), factory.clone())
                .unwrap();
        let ingress = IngressSessionHandle::start(i).unwrap();
        let mut stream = ingress.open_tcp(target("tcp.test")).await.unwrap();
        let open = ingress.open_udp(target("udp.test"));
        let check_open = async {
            factory.open_started.notified().await;
            tcp_round_trip(&mut stream).await;
            // A fresh STATUS_REPORT is also sent by the actor while UDP is pending.
            let initial_report = ingress
                .snapshot()
                .egress_status
                .map(|s| s.report.report_seqno);
            tokio::time::sleep(STATUS_REPORT_INTERVAL + MIN_RETRANSMISSION_TIMEOUT).await;
            let latest = ingress
                .snapshot()
                .egress_status
                .unwrap()
                .report
                .report_seqno;
            assert!(initial_report.is_none_or(|seq| latest > seq));
            factory.release_open.notify_one();
        };
        let (opened, ()) = tokio::join!(open, check_open);
        let udp = opened.unwrap();
        factory.read_started.notified().await;
        tokio::time::timeout(Duration::from_secs(1), tcp_round_trip(&mut stream))
            .await
            .unwrap();
        udp.send(vec![1]).await.unwrap();
        factory.send_started.notified().await;
        tokio::time::timeout(Duration::from_secs(1), tcp_round_trip(&mut stream))
            .await
            .unwrap();
        factory.release_send.notify_one();
        udp.close().await.unwrap();
        factory.socket_dropped.notified().await;
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn udp_handle_drop_releases_the_socket_after_full_command_queue() {
        let (i, e) = admitted_pair().await;
        let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let egress = EgressSessionHandle::start_with_udp(
            e,
            EchoFactory::default(),
            CountingUdpFactory(Arc::clone(&closed)),
        )
        .unwrap();
        let ingress = IngressSessionHandle::start(i).unwrap();
        let udp = ingress.open_udp(target("udp.test")).await.unwrap();
        // Reserve every channel slot to exercise the unsuccessful try_send in Drop.
        let reservations = ingress
            .commands
            .reserve_many(COMMAND_QUEUE_CAPACITY)
            .await
            .unwrap();
        drop(udp);
        tokio::time::sleep(3 * MIN_RETRANSMISSION_TIMEOUT).await;
        assert_eq!(closed.load(Ordering::SeqCst), 1);
        assert_eq!(ingress.snapshot().active_udp_associations, 0);
        drop(reservations);
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn abandoned_udp_open_cancels_pending_factory_before_its_deadline() {
        let (i, e) = admitted_pair().await;
        let factory = StalledUdpTarget::default();
        let egress =
            EgressSessionHandle::start_with_udp(e, EchoFactory::default(), factory.clone())
                .unwrap();
        let ingress = IngressSessionHandle::start(i).unwrap();
        let mut open = Box::pin(ingress.open_udp(target("udp.test")));
        tokio::select! {
            _ = &mut open => panic!("UDP target open should remain pending"),
            _ = factory.open_started.notified() => {}
        }
        drop(open);
        tokio::time::sleep(3 * MIN_RETRANSMISSION_TIMEOUT).await;
        // The first open must expire before its factory could produce a socket.
        // Notify releases exactly the next factory waiter (or stores the permit).
        factory.release_open.notify_one();
        let new =
            tokio::time::timeout(Duration::from_secs(1), ingress.open_udp(target("udp.test")))
                .await
                .unwrap()
                .unwrap();
        new.close().await.unwrap();
        factory.socket_dropped.notified().await;
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn target_deadlines_release_permits_and_preserve_another_stream() {
        struct Factory {
            stalled_peer: Mutex<Option<DuplexStream>>,
            echo: EchoFactory,
        }
        #[async_trait]
        impl EgressStreamFactory for Factory {
            async fn open(
                &self,
                target: TargetEndpoint,
            ) -> Result<BoxedSessionStream, EgressStreamOpenError> {
                match target.hostname.as_slice() {
                    b"pending.test" => pending().await,
                    b"stalled.test" => {
                        let (io, peer) = duplex(1);
                        *self.stalled_peer.lock().unwrap() = Some(peer);
                        Ok(Box::new(io))
                    }
                    _ => self.echo.open(target).await,
                }
            }
        }
        let (i, e) = admitted_pair().await;
        let window = i.limits().max_session_buffering;
        let slots = Arc::new(Semaphore::new(2));
        let egress = EgressSessionHandle::start_inner(
            e,
            Factory {
                stalled_peer: Mutex::new(None),
                echo: EchoFactory::default(),
            },
            None,
            EgressStatusConfig::default(),
            None,
            Some(slots.clone()),
            None,
        )
        .unwrap();
        let ingress = IngressSessionHandle::start(i).unwrap();
        let mut echo = ingress.open_tcp(target("echo.test")).await.unwrap();
        assert!(matches!(
            ingress.open_tcp(target("pending.test")).await,
            Err(OpenStreamError::Rejected {
                error: ErrorClass::TargetFailure,
                ..
            })
        ));
        assert_eq!(slots.available_permits(), 1);
        let mut stalled = ingress.open_tcp(target("stalled.test")).await.unwrap();
        stalled.write_all(&vec![7; window as usize]).await.unwrap();
        let mut observations = ingress.snapshots.clone();
        tokio::time::timeout(
            Duration::from_secs(2),
            observations.wait_for(|snapshot| {
                snapshot
                    .streams
                    .values()
                    .any(|s| s.target.hostname == b"stalled.test" && s.bytes_acked == window)
            }),
        )
        .await
        .expect("stalled Stream consumes the entire negotiated Session window")
        .unwrap();
        tokio::time::timeout(
            TARGET_WRITE_TIMEOUT + Duration::from_secs(2),
            observations.wait_for(|snapshot| {
                snapshot.streams.values().any(|s| {
                    s.target.hostname == b"stalled.test"
                        && s.close_reason.as_deref() == Some("target_failure")
                })
            }),
        )
        .await
        .expect("stalled Stream should time out")
        .unwrap();
        assert_eq!(slots.available_permits(), 1);
        tokio::time::timeout(Duration::from_secs(1), tcp_round_trip(&mut echo))
            .await
            .expect("surviving Stream regains Session credit");
        ingress.shutdown().await.unwrap();
        egress.wait().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn stream_target_write_timeout_tracks_idle_time_and_releases_stalled_writes() {
        let (mut writer, mut reader) = duplex(1);
        let task = tokio::spawn(async move { write_with_idle_timeout(&mut writer, b"1234").await });
        for byte in b"123" {
            tokio::time::sleep(TARGET_WRITE_TIMEOUT / 2).await;
            assert_eq!(reader.read_u8().await.unwrap(), *byte);
        }
        task.await.unwrap().unwrap();
        assert_eq!(reader.read_u8().await.unwrap(), b'4');
        let (mut stalled, _reader) = duplex(1);
        let error = write_with_idle_timeout(&mut stalled, b"12")
            .await
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_deadline_includes_a_full_command_queue() {
        let (tx, _rx) = mpsc::channel(1);
        tx.send(IngressCommand::Shutdown).await.unwrap();
        let mut task = tokio::spawn(pending());
        let start = Instant::now();
        assert!(matches!(
            shutdown_session(&tx, Some(&mut task)).await,
            Err(SessionRuntimeError::ShutdownTimeout)
        ));
        assert_eq!(start.elapsed(), SESSION_SHUTDOWN_TIMEOUT);
        assert!(task.is_finished());
    }

    #[tokio::test]
    async fn udp_open_and_close_controls_recover_after_loss() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (ik, ek) = keys();
            let drop_next = Arc::new(AtomicBool::new(false));
            let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (i, e) =
                admitted_pair_for_with_dropped_ingress_write(&ik, &ek, 93, drop_next.clone()).await;
            let egress = EgressSessionHandle::start_with_udp(
                e,
                EchoFactory::default(),
                CountingUdpFactory(closed.clone()),
            )
            .unwrap();
            let ingress = IngressSessionHandle::start(i).unwrap();
            drop_next.store(true, Ordering::Release);
            let udp = ingress.open_udp(target("udp-retry.test")).await.unwrap();
            assert!(!drop_next.load(Ordering::Acquire));
            for _ in 0..100 {
                if ingress.snapshot().active_udp_associations == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(ingress.snapshot().active_udp_associations, 1);
            tokio::time::sleep(Duration::from_millis(150)).await;
            drop_next.store(true, Ordering::Release);
            udp.close().await.unwrap();
            assert!(!drop_next.load(Ordering::Acquire));
            for _ in 0..50 {
                if closed.load(Ordering::SeqCst) == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(closed.load(Ordering::SeqCst), 1);
            ingress.shutdown().await.unwrap();
            egress.wait().await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn udp_open_result_retries_after_loss() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let drop_next = Arc::new(AtomicBool::new(false));
            let (i, e) = admitted_pair_with_dropped_egress_write(drop_next.clone()).await;
            let egress =
                EgressSessionHandle::start_with_udp(e, EchoFactory::default(), EchoUdpFactory)
                    .unwrap();
            let ingress = IngressSessionHandle::start(i).unwrap();
            drop_next.store(true, Ordering::Release);
            let udp = ingress
                .open_udp(target("udp-response-retry.test"))
                .await
                .unwrap();
            assert!(!drop_next.load(Ordering::Acquire));
            udp.close().await.unwrap();
            ingress.shutdown().await.unwrap();
            egress.wait().await.unwrap();
        })
        .await
        .unwrap();
    }
    #[async_trait]
    impl crate::UdpTargetSocket for EchoUdpSocket {
        fn target_visible_port(&self) -> u16 {
            5353
        }
        async fn send_datagram(&mut self, payload: &[u8]) -> Result<(), crate::UdpTargetError> {
            self.pending.push_back(payload.to_vec());
            Ok(())
        }
        async fn receive_datagram(
            &mut self,
            _maximum: usize,
        ) -> Result<Vec<u8>, crate::UdpTargetError> {
            match self.pending.pop_front() {
                Some(payload) => Ok(payload),
                None => pending().await,
            }
        }
    }
    #[async_trait]
    impl UdpTargetFactory for EchoUdpFactory {
        async fn open(
            &self,
            _target: TargetEndpoint,
        ) -> Result<crate::BoxedUdpTargetSocket, crate::UdpTargetError> {
            Ok(Box::new(EchoUdpSocket {
                pending: VecDeque::new(),
            }))
        }
    }
    #[tokio::test]
    async fn negotiated_udp_classes_round_trip_without_using_tcp_stream_budget() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (i, e) = admitted_pair_with_classes(true).await;
            let factory = EchoFactory::default();
            let egress =
                EgressSessionHandle::start_with_udp(e, factory.clone(), EchoUdpFactory).unwrap();
            let ingress = IngressSessionHandle::start(i).unwrap();
            let mut udp = ingress
                .open_udp_routed_with_config(
                    target("udp-class.test"),
                    BTreeMap::new(),
                    MultipathConfig {
                        traffic_class: Some(class("dns", 220, 2)),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            udp.send(b"first".to_vec()).await.unwrap();
            assert_eq!(udp.receive().await, Some(b"first".to_vec()));
            udp.send(b"second".to_vec()).await.unwrap();
            assert_eq!(udp.receive().await, Some(b"second".to_vec()));
            udp.close().await.unwrap();
            assert_eq!(ingress.snapshot().active_streams, 0);
            ingress.shutdown().await.unwrap();
            egress.wait().await.unwrap();
            factory.join().await;
        })
        .await
        .unwrap();
    }
}

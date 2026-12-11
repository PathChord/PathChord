//! Path transport boundaries and deterministic fault-injection fixtures.
//!
//! The protocol core exchanges owned, complete frame values through
//! [`CompleteFrameTransport`]. Byte-stream segmentation, reassembly, record
//! authentication, and corruption detection must happen below this boundary.

use std::collections::{BTreeMap, VecDeque};

use async_trait::async_trait;
use pathchord_core::PathFrame;
use pathchord_noise::{
    MAX_NOISE_MESSAGE_LEN, NoiseError, NoiseTransport, RECORD_ENVELOPE_HEADER_LEN,
    TRANSPORT_TAG_LEN,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

mod admission;
mod autoscale;
pub mod diagnostics;
mod multipath;
mod runtime;
mod session;
mod single_path;
mod tls_admission;
mod tls_profile;
mod tls_records;
mod tls_tickets;
mod traffic_queue;
mod udp;
mod wire_budget;

pub use admission::{
    EgressAdmittedPath, EgressPathAdmissionConfig, IngressAdmittedPath, IngressPathAdmissionConfig,
    PathAdmissionError, PathAdmissionOutcome, PathAuthorizer, accept_path, dial_path,
};
pub use autoscale::{AutoscaleDecision, AutoscaleInput, PathAutoscaler, PathAutoscalerConfig};
pub use multipath::{
    DEFAULT_MAX_SESSION_PATHS, DEFAULT_SESSION_REPLICATION_BUDGET_BYTES_PER_SECOND, DemandKey,
    MultipathConfig, MultipathError, MultipathPathObservation, MultipathSession,
    PathEconomicStatus, PathFailureOutcome, PathQualityExclusionReason, PathSchedule,
    ScheduleDirection, StreamRetransmission,
};
pub use runtime::{
    BoxedSessionStream, DemandSnapshot, EgressSessionController, EgressSessionHandle,
    EgressStatusConfig, EgressStatusObservation, EgressStatusProvider, EgressStatusSample,
    EgressStreamFactory, EgressStreamOpenError, IngressSessionHandle, IngressUdpHandle,
    OpenStreamError, OpenUdpError, PathExclusionReason, PathQualitySnapshot,
    SessionAdmissionSummary, SessionDiagnostics, SessionRuntimeError, SessionSnapshot,
    SessionStream, StreamSnapshot, TlsPathAdmission, run_egress_session,
};
pub use session::{EgressPathSession, IngressPathSession, PathSessionConfig, PathSessionError};
pub use single_path::{
    AuthorizationState, PathAuthorization, SinglePathError, SinglePathHandshakeConfig,
    SinglePathOutcome, SinglePathReady, StreamOpenDecision, StreamOpener, establish_single_path,
};
pub use tls_admission::TlsAttach;
pub use tls_profile::{
    PathTlsCredentials, PathTlsMode, PathTlsPins, accept_path_tls, connect_path_tls,
};
pub use tls_records::{TlsRecordStream, TlsRecordStreamError};
pub use tls_tickets::SessionTicketStore;
pub use udp::{
    BoxedUdpTargetSocket, SessionUdpError, SessionUdpHandle, UdpAssociationRuntime,
    UdpAssociationSnapshot, UdpRuntimeError, UdpTargetError, UdpTargetFactory, UdpTargetSocket,
};
pub use wire_budget::{WireBudget, WirePriority};

/// An asynchronous transport whose smallest delivery unit is one complete
/// PathChord frame.
///
/// The absence of byte/chunk methods prevents adapters from exposing partial
/// frames to Session and Stream logic.
#[async_trait]
pub trait CompleteFrameTransport: Send {
    /// Adapter-specific failure.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Sends one complete frame.
    async fn send_frame(&mut self, frame: PathFrame) -> Result<(), Self::Error>;

    /// Receives one complete frame, or `None` when none is currently available.
    async fn receive_frame(&mut self) -> Result<Option<PathFrame>, Self::Error>;
}

/// Errors from the byte-stream record adapter.
#[derive(Debug, Error)]
pub enum NoiseRecordStreamError {
    #[error("Path byte stream I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("Noise record failed: {0}")]
    Noise(#[from] NoiseError),
    #[error("Noise record ciphertext length {actual} is outside {minimum}..={maximum}")]
    InvalidCiphertextLength {
        actual: usize,
        minimum: usize,
        maximum: usize,
    },
}

/// A real byte-stream adapter for one already-authenticated Path.
///
/// Handshake orchestration and Session ownership remain above this type. The
/// adapter owns record segmentation, bounded allocation, Noise authentication,
/// and complete-frame delivery.
pub struct NoiseRecordStream<S> {
    io: S,
    transport: NoiseTransport,
    limits: pathchord_core::ProtocolLimits,
}

impl<S> std::fmt::Debug for NoiseRecordStream<S>
where
    S: std::fmt::Debug,
{
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NoiseRecordStream")
            .field("io", &self.io)
            .field("transport", &self.transport)
            .field("limits", &self.limits)
            .finish()
    }
}

// Five maximum-width varints and two opaque 16-byte IDs form the frame header.
fn max_ciphertext_length(limits: pathchord_core::ProtocolLimits) -> usize {
    (limits.max_frame_payload() + 5 * 8 + 2 * 16 + TRANSPORT_TAG_LEN).min(MAX_NOISE_MESSAGE_LEN)
}

impl<S> NoiseRecordStream<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    #[must_use]
    pub fn new(io: S, transport: NoiseTransport, limits: pathchord_core::ProtocolLimits) -> Self {
        Self {
            io,
            transport,
            limits,
        }
    }

    pub fn into_parts(self) -> (S, NoiseTransport) {
        (self.io, self.transport)
    }

    #[must_use]
    pub const fn limits(&self) -> pathchord_core::ProtocolLimits {
        self.limits
    }

    async fn send_record(&mut self, frame: PathFrame) -> Result<(), NoiseRecordStreamError> {
        let record = self.transport.seal_frame(&frame, self.limits)?;
        self.io.write_all(&record.encode()).await?;
        self.io.flush().await?;
        Ok(())
    }

    async fn receive_record(&mut self) -> Result<Option<PathFrame>, NoiseRecordStreamError> {
        let mut header = [0_u8; RECORD_ENVELOPE_HEADER_LEN];
        let first = self.io.read(&mut header[..1]).await?;
        if first == 0 {
            return Ok(None);
        }
        self.io.read_exact(&mut header[1..]).await?;
        let ciphertext_len = usize::from(u16::from_be_bytes([header[8], header[9]]));
        let maximum = max_ciphertext_length(self.limits);
        if !(TRANSPORT_TAG_LEN..=maximum).contains(&ciphertext_len) {
            return Err(NoiseRecordStreamError::InvalidCiphertextLength {
                actual: ciphertext_len,
                minimum: TRANSPORT_TAG_LEN,
                maximum,
            });
        }
        let mut encoded = Vec::with_capacity(RECORD_ENVELOPE_HEADER_LEN + ciphertext_len);
        encoded.extend_from_slice(&header);
        let mut ciphertext = vec![0_u8; ciphertext_len];
        self.io.read_exact(&mut ciphertext).await?;
        encoded.extend_from_slice(&ciphertext);
        Ok(Some(
            self.transport.open_encoded_frame(&encoded, self.limits)?,
        ))
    }
}

#[async_trait]
impl<S> CompleteFrameTransport for NoiseRecordStream<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    type Error = NoiseRecordStreamError;

    async fn send_frame(&mut self, frame: PathFrame) -> Result<(), Self::Error> {
        self.send_record(frame).await
    }

    async fn receive_frame(&mut self) -> Result<Option<PathFrame>, Self::Error> {
        self.receive_record().await
    }
}

/// Fault applied to a particular zero-based send ordinal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultAction {
    /// Discard the complete frame.
    Drop,

    /// Deliver the complete frame once plus the requested extra copies.
    Duplicate {
        /// Number of injected copies after the original delivery.
        extra_copies: u8,
    },

    /// Hold this frame until a later normally delivered or duplicated frame has
    /// been queued, producing deterministic out-of-order delivery.
    Reorder,

    /// Emulate corruption detected by record authentication or frame decoding.
    /// The damaged frame is discarded below the complete-frame boundary.
    Corrupt,
}

/// Deterministic mapping from send ordinal to an injected fault.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FaultPlan {
    actions: BTreeMap<u64, FaultAction>,
}

impl FaultPlan {
    /// Adds or replaces the fault for one zero-based send ordinal.
    #[must_use]
    pub fn on_send(mut self, ordinal: u64, action: FaultAction) -> Self {
        self.actions.insert(ordinal, action);
        self
    }

    /// Returns the configured action for a send ordinal.
    #[must_use]
    pub fn action_for(&self, ordinal: u64) -> Option<FaultAction> {
        self.actions.get(&ordinal).copied()
    }
}

/// Counters exposed by [`FakeTransit`] for deterministic assertions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FakeTransitStats {
    /// Complete frames submitted by the sender.
    pub frames_sent: u64,
    /// Complete frame values queued for delivery, including injected copies.
    pub frames_queued: u64,
    /// Complete frames returned to the receiver.
    pub frames_received: u64,
    /// Frames deliberately dropped by a `Drop` fault.
    pub frames_dropped: u64,
    /// Damaged frames rejected below the complete-frame boundary.
    pub corrupted_frames_rejected: u64,
    /// Additional frame copies injected by duplicate faults.
    pub duplicate_copies_injected: u64,
    /// Frames delayed to create out-of-order delivery.
    pub frames_reordered: u64,
}

/// Errors returned by [`FakeTransit`].
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum FakeTransitError {
    /// A frame was submitted after the fixture was closed.
    #[error("fake Transit is closed")]
    Closed,

    /// The zero-based send ordinal exhausted its `u64` representation.
    #[error("fake Transit send ordinal exhausted")]
    SendOrdinalExhausted,
}

/// In-memory complete-frame transport with an ordinal-based fault plan.
///
/// Corruption is modeled as detection and rejection below this abstraction, so
/// a caller can observe loss but can never receive a modified or partial frame.
#[derive(Debug)]
pub struct FakeTransit {
    plan: FaultPlan,
    next_send_ordinal: u64,
    ready: VecDeque<PathFrame>,
    reordered: VecDeque<PathFrame>,
    stats: FakeTransitStats,
    closed: bool,
}

impl FakeTransit {
    /// Creates an open fixture with the supplied deterministic fault plan.
    #[must_use]
    pub fn new(plan: FaultPlan) -> Self {
        Self {
            plan,
            next_send_ordinal: 0,
            ready: VecDeque::new(),
            reordered: VecDeque::new(),
            stats: FakeTransitStats::default(),
            closed: false,
        }
    }

    /// Returns current counters without mutating transport state.
    #[must_use]
    pub const fn stats(&self) -> FakeTransitStats {
        self.stats
    }

    /// Releases any frames still held by `Reorder` actions in original order.
    ///
    /// This is useful when a trace ends without a following frame that would
    /// naturally trigger release.
    pub fn flush_reordered(&mut self) {
        while let Some(frame) = self.reordered.pop_front() {
            self.queue(frame);
        }
    }

    /// Prevents further sends. Already queued frames remain receivable.
    pub fn close(&mut self) {
        self.closed = true;
    }

    fn queue(&mut self, frame: PathFrame) {
        self.ready.push_back(frame);
        self.stats.frames_queued += 1;
    }

    fn release_reordered(&mut self) {
        while let Some(frame) = self.reordered.pop_front() {
            self.queue(frame);
        }
    }
}

impl Default for FakeTransit {
    fn default() -> Self {
        Self::new(FaultPlan::default())
    }
}

#[async_trait]
impl CompleteFrameTransport for FakeTransit {
    type Error = FakeTransitError;

    async fn send_frame(&mut self, frame: PathFrame) -> Result<(), Self::Error> {
        if self.closed {
            return Err(FakeTransitError::Closed);
        }

        let ordinal = self.next_send_ordinal;
        self.next_send_ordinal = self
            .next_send_ordinal
            .checked_add(1)
            .ok_or(FakeTransitError::SendOrdinalExhausted)?;
        self.stats.frames_sent += 1;

        match self.plan.action_for(ordinal) {
            Some(FaultAction::Drop) => {
                self.stats.frames_dropped += 1;
            }
            Some(FaultAction::Corrupt) => {
                self.stats.corrupted_frames_rejected += 1;
            }
            Some(FaultAction::Reorder) => {
                self.reordered.push_back(frame);
                self.stats.frames_reordered += 1;
            }
            Some(FaultAction::Duplicate { extra_copies }) => {
                self.queue(frame.clone());
                for _ in 0..extra_copies {
                    self.queue(frame.clone());
                    self.stats.duplicate_copies_injected += 1;
                }
                self.release_reordered();
            }
            None => {
                self.queue(frame);
                self.release_reordered();
            }
        }

        Ok(())
    }

    async fn receive_frame(&mut self) -> Result<Option<PathFrame>, Self::Error> {
        let frame = self.ready.pop_front();
        if frame.is_some() {
            self.stats.frames_received += 1;
        }
        Ok(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pathchord_core::{FrameFlags, FrameType, PathId, ProtocolLimits, SessionId};

    fn frame(sequence: u8) -> PathFrame {
        PathFrame::new(
            FrameType::Heartbeat,
            FrameFlags::empty(),
            SessionId::new(1),
            PathId::new(2),
            u64::from(sequence),
            vec![sequence; usize::from(sequence) + 1],
            ProtocolLimits::default(),
        )
        .expect("valid test frame")
    }

    #[tokio::test]
    async fn transports_a_complete_frame_as_one_delivery_unit() {
        let expected = frame(3);
        let mut transit = FakeTransit::default();

        transit
            .send_frame(expected.clone())
            .await
            .expect("send complete frame");

        assert_eq!(
            transit.receive_frame().await.expect("receive frame"),
            Some(expected)
        );
        assert_eq!(transit.receive_frame().await.expect("empty queue"), None);
    }

    #[tokio::test]
    async fn drops_only_the_selected_whole_frame() {
        let plan = FaultPlan::default().on_send(1, FaultAction::Drop);
        let mut transit = FakeTransit::new(plan);

        for sequence in 0..3 {
            transit
                .send_frame(frame(sequence))
                .await
                .expect("send frame");
        }

        assert_eq!(
            transit.receive_frame().await.expect("first frame"),
            Some(frame(0))
        );
        assert_eq!(
            transit.receive_frame().await.expect("third frame"),
            Some(frame(2))
        );
        assert_eq!(transit.stats().frames_dropped, 1);
    }

    #[tokio::test]
    async fn duplicates_a_whole_frame_deterministically() {
        let plan = FaultPlan::default().on_send(0, FaultAction::Duplicate { extra_copies: 2 });
        let mut transit = FakeTransit::new(plan);
        let expected = frame(4);

        transit
            .send_frame(expected.clone())
            .await
            .expect("send frame");

        for _ in 0..3 {
            assert_eq!(
                transit.receive_frame().await.expect("duplicated frame"),
                Some(expected.clone())
            );
        }
        assert_eq!(transit.stats().duplicate_copies_injected, 2);
    }

    #[tokio::test]
    async fn reorders_whole_frames_without_modifying_them() {
        let plan = FaultPlan::default().on_send(0, FaultAction::Reorder);
        let mut transit = FakeTransit::new(plan);

        transit.send_frame(frame(0)).await.expect("held frame");
        assert_eq!(transit.receive_frame().await.expect("nothing ready"), None);

        transit.send_frame(frame(1)).await.expect("later frame");
        assert_eq!(
            transit.receive_frame().await.expect("later first"),
            Some(frame(1))
        );
        assert_eq!(
            transit.receive_frame().await.expect("held second"),
            Some(frame(0))
        );
        assert_eq!(transit.stats().frames_reordered, 1);
    }

    #[tokio::test]
    async fn corruption_is_rejected_below_the_frame_boundary() {
        let plan = FaultPlan::default().on_send(0, FaultAction::Corrupt);
        let mut transit = FakeTransit::new(plan);

        transit
            .send_frame(frame(0))
            .await
            .expect("inject corrupted frame");

        assert_eq!(
            transit.receive_frame().await.expect("no damaged frame"),
            None
        );
        assert_eq!(transit.stats().corrupted_frames_rejected, 1);
        assert_eq!(transit.stats().frames_queued, 0);
    }
}

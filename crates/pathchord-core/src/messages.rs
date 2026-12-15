//! wire-profile-v2 payload schemas.
//!
//! The outer [`PathFrame`](crate::PathFrame) codec owns the common header. This
//! module owns the canonical payload encoding for control and stream messages.
//! Every field is length-delimited where applicable and checked before
//! allocation.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::ErrorClass;
use crate::frame::{FrameType, ProtocolVersion};
use crate::id::{PathId, RequestId, SessionId, StreamId};
use crate::limits::ProtocolLimits;
use crate::reliability::AckRange;
use crate::state::EgressServiceState;
use crate::varint::{MAX_VARINT, VarIntError, decode_varint, encode_varint};

const MAX_ENDPOINT_ADDRESSES: usize = ProtocolLimits::HARD_MAX_ENDPOINT_ADDRESSES;
const MAX_ACK_RANGES: usize = ProtocolLimits::HARD_MAX_ACK_RANGES;

/// A v2 target endpoint. Hostname bytes are UTF-8 by contract but remain
/// opaque here so DNS policy stays above the wire codec.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TargetEndpoint {
    pub hostname: Vec<u8>,
    pub port: u16,
    pub resolved_addresses: Vec<IpAddr>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathHello {
    pub version: ProtocolVersion,
    pub capabilities: u64,
    pub path_id: PathId,
    pub transport_metadata: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionAttach {
    pub ingress_id: Vec<u8>,
    pub session_id: SessionId,
    pub egress_id: Vec<u8>,
    pub control_seq: u64,
    pub replication_budget_bytes_per_second: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionAttachOk {
    pub authorization_generation: u64,
    pub replication_budget_bytes_per_second: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionAttachReject {
    pub error: ErrorClass,
    pub reason: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathReady {
    pub max_frame_payload: u64,
    pub max_control_payload: u64,
    pub max_session_buffering: u64,
}

pub const CAPABILITY_TCP_STREAM: u64 = 1;
pub const CAPABILITY_UDP_SESSION: u64 = 1 << 1;
/// Optional v2 session-suspend/1. Bit 3 belongs to independent Path usage negotiation.
pub const CAPABILITY_SESSION_SUSPEND: u64 = 1 << 2;
/// Optional v2 path-usage/1. Only joins in a negotiated Session carry a byte.
pub const CAPABILITY_PATH_USAGE: u64 = 1 << 3;

/// The only network policy visible to the peer. The routing decision, cost and
/// OS network handle never cross this boundary.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PathUsage {
    pub standby: bool,
    pub no_copies: bool,
}

impl PathUsage {
    pub const fn byte(self) -> u8 {
        (self.standby as u8) | ((self.no_copies as u8) << 1)
    }

    pub const fn from_byte(byte: u8) -> Option<Self> {
        if byte & !3 != 0 {
            return None;
        }
        Some(Self {
            standby: byte & 1 != 0,
            no_copies: byte & 2 != 0,
        })
    }

    fn validate_metadata(capabilities: u64, bytes: &[u8]) -> Result<(), MessageCodecError> {
        match bytes {
            [] => Ok(()),
            [byte]
                if capabilities & CAPABILITY_PATH_USAGE != 0
                    && Self::from_byte(*byte).is_some() =>
            {
                Ok(())
            }
            _ => Err(MessageCodecError::InvalidField {
                field: "transport_metadata",
            }),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrafficClassConfig {
    pub name: String,
    pub priority: u8,
    pub share: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathReadyCapabilities {
    pub limits: PathReady,
    pub capabilities: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CapacityState {
    Unknown = 0,
    Provisional = 1,
    Measured = 2,
    Stale = 3,
}

impl CapacityState {
    pub const fn from_wire_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Unknown),
            1 => Some(Self::Provisional),
            2 => Some(Self::Measured),
            3 => Some(Self::Stale),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum AdmissionReason {
    None = 0,
    ResourceLimit = 1,
    ConnectionLimit = 2,
    BandwidthLimit = 3,
    AdministrativeDrain = 4,
    AuthorizationFailure = 5,
}

impl AdmissionReason {
    pub const fn from_wire_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::None),
            1 => Some(Self::ResourceLimit),
            2 => Some(Self::ConnectionLimit),
            3 => Some(Self::BandwidthLimit),
            4 => Some(Self::AdministrativeDrain),
            5 => Some(Self::AuthorizationFailure),
            _ => None,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathDrain {
    pub drain_reason: u64,
    pub deadline_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathClose {
    pub error: ErrorClass,
    pub reason: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusReport {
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
    pub report_seqno: u64,
    pub sample_age_ms: u64,
    pub expires_after_ms: u64,
}

/// Result of applying one Egress status report to a monotonic observation
/// tracker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatusReportDisposition {
    Accepted,
    Duplicate,
    Stale,
    Expired,
}

/// Tracks report ordering and freshness independently of wire decoding.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StatusReportTracker {
    highest_seen: Option<u64>,
    latest: Option<StatusReport>,
}

impl StatusReportTracker {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            highest_seen: None,
            latest: None,
        }
    }

    #[must_use]
    pub fn latest(&self) -> Option<&StatusReport> {
        self.latest.as_ref()
    }

    /// Applies a report only when it is newer and within its advertised
    /// freshness window. Stale/duplicate reports do not replace current state.
    pub fn apply(&mut self, report: StatusReport) -> StatusReportDisposition {
        if let Some(highest) = self.highest_seen {
            if report.report_seqno == highest {
                return StatusReportDisposition::Duplicate;
            }
            if report.report_seqno < highest {
                return StatusReportDisposition::Stale;
            }
        }
        self.highest_seen = Some(report.report_seqno);
        if report.sample_age_ms > report.expires_after_ms {
            return StatusReportDisposition::Expired;
        }
        self.latest = Some(report);
        StatusReportDisposition::Accepted
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Heartbeat {
    pub control_seq: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlAck {
    pub highest_contiguous: u64,
    pub ranges: Vec<AckRange>,
}

/// A reliably delivered Session-scoped control message. The embedded payload
/// uses the same codec as its registered frame type, without a second header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionControl {
    pub sequence: u64,
    pub depends_on: Option<u64>,
    pub frame_type: FrameType,
    /// Sorted Path IDs allowed for this opening flow; empty means unrestricted.
    pub eligible_paths: Vec<PathId>,
    pub payload: Vec<u8>,
}

/// An opaque flow identity carried without the flow's target or payload.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SessionControlFlow {
    Stream(StreamId),
    Udp(u64),
}

/// Replaces one Session control sequence whose flow has no eligible Path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionControlCancel {
    pub sequence: u64,
    pub flow: SessionControlFlow,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionClose {
    pub error: ErrorClass,
    pub reason: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamOpen {
    pub stream_id: StreamId,
    pub request_id: RequestId,
    pub target: TargetEndpoint,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamOpenOk {
    pub stream_id: StreamId,
    pub result_metadata: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamOpenErr {
    pub stream_id: StreamId,
    pub error: ErrorClass,
    pub reason: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamData {
    pub stream_id: StreamId,
    pub offset: u64,
    pub flags: u64,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamAck {
    pub stream_id: StreamId,
    pub ranges: Vec<AckRange>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamWindow {
    pub stream_id: StreamId,
    pub stream_limit: u64,
    pub session_limit: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamFin {
    pub stream_id: StreamId,
    pub flags: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamRst {
    pub stream_id: StreamId,
    pub error: ErrorClass,
    pub reason: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpOpen {
    pub association_id: u64,
    pub target_flags: u64,
    pub target: TargetEndpoint,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpOpenOk {
    pub association_id: u64,
    pub target_visible_port: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpOpenErr {
    pub association_id: u64,
    pub error: ErrorClass,
    pub reason: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpDatagram {
    pub association_id: u64,
    pub datagram_seq: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpClose {
    pub association_id: u64,
    pub error: ErrorClass,
    pub reason: Vec<u8>,
}

/// All v2 payloads carried by the canonical frame registry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Message {
    SessionControl(SessionControl),
    SessionControlAck(ControlAck),
    SessionControlCancel(SessionControlCancel),
    PathReadyCapabilities(PathReadyCapabilities),
    PathHello(PathHello),
    SessionAttach(SessionAttach),
    SessionAttachOk(SessionAttachOk),
    SessionAttachReject(SessionAttachReject),
    PathDrain(PathDrain),
    PathClose(PathClose),
    StatusReport(StatusReport),
    Heartbeat(Heartbeat),
    TicketRefill,
    PathPromote,
    PathPromoteAck,
    ControlAck(ControlAck),
    SessionClose(SessionClose),
    StreamOpen(StreamOpen),
    StreamOpenOk(StreamOpenOk),
    StreamOpenErr(StreamOpenErr),
    StreamData(StreamData),
    StreamAck(StreamAck),
    StreamWindow(StreamWindow),
    StreamFin(StreamFin),
    StreamRst(StreamRst),
    UdpOpen(UdpOpen),
    UdpOpenOk(UdpOpenOk),
    UdpOpenErr(UdpOpenErr),
    UdpDatagram(UdpDatagram),
    UdpClose(UdpClose),
}

impl Message {
    #[must_use]
    pub const fn frame_type(&self) -> FrameType {
        match self {
            Self::SessionControl(_) => FrameType::SessionControl,
            Self::SessionControlAck(_) => FrameType::SessionControlAck,
            Self::SessionControlCancel(_) => FrameType::SessionControlCancel,
            Self::PathReadyCapabilities(_) => FrameType::PathReadyCapabilities,
            Self::PathHello(_) => FrameType::PathHello,
            Self::SessionAttach(_) => FrameType::SessionAttach,
            Self::SessionAttachOk(_) => FrameType::SessionAttachOk,
            Self::SessionAttachReject(_) => FrameType::SessionAttachReject,
            Self::PathDrain(_) => FrameType::PathDrain,
            Self::PathClose(_) => FrameType::PathClose,
            Self::StatusReport(_) => FrameType::StatusReport,
            Self::Heartbeat(_) => FrameType::Heartbeat,
            Self::TicketRefill => FrameType::TicketRefill,
            Self::PathPromote => FrameType::PathPromote,
            Self::PathPromoteAck => FrameType::PathPromoteAck,
            Self::ControlAck(_) => FrameType::ControlAck,
            Self::SessionClose(_) => FrameType::SessionClose,
            Self::StreamOpen(_) => FrameType::StreamOpen,
            Self::StreamOpenOk(_) => FrameType::StreamOpenOk,
            Self::StreamOpenErr(_) => FrameType::StreamOpenErr,
            Self::StreamData(_) => FrameType::StreamData,
            Self::StreamAck(_) => FrameType::StreamAck,
            Self::StreamWindow(_) => FrameType::StreamWindow,
            Self::StreamFin(_) => FrameType::StreamFin,
            Self::StreamRst(_) => FrameType::StreamRst,
            Self::UdpOpen(_) => FrameType::UdpOpen,
            Self::UdpOpenOk(_) => FrameType::UdpOpenOk,
            Self::UdpOpenErr(_) => FrameType::UdpOpenErr,
            Self::UdpDatagram(_) => FrameType::UdpDatagram,
            Self::UdpClose(_) => FrameType::UdpClose,
        }
    }

    /// Encodes one canonical payload under the supplied protocol limits.
    pub fn encode(&self, limits: ProtocolLimits) -> Result<Vec<u8>, MessageCodecError> {
        let mut output = Vec::new();
        self.encode_into(&mut output, limits)?;
        let maximum = if self.frame_type().is_bulk_payload() {
            limits.max_frame_payload()
        } else {
            limits.max_control_payload()
        };
        if output.len() > maximum {
            return Err(MessageCodecError::PayloadTooLarge {
                length: output.len(),
                maximum,
            });
        }
        Ok(output)
    }

    /// Decodes exactly one payload for `frame_type`.
    pub fn decode(
        frame_type: FrameType,
        input: &[u8],
        limits: ProtocolLimits,
    ) -> Result<Self, MessageCodecError> {
        let maximum = if frame_type.is_bulk_payload() {
            limits.max_frame_payload()
        } else {
            limits.max_control_payload()
        };
        if input.len() > maximum {
            return Err(MessageCodecError::PayloadTooLarge {
                length: input.len(),
                maximum,
            });
        }
        let mut reader = Reader::new(input);
        let message = match frame_type {
            FrameType::SessionControl => {
                Self::SessionControl(SessionControl::decode(&mut reader, limits)?)
            }
            FrameType::SessionControlAck => {
                let ack = ControlAck::decode(&mut reader)?;
                ack.validate_session_prefix()?;
                Self::SessionControlAck(ack)
            }
            FrameType::SessionControlCancel => {
                Self::SessionControlCancel(SessionControlCancel::decode(&mut reader)?)
            }
            FrameType::PathReadyCapabilities => {
                Self::PathReadyCapabilities(PathReadyCapabilities::decode(&mut reader, limits)?)
            }
            FrameType::PathHello => Self::PathHello(PathHello::decode(&mut reader)?),
            FrameType::SessionAttach => {
                Self::SessionAttach(SessionAttach::decode(&mut reader, limits)?)
            }
            FrameType::SessionAttachOk => {
                Self::SessionAttachOk(SessionAttachOk::decode(&mut reader)?)
            }
            FrameType::SessionAttachReject => {
                Self::SessionAttachReject(SessionAttachReject::decode(&mut reader, limits)?)
            }
            FrameType::PathDrain => Self::PathDrain(PathDrain::decode(&mut reader)?),
            FrameType::PathClose => Self::PathClose(PathClose::decode(&mut reader, limits)?),
            FrameType::StatusReport => Self::StatusReport(StatusReport::decode(&mut reader)?),
            FrameType::Heartbeat => Self::Heartbeat(Heartbeat::decode(&mut reader)?),
            FrameType::TicketRefill => Self::TicketRefill,
            FrameType::PathPromote => Self::PathPromote,
            FrameType::PathPromoteAck => Self::PathPromoteAck,
            FrameType::ControlAck => Self::ControlAck(ControlAck::decode(&mut reader)?),
            FrameType::SessionClose => {
                Self::SessionClose(SessionClose::decode(&mut reader, limits)?)
            }
            FrameType::StreamOpen => Self::StreamOpen(StreamOpen::decode(&mut reader, limits)?),
            FrameType::StreamOpenOk => {
                Self::StreamOpenOk(StreamOpenOk::decode(&mut reader, limits)?)
            }
            FrameType::StreamOpenErr => {
                Self::StreamOpenErr(StreamOpenErr::decode(&mut reader, limits)?)
            }
            FrameType::StreamData => Self::StreamData(StreamData::decode(&mut reader, limits)?),
            FrameType::StreamAck => Self::StreamAck(StreamAck::decode(&mut reader)?),
            FrameType::StreamWindow => Self::StreamWindow(StreamWindow::decode(&mut reader)?),
            FrameType::StreamFin => Self::StreamFin(StreamFin::decode(&mut reader)?),
            FrameType::StreamRst => Self::StreamRst(StreamRst::decode(&mut reader, limits)?),
            FrameType::UdpOpen => Self::UdpOpen(UdpOpen::decode(&mut reader, limits)?),
            FrameType::UdpOpenOk => Self::UdpOpenOk(UdpOpenOk::decode(&mut reader)?),
            FrameType::UdpOpenErr => Self::UdpOpenErr(UdpOpenErr::decode(&mut reader, limits)?),
            FrameType::UdpDatagram => Self::UdpDatagram(UdpDatagram::decode(&mut reader, limits)?),
            FrameType::UdpClose => Self::UdpClose(UdpClose::decode(&mut reader, limits)?),
        };
        reader.finish()?;
        Ok(message)
    }

    fn encode_into(
        &self,
        output: &mut Vec<u8>,
        limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        match self {
            Self::SessionControl(value) => value.encode(output, limits),
            Self::SessionControlAck(value) => {
                value.validate_session_prefix()?;
                value.encode(output)
            }
            Self::SessionControlCancel(value) => value.encode(output),
            Self::PathReadyCapabilities(value) => value.encode(output, limits),
            Self::PathHello(value) => value.encode(output),
            Self::SessionAttach(value) => value.encode(output, limits),
            Self::SessionAttachOk(value) => value.encode(output),
            Self::SessionAttachReject(value) => value.encode(output, limits),
            Self::PathDrain(value) => value.encode(output),
            Self::PathClose(value) => value.encode(output, limits),
            Self::StatusReport(value) => value.encode(output),
            Self::Heartbeat(value) => value.encode(output),
            Self::TicketRefill | Self::PathPromote | Self::PathPromoteAck => Ok(()),
            Self::ControlAck(value) => value.encode(output),
            Self::SessionClose(value) => value.encode(output, limits),
            Self::StreamOpen(value) => value.encode(output, limits),
            Self::StreamOpenOk(value) => value.encode(output, limits),
            Self::StreamOpenErr(value) => value.encode(output, limits),
            Self::StreamData(value) => value.encode(output, limits),
            Self::StreamAck(value) => value.encode(output),
            Self::StreamWindow(value) => value.encode(output),
            Self::StreamFin(value) => value.encode(output),
            Self::StreamRst(value) => value.encode(output, limits),
            Self::UdpOpen(value) => value.encode(output, limits),
            Self::UdpOpenOk(value) => value.encode(output),
            Self::UdpOpenErr(value) => value.encode(output, limits),
            Self::UdpDatagram(value) => value.encode(output, limits),
            Self::UdpClose(value) => value.encode(output, limits),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MessageCodecError {
    VarInt(VarIntError),
    Truncated {
        field: &'static str,
    },
    Trailing {
        remaining: usize,
    },
    PayloadTooLarge {
        length: usize,
        maximum: usize,
    },
    InvalidField {
        field: &'static str,
    },
    InvalidErrorClass {
        code: u8,
    },
    InvalidStreamId {
        value: u64,
    },
    InvalidAddressFamily {
        code: u8,
    },
    TooManyItems {
        field: &'static str,
        count: usize,
        maximum: usize,
    },
    UnsupportedFrameType {
        frame_type: FrameType,
    },
}

impl fmt::Display for MessageCodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VarInt(error) => write!(formatter, "invalid message varint: {error}"),
            Self::Truncated { field } => write!(formatter, "truncated message field {field}"),
            Self::Trailing { remaining } => write!(formatter, "{remaining} trailing message bytes"),
            Self::PayloadTooLarge { length, maximum } => {
                write!(
                    formatter,
                    "message payload length {length} exceeds {maximum}"
                )
            }
            Self::InvalidField { field } => write!(formatter, "invalid message field {field}"),
            Self::InvalidErrorClass { code } => write!(formatter, "unknown error class {code}"),
            Self::InvalidStreamId { value } => write!(formatter, "invalid StreamID {value}"),
            Self::InvalidAddressFamily { code } => {
                write!(formatter, "unknown address family {code}")
            }
            Self::TooManyItems {
                field,
                count,
                maximum,
            } => {
                write!(formatter, "{field} count {count} exceeds {maximum}")
            }
            Self::UnsupportedFrameType { frame_type } => {
                write!(
                    formatter,
                    "frame type {frame_type:?} has no wire-profile-v2 payload schema"
                )
            }
        }
    }
}

impl std::error::Error for MessageCodecError {}

impl From<VarIntError> for MessageCodecError {
    fn from(error: VarIntError) -> Self {
        Self::VarInt(error)
    }
}

struct Reader<'a> {
    input: &'a [u8],
    cursor: usize,
}

impl<'a> Reader<'a> {
    const fn new(input: &'a [u8]) -> Self {
        Self { input, cursor: 0 }
    }

    fn finish(&self) -> Result<(), MessageCodecError> {
        if self.cursor == self.input.len() {
            Ok(())
        } else {
            Err(MessageCodecError::Trailing {
                remaining: self.input.len() - self.cursor,
            })
        }
    }

    fn take(&mut self, length: usize, field: &'static str) -> Result<&'a [u8], MessageCodecError> {
        let end = self
            .cursor
            .checked_add(length)
            .ok_or(MessageCodecError::Truncated { field })?;
        if end > self.input.len() {
            return Err(MessageCodecError::Truncated { field });
        }
        let bytes = &self.input[self.cursor..end];
        self.cursor = end;
        Ok(bytes)
    }

    fn byte(&mut self, field: &'static str) -> Result<u8, MessageCodecError> {
        let bytes = self.take(1, field)?;
        Ok(bytes[0])
    }

    fn bool(&mut self, field: &'static str) -> Result<bool, MessageCodecError> {
        match self.byte(field)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(MessageCodecError::InvalidField { field }),
        }
    }

    fn u16(&mut self, field: &'static str) -> Result<u16, MessageCodecError> {
        let bytes = self.take(2, field)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn varint(&mut self, field: &'static str) -> Result<u64, MessageCodecError> {
        let (value, consumed) = decode_varint(&self.input[self.cursor..])?;
        self.cursor += consumed;
        let _ = field;
        Ok(value)
    }

    fn id128(&mut self, field: &'static str) -> Result<[u8; 16], MessageCodecError> {
        let bytes = self.take(16, field)?;
        let mut value = [0_u8; 16];
        value.copy_from_slice(bytes);
        Ok(value)
    }

    fn bytes(&mut self, maximum: usize, field: &'static str) -> Result<Vec<u8>, MessageCodecError> {
        let length = self.varint(field)?;
        if length > maximum as u64 {
            return Err(MessageCodecError::PayloadTooLarge {
                length: length as usize,
                maximum,
            });
        }
        Ok(self.take(length as usize, field)?.to_vec())
    }
}

fn put_varint(value: u64, output: &mut Vec<u8>) -> Result<(), MessageCodecError> {
    encode_varint(value, output)?;
    Ok(())
}

fn put_bytes(
    bytes: &[u8],
    maximum: usize,
    field: &'static str,
    output: &mut Vec<u8>,
) -> Result<(), MessageCodecError> {
    if bytes.len() > maximum {
        return Err(MessageCodecError::PayloadTooLarge {
            length: bytes.len(),
            maximum,
        });
    }
    put_varint(bytes.len() as u64, output)?;
    output.extend_from_slice(bytes);
    let _ = field;
    Ok(())
}

fn put_id128(id: [u8; 16], output: &mut Vec<u8>) {
    output.extend_from_slice(&id);
}

fn put_error(error: ErrorClass, output: &mut Vec<u8>) {
    output.push(error.code());
}

fn validate_status_report(value: &StatusReport) -> Result<(), MessageCodecError> {
    for (field, ratio) in [
        ("load_basis_points", value.load_basis_points),
        (
            "connection_utilization_basis_points",
            value.connection_utilization_basis_points,
        ),
        (
            "bandwidth_utilization_basis_points",
            value.bandwidth_utilization_basis_points,
        ),
    ] {
        if ratio > 10_000 {
            return Err(MessageCodecError::InvalidField { field });
        }
    }
    if value.expires_after_ms == 0 {
        return Err(MessageCodecError::InvalidField {
            field: "expires_after_ms",
        });
    }
    let expected_connected = !matches!(value.service_state, EgressServiceState::Down);
    if value.connected != expected_connected {
        return Err(MessageCodecError::InvalidField {
            field: "connected/service_state",
        });
    }
    if value.admission_allowed != matches!(value.admission_reason, AdmissionReason::None) {
        return Err(MessageCodecError::InvalidField {
            field: "admission_allowed/reason",
        });
    }
    if value.configured_capacity_bps == 0
        || value.replication_allowance_bps > value.configured_capacity_bps
        || (matches!(
            value.capacity_state,
            CapacityState::Measured | CapacityState::Provisional
        ) && value.effective_capacity_bps == 0)
    {
        return Err(MessageCodecError::InvalidField {
            field: "capacity_state/effective_capacity_bps",
        });
    }
    Ok(())
}

fn validate_stream_flags(flags: u64) -> Result<(), MessageCodecError> {
    if flags & !0x3 != 0 {
        return Err(MessageCodecError::InvalidField {
            field: "stream_flags",
        });
    }
    Ok(())
}

fn validate_negotiated_limits(
    max_frame_payload: u64,
    max_control_payload: u64,
    max_session_buffering: u64,
) -> Result<(), MessageCodecError> {
    if max_frame_payload == 0
        || max_frame_payload > ProtocolLimits::HARD_MAX_FRAME_PAYLOAD as u64
        || max_control_payload == 0
        || max_control_payload > ProtocolLimits::HARD_MAX_CONTROL_PAYLOAD as u64
        || max_session_buffering == 0
        || max_session_buffering > ProtocolLimits::HARD_MAX_SESSION_BUFFERING as u64
        || max_control_payload > max_frame_payload
    {
        return Err(MessageCodecError::InvalidField {
            field: "negotiated_limits",
        });
    }
    Ok(())
}

fn get_error(reader: &mut Reader<'_>) -> Result<ErrorClass, MessageCodecError> {
    let code = reader.byte("error")?;
    ErrorClass::try_from(code).map_err(|_| MessageCodecError::InvalidErrorClass { code })
}

fn put_stream_id(id: StreamId, output: &mut Vec<u8>) -> Result<(), MessageCodecError> {
    put_varint(id.get(), output)
}

fn get_stream_id(reader: &mut Reader<'_>) -> Result<StreamId, MessageCodecError> {
    let value = reader.varint("stream_id")?;
    StreamId::try_from(value).map_err(|_| MessageCodecError::InvalidStreamId { value })
}

fn put_ranges(ranges: &[AckRange], output: &mut Vec<u8>) -> Result<(), MessageCodecError> {
    if ranges.len() > MAX_ACK_RANGES {
        return Err(MessageCodecError::TooManyItems {
            field: "ack_ranges",
            count: ranges.len(),
            maximum: MAX_ACK_RANGES,
        });
    }
    put_varint(ranges.len() as u64, output)?;
    let mut previous_end = None;
    for range in ranges {
        range
            .validate()
            .map_err(|_| MessageCodecError::InvalidField { field: "ack_range" })?;
        if previous_end.is_some_and(|end| range.start <= end) {
            return Err(MessageCodecError::InvalidField {
                field: "ack_range_order",
            });
        }
        previous_end = Some(range.end);
        put_varint(range.start, output)?;
        put_varint(range.end, output)?;
    }
    Ok(())
}

fn get_ranges(reader: &mut Reader<'_>) -> Result<Vec<AckRange>, MessageCodecError> {
    let count = reader.varint("ack_range_count")? as usize;
    if count > MAX_ACK_RANGES {
        return Err(MessageCodecError::TooManyItems {
            field: "ack_ranges",
            count,
            maximum: MAX_ACK_RANGES,
        });
    }
    if count > reader.input.len().saturating_sub(reader.cursor) / 2 {
        return Err(MessageCodecError::Truncated {
            field: "ack_ranges",
        });
    }
    let mut ranges = Vec::with_capacity(count);
    let mut previous_end = None;
    for _ in 0..count {
        let range = AckRange {
            start: reader.varint("ack_start")?,
            end: reader.varint("ack_end")?,
        };
        range
            .validate()
            .map_err(|_| MessageCodecError::InvalidField { field: "ack_range" })?;
        if previous_end.is_some_and(|end| range.start <= end) {
            return Err(MessageCodecError::InvalidField {
                field: "ack_range_order",
            });
        }
        previous_end = Some(range.end);
        ranges.push(range);
    }
    Ok(ranges)
}

fn put_endpoint(
    endpoint: &TargetEndpoint,
    limits: ProtocolLimits,
    output: &mut Vec<u8>,
) -> Result<(), MessageCodecError> {
    if endpoint.hostname.is_empty() && endpoint.resolved_addresses.is_empty() {
        return Err(MessageCodecError::InvalidField { field: "target" });
    }
    if !endpoint.hostname.is_empty() && std::str::from_utf8(&endpoint.hostname).is_err() {
        return Err(MessageCodecError::InvalidField { field: "hostname" });
    }
    if endpoint.port == 0 {
        return Err(MessageCodecError::InvalidField { field: "port" });
    }
    put_bytes(
        &endpoint.hostname,
        limits.max_target_name(),
        "hostname",
        output,
    )?;
    output.extend_from_slice(&endpoint.port.to_be_bytes());
    if endpoint.resolved_addresses.len() > MAX_ENDPOINT_ADDRESSES {
        return Err(MessageCodecError::TooManyItems {
            field: "resolved_addresses",
            count: endpoint.resolved_addresses.len(),
            maximum: MAX_ENDPOINT_ADDRESSES,
        });
    }
    put_varint(endpoint.resolved_addresses.len() as u64, output)?;
    for address in &endpoint.resolved_addresses {
        match address {
            IpAddr::V4(value) => {
                output.push(4);
                output.extend_from_slice(&value.octets());
            }
            IpAddr::V6(value) => {
                output.push(6);
                output.extend_from_slice(&value.octets());
            }
        }
    }
    Ok(())
}

fn get_endpoint(
    reader: &mut Reader<'_>,
    limits: ProtocolLimits,
) -> Result<TargetEndpoint, MessageCodecError> {
    let hostname = reader.bytes(limits.max_target_name(), "hostname")?;
    if !hostname.is_empty() && std::str::from_utf8(&hostname).is_err() {
        return Err(MessageCodecError::InvalidField { field: "hostname" });
    }
    let port = reader.u16("port")?;
    if port == 0 {
        return Err(MessageCodecError::InvalidField { field: "port" });
    }
    let count = reader.varint("resolved_address_count")? as usize;
    if count > MAX_ENDPOINT_ADDRESSES {
        return Err(MessageCodecError::TooManyItems {
            field: "resolved_addresses",
            count,
            maximum: MAX_ENDPOINT_ADDRESSES,
        });
    }
    if hostname.is_empty() && count == 0 {
        return Err(MessageCodecError::InvalidField { field: "target" });
    }
    let mut resolved_addresses = Vec::with_capacity(count);
    for _ in 0..count {
        let family = reader.byte("address_family")?;
        let address = match family {
            4 => IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(reader.take(4, "ipv4")?).expect("four bytes checked"),
            )),
            6 => IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(reader.take(16, "ipv6")?).expect("sixteen bytes checked"),
            )),
            code => return Err(MessageCodecError::InvalidAddressFamily { code }),
        };
        resolved_addresses.push(address);
    }
    Ok(TargetEndpoint {
        hostname,
        port,
        resolved_addresses,
    })
}

macro_rules! impl_simple_codec {
    ($ty:ty, $this:ident, $output:ident, $reader:ident, $encode:block, $decode:block) => {
        impl $ty {
            fn encode(&self, output: &mut Vec<u8>) -> Result<(), MessageCodecError> {
                let $this = self;
                let $output = output;
                $encode
            }

            fn decode($reader: &mut Reader<'_>) -> Result<Self, MessageCodecError> $decode
        }
    };
}

impl ControlAck {
    // Retirement and credit release depend on confirmation of ordered
    // application. Only Path-local heartbeat ACKs can carry selective ranges.
    fn validate_session_prefix(&self) -> Result<(), MessageCodecError> {
        if !self.ranges.is_empty() {
            return Err(MessageCodecError::InvalidField {
                field: "session_ack_ranges",
            });
        }
        Ok(())
    }
}

impl PathHello {
    fn encode(&self, output: &mut Vec<u8>) -> Result<(), MessageCodecError> {
        if self.version != crate::frame::WIRE_PROFILE_V2_VERSION {
            return Err(MessageCodecError::InvalidField { field: "version" });
        }
        put_varint(self.version.get(), output)?;
        put_varint(self.capabilities, output)?;
        put_id128(self.path_id.to_be_bytes(), output);
        PathUsage::validate_metadata(self.capabilities, &self.transport_metadata)?;
        put_bytes(&self.transport_metadata, 1, "transport_metadata", output)
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, MessageCodecError> {
        let version = ProtocolVersion::try_new(reader.varint("version")?)
            .map_err(MessageCodecError::VarInt)?;
        if version != crate::frame::WIRE_PROFILE_V2_VERSION {
            return Err(MessageCodecError::InvalidField { field: "version" });
        }
        let capabilities = reader.varint("capabilities")?;
        let path_id = PathId::from_be_bytes(reader.id128("path_id")?);
        let transport_metadata = reader.bytes(1, "transport_metadata")?;
        PathUsage::validate_metadata(capabilities, &transport_metadata)?;
        Ok(Self {
            version,
            capabilities,
            path_id,
            transport_metadata,
        })
    }
}

impl SessionAttach {
    fn validate_fields(
        ingress_id: &[u8],
        egress_id: &[u8],
        control_seq: u64,
    ) -> Result<(), MessageCodecError> {
        if ingress_id.is_empty() || std::str::from_utf8(ingress_id).is_err() {
            return Err(MessageCodecError::InvalidField {
                field: "ingress_id",
            });
        }
        if egress_id.len() > 128
            || !egress_id.first().is_some_and(u8::is_ascii_alphanumeric)
            || !egress_id
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b'-'))
        {
            return Err(MessageCodecError::InvalidField { field: "egress_id" });
        }
        if control_seq != 0 {
            return Err(MessageCodecError::InvalidField {
                field: "control_seq",
            });
        }
        Ok(())
    }

    fn encode(
        &self,
        output: &mut Vec<u8>,
        limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        Self::validate_fields(&self.ingress_id, &self.egress_id, self.control_seq)?;
        put_bytes(
            &self.ingress_id,
            limits.max_target_name(),
            "ingress_id",
            output,
        )?;
        put_id128(self.session_id.to_be_bytes(), output);
        put_bytes(
            &self.egress_id,
            limits.max_target_name(),
            "egress_id",
            output,
        )?;
        put_varint(self.control_seq, output)?;
        put_varint(self.replication_budget_bytes_per_second, output)
    }

    fn decode(reader: &mut Reader<'_>, limits: ProtocolLimits) -> Result<Self, MessageCodecError> {
        let ingress_id = reader.bytes(limits.max_target_name(), "ingress_id")?;
        let session_id = SessionId::from_be_bytes(reader.id128("session_id")?);
        let egress_id = reader.bytes(limits.max_target_name(), "egress_id")?;
        let control_seq = reader.varint("control_seq")?;
        Self::validate_fields(&ingress_id, &egress_id, control_seq)?;
        Ok(Self {
            ingress_id,
            session_id,
            egress_id,
            control_seq,
            replication_budget_bytes_per_second: reader
                .varint("replication_budget_bytes_per_second")?,
        })
    }
}

impl_simple_codec!(
    SessionAttachOk,
    this,
    output,
    reader,
    {
        put_varint(this.authorization_generation, output)?;
        put_varint(this.replication_budget_bytes_per_second, output)
    },
    {
        Ok(Self {
            authorization_generation: reader.varint("authorization_generation")?,
            replication_budget_bytes_per_second: reader
                .varint("replication_budget_bytes_per_second")?,
        })
    }
);

impl SessionAttachReject {
    fn encode(
        &self,
        output: &mut Vec<u8>,
        limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        put_error(self.error, output);
        put_bytes(&self.reason, limits.max_control_payload(), "reason", output)
    }

    fn decode(reader: &mut Reader<'_>, limits: ProtocolLimits) -> Result<Self, MessageCodecError> {
        Ok(Self {
            error: get_error(reader)?,
            reason: reader.bytes(limits.max_control_payload(), "reason")?,
        })
    }
}

impl_simple_codec!(
    PathReady,
    this,
    output,
    reader,
    {
        validate_negotiated_limits(
            this.max_frame_payload,
            this.max_control_payload,
            this.max_session_buffering,
        )?;
        put_varint(this.max_frame_payload, output)?;
        put_varint(this.max_control_payload, output)?;
        put_varint(this.max_session_buffering, output)
    },
    {
        let value = Self {
            max_frame_payload: reader.varint("max_frame_payload")?,
            max_control_payload: reader.varint("max_control_payload")?,
            max_session_buffering: reader.varint("max_session_buffering")?,
        };
        validate_negotiated_limits(
            value.max_frame_payload,
            value.max_control_payload,
            value.max_session_buffering,
        )?;
        Ok(value)
    }
);

impl_simple_codec!(
    PathDrain,
    this,
    output,
    reader,
    {
        if this.drain_reason > 2 {
            return Err(MessageCodecError::InvalidField {
                field: "drain_reason",
            });
        }
        put_varint(this.drain_reason, output)?;
        put_varint(this.deadline_ms, output)
    },
    {
        let value = Self {
            drain_reason: reader.varint("drain_reason")?,
            deadline_ms: reader.varint("deadline_ms")?,
        };
        if value.drain_reason > 2 {
            return Err(MessageCodecError::InvalidField {
                field: "drain_reason",
            });
        }
        Ok(value)
    }
);

impl PathClose {
    fn encode(
        &self,
        output: &mut Vec<u8>,
        limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        put_error(self.error, output);
        put_bytes(&self.reason, limits.max_control_payload(), "reason", output)
    }

    fn decode(reader: &mut Reader<'_>, limits: ProtocolLimits) -> Result<Self, MessageCodecError> {
        Ok(Self {
            error: get_error(reader)?,
            reason: reader.bytes(limits.max_control_payload(), "reason")?,
        })
    }
}

impl StatusReport {
    fn encode(&self, output: &mut Vec<u8>) -> Result<(), MessageCodecError> {
        validate_status_report(self)?;
        output.push(u8::from(self.connected));
        output.push(self.service_state.wire_code());
        output.push(u8::from(self.admission_allowed));
        output.push(self.admission_reason as u8);
        output.extend_from_slice(&self.load_basis_points.to_be_bytes());
        output.extend_from_slice(&self.connection_utilization_basis_points.to_be_bytes());
        output.extend_from_slice(&self.bandwidth_utilization_basis_points.to_be_bytes());
        put_varint(self.active_sessions, output)?;
        put_varint(self.active_streams, output)?;
        put_varint(self.active_target_connections, output)?;
        put_varint(self.configured_capacity_bps, output)?;
        put_varint(self.effective_capacity_bps, output)?;
        put_varint(self.current_wire_rate_bps, output)?;
        put_varint(self.replication_allowance_bps, output)?;
        output.push(self.capacity_state as u8);
        put_varint(self.report_seqno, output)?;
        put_varint(self.sample_age_ms, output)?;
        put_varint(self.expires_after_ms, output)
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, MessageCodecError> {
        let connected = reader.bool("connected")?;
        let service_state = EgressServiceState::from_wire_code(reader.byte("service_state")?)
            .ok_or(MessageCodecError::InvalidField {
                field: "service_state",
            })?;
        let admission_allowed = reader.bool("admission_allowed")?;
        let admission_reason = AdmissionReason::from_wire_code(reader.byte("admission_reason")?)
            .ok_or(MessageCodecError::InvalidField {
                field: "admission_reason",
            })?;
        let value = Self {
            connected,
            service_state,
            admission_allowed,
            admission_reason,
            load_basis_points: reader.u16("load_basis_points")?,
            connection_utilization_basis_points: reader.u16("connection_utilization_bp")?,
            bandwidth_utilization_basis_points: reader.u16("bandwidth_utilization_bp")?,
            active_sessions: reader.varint("active_sessions")?,
            active_streams: reader.varint("active_streams")?,
            active_target_connections: reader.varint("active_target_connections")?,
            configured_capacity_bps: reader.varint("configured_capacity_bps")?,
            effective_capacity_bps: reader.varint("effective_capacity_bps")?,
            current_wire_rate_bps: reader.varint("current_wire_rate_bps")?,
            replication_allowance_bps: reader.varint("replication_allowance_bps")?,
            capacity_state: CapacityState::from_wire_code(reader.byte("capacity_state")?).ok_or(
                MessageCodecError::InvalidField {
                    field: "capacity_state",
                },
            )?,
            report_seqno: reader.varint("report_seqno")?,
            sample_age_ms: reader.varint("sample_age_ms")?,
            expires_after_ms: reader.varint("expires_after_ms")?,
        };
        validate_status_report(&value)?;
        Ok(value)
    }
}

impl_simple_codec!(
    Heartbeat,
    this,
    output,
    reader,
    { put_varint(this.control_seq, output) },
    {
        Ok(Self {
            control_seq: reader.varint("control_seq")?,
        })
    }
);

impl_simple_codec!(
    ControlAck,
    this,
    output,
    reader,
    {
        put_varint(this.highest_contiguous, output)?;
        put_ranges(&this.ranges, output)
    },
    {
        Ok(Self {
            highest_contiguous: reader.varint("highest_contiguous")?,
            ranges: get_ranges(reader)?,
        })
    }
);

impl SessionControl {
    fn encode(
        &self,
        output: &mut Vec<u8>,
        limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        if !self.frame_type.is_session_control()
            || self
                .depends_on
                .is_some_and(|dependency| dependency >= self.sequence)
            || self.eligible_paths.len() > 256
            || self
                .eligible_paths
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            || (!self.eligible_paths.is_empty()
                && !matches!(self.frame_type, FrameType::StreamOpen | FrameType::UdpOpen))
        {
            return Err(MessageCodecError::InvalidField {
                field: "session_control",
            });
        }
        put_varint(self.sequence, output)?;
        match self.depends_on {
            Some(dependency) => {
                put_varint(1, output)?;
                put_varint(dependency, output)?;
            }
            None => put_varint(0, output)?,
        }
        put_varint(self.frame_type.code(), output)?;
        put_varint(self.eligible_paths.len() as u64, output)?;
        for path in &self.eligible_paths {
            put_id128(path.to_be_bytes(), output);
        }
        put_bytes(
            &self.payload,
            limits.max_control_payload(),
            "session_control_payload",
            output,
        )
    }

    fn decode(reader: &mut Reader<'_>, limits: ProtocolLimits) -> Result<Self, MessageCodecError> {
        let sequence = reader.varint("control_seqno")?;
        let depends_on = match reader.varint("dependency_present")? {
            0 => None,
            1 => Some(reader.varint("depends_on")?),
            _ => {
                return Err(MessageCodecError::InvalidField {
                    field: "dependency_present",
                });
            }
        };
        let frame_type =
            FrameType::try_from(reader.varint("control_frame_type")?).map_err(|_| {
                MessageCodecError::InvalidField {
                    field: "control_frame_type",
                }
            })?;
        let count = reader.varint("eligible_path_count")?;
        if count > 256 {
            return Err(MessageCodecError::InvalidField {
                field: "eligible_path_count",
            });
        }
        let mut eligible_paths = Vec::with_capacity(count as usize);
        for _ in 0..count {
            eligible_paths.push(PathId::from_be_bytes(reader.id128("eligible_path")?));
        }
        let payload = reader.bytes(limits.max_control_payload(), "session_control_payload")?;
        let value = Self {
            sequence,
            depends_on,
            frame_type,
            eligible_paths,
            payload,
        };
        if !value.frame_type.is_session_control()
            || value
                .depends_on
                .is_some_and(|dependency| dependency >= value.sequence)
            || value
                .eligible_paths
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            || (!value.eligible_paths.is_empty()
                && !matches!(value.frame_type, FrameType::StreamOpen | FrameType::UdpOpen))
        {
            return Err(MessageCodecError::InvalidField {
                field: "session_control",
            });
        }
        Ok(value)
    }
}

impl SessionControlCancel {
    fn encode(&self, output: &mut Vec<u8>) -> Result<(), MessageCodecError> {
        put_varint(self.sequence, output)?;
        match self.flow {
            SessionControlFlow::Stream(id) => {
                put_varint(0, output)?;
                put_stream_id(id, output)
            }
            SessionControlFlow::Udp(id) => {
                put_varint(1, output)?;
                put_varint(id, output)
            }
        }
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, MessageCodecError> {
        let sequence = reader.varint("control_seqno")?;
        let flow = match reader.varint("flow_kind")? {
            0 => SessionControlFlow::Stream(get_stream_id(reader)?),
            1 => SessionControlFlow::Udp(reader.varint("udp_association_id")?),
            _ => return Err(MessageCodecError::InvalidField { field: "flow_kind" }),
        };
        Ok(Self { sequence, flow })
    }
}

impl SessionClose {
    fn encode(
        &self,
        output: &mut Vec<u8>,
        limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        put_error(self.error, output);
        put_bytes(&self.reason, limits.max_control_payload(), "reason", output)
    }

    fn decode(reader: &mut Reader<'_>, limits: ProtocolLimits) -> Result<Self, MessageCodecError> {
        Ok(Self {
            error: get_error(reader)?,
            reason: reader.bytes(limits.max_control_payload(), "reason")?,
        })
    }
}

impl StreamOpen {
    fn encode(
        &self,
        output: &mut Vec<u8>,
        limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        put_id128(self.request_id.to_be_bytes(), output);
        put_stream_id(self.stream_id, output)?;
        put_endpoint(&self.target, limits, output)
    }

    fn decode(reader: &mut Reader<'_>, limits: ProtocolLimits) -> Result<Self, MessageCodecError> {
        Ok(Self {
            request_id: RequestId::from_be_bytes(reader.id128("request_id")?),
            stream_id: get_stream_id(reader)?,
            target: get_endpoint(reader, limits)?,
        })
    }
}

impl StreamOpenOk {
    fn encode(
        &self,
        output: &mut Vec<u8>,
        limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        put_stream_id(self.stream_id, output)?;
        put_bytes(
            &self.result_metadata,
            limits.max_control_payload(),
            "result_metadata",
            output,
        )
    }

    fn decode(reader: &mut Reader<'_>, limits: ProtocolLimits) -> Result<Self, MessageCodecError> {
        Ok(Self {
            stream_id: get_stream_id(reader)?,
            result_metadata: reader.bytes(limits.max_control_payload(), "result_metadata")?,
        })
    }
}

impl StreamOpenErr {
    fn encode(
        &self,
        output: &mut Vec<u8>,
        limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        put_stream_id(self.stream_id, output)?;
        put_error(self.error, output);
        put_bytes(&self.reason, limits.max_control_payload(), "reason", output)
    }

    fn decode(reader: &mut Reader<'_>, limits: ProtocolLimits) -> Result<Self, MessageCodecError> {
        Ok(Self {
            stream_id: get_stream_id(reader)?,
            error: get_error(reader)?,
            reason: reader.bytes(limits.max_control_payload(), "reason")?,
        })
    }
}

impl StreamData {
    fn encode(
        &self,
        output: &mut Vec<u8>,
        limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        let end = self
            .offset
            .checked_add(self.data.len() as u64)
            .ok_or(MessageCodecError::InvalidField { field: "offset" })?;
        if end > MAX_VARINT {
            return Err(MessageCodecError::InvalidField { field: "offset" });
        }
        validate_stream_flags(self.flags)?;
        put_stream_id(self.stream_id, output)?;
        put_varint(self.offset, output)?;
        put_varint(self.flags, output)?;
        put_bytes(&self.data, limits.max_frame_payload(), "data", output)
    }

    fn decode(reader: &mut Reader<'_>, limits: ProtocolLimits) -> Result<Self, MessageCodecError> {
        let stream_id = get_stream_id(reader)?;
        let offset = reader.varint("offset")?;
        let flags = reader.varint("flags")?;
        let data = reader.bytes(limits.max_frame_payload(), "data")?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(MessageCodecError::InvalidField { field: "offset" })?;
        if end > MAX_VARINT {
            return Err(MessageCodecError::InvalidField { field: "offset" });
        }
        validate_stream_flags(flags)?;
        Ok(Self {
            stream_id,
            offset,
            flags,
            data,
        })
    }
}

impl_simple_codec!(
    StreamAck,
    this,
    output,
    reader,
    {
        put_stream_id(this.stream_id, output)?;
        if this.ranges.is_empty() {
            return Err(MessageCodecError::InvalidField {
                field: "stream_ack_ranges",
            });
        }
        put_ranges(&this.ranges, output)
    },
    {
        let stream_id = get_stream_id(reader)?;
        let ranges = get_ranges(reader)?;
        if ranges.is_empty() {
            return Err(MessageCodecError::InvalidField {
                field: "stream_ack_ranges",
            });
        }
        Ok(Self { stream_id, ranges })
    }
);

impl_simple_codec!(
    StreamWindow,
    this,
    output,
    reader,
    {
        put_stream_id(this.stream_id, output)?;
        put_varint(this.stream_limit, output)?;
        put_varint(this.session_limit, output)
    },
    {
        Ok(Self {
            stream_id: get_stream_id(reader)?,
            stream_limit: reader.varint("stream_limit")?,
            session_limit: reader.varint("session_limit")?,
        })
    }
);

impl_simple_codec!(
    StreamFin,
    this,
    output,
    reader,
    {
        validate_stream_flags(this.flags)?;
        put_stream_id(this.stream_id, output)?;
        put_varint(this.flags, output)
    },
    {
        let value = Self {
            stream_id: get_stream_id(reader)?,
            flags: reader.varint("flags")?,
        };
        validate_stream_flags(value.flags)?;
        Ok(value)
    }
);

impl StreamRst {
    fn encode(
        &self,
        output: &mut Vec<u8>,
        limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        put_stream_id(self.stream_id, output)?;
        put_error(self.error, output);
        put_bytes(&self.reason, limits.max_control_payload(), "reason", output)
    }

    fn decode(reader: &mut Reader<'_>, limits: ProtocolLimits) -> Result<Self, MessageCodecError> {
        Ok(Self {
            stream_id: get_stream_id(reader)?,
            error: get_error(reader)?,
            reason: reader.bytes(limits.max_control_payload(), "reason")?,
        })
    }
}

impl UdpOpen {
    fn encode(
        &self,
        output: &mut Vec<u8>,
        limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        const HOSTNAME: u64 = 1;
        const CANDIDATES: u64 = 2;
        if self.target_flags & !(HOSTNAME | CANDIDATES) != 0
            || self.target_flags == 0
            || self.target.port == 0
            || (self.target_flags & HOSTNAME == 0 && !self.target.hostname.is_empty())
            || (self.target_flags & CANDIDATES == 0 && !self.target.resolved_addresses.is_empty())
            || (self.target_flags & HOSTNAME != 0 && self.target.hostname.is_empty())
            || (self.target_flags & CANDIDATES != 0 && self.target.resolved_addresses.is_empty())
        {
            return Err(MessageCodecError::InvalidField {
                field: "target_flags",
            });
        }
        if self.target.resolved_addresses.len() > MAX_ENDPOINT_ADDRESSES {
            return Err(MessageCodecError::TooManyItems {
                field: "resolved_addresses",
                count: self.target.resolved_addresses.len(),
                maximum: MAX_ENDPOINT_ADDRESSES,
            });
        }
        put_varint(self.association_id, output)?;
        put_varint(self.target_flags, output)?;
        if self.target_flags & HOSTNAME != 0 {
            put_bytes(
                &self.target.hostname,
                limits.max_target_name(),
                "hostname",
                output,
            )?;
        }
        output.extend_from_slice(&self.target.port.to_be_bytes());
        put_varint(self.target.resolved_addresses.len() as u64, output)?;
        if self.target_flags & CANDIDATES != 0 {
            for address in &self.target.resolved_addresses {
                match address {
                    IpAddr::V4(value) => {
                        output.push(4);
                        output.extend_from_slice(&value.octets());
                    }
                    IpAddr::V6(value) => {
                        output.push(6);
                        output.extend_from_slice(&value.octets());
                    }
                }
            }
        }
        Ok(())
    }

    fn decode(reader: &mut Reader<'_>, limits: ProtocolLimits) -> Result<Self, MessageCodecError> {
        const HOSTNAME: u64 = 1;
        const CANDIDATES: u64 = 2;
        let association_id = reader.varint("association_id")?;
        let target_flags = reader.varint("target_flags")?;
        if target_flags & !(HOSTNAME | CANDIDATES) != 0 || target_flags == 0 {
            return Err(MessageCodecError::InvalidField {
                field: "target_flags",
            });
        }
        let hostname = if target_flags & HOSTNAME != 0 {
            reader.bytes(limits.max_target_name(), "hostname")?
        } else {
            Vec::new()
        };
        if target_flags & HOSTNAME != 0 && hostname.is_empty() {
            return Err(MessageCodecError::InvalidField { field: "hostname" });
        }
        if !hostname.is_empty() && std::str::from_utf8(&hostname).is_err() {
            return Err(MessageCodecError::InvalidField { field: "hostname" });
        }
        let port = reader.u16("port")?;
        if port == 0 {
            return Err(MessageCodecError::InvalidField { field: "port" });
        }
        let count = reader.varint("candidate_count")? as usize;
        if count > MAX_ENDPOINT_ADDRESSES
            || (target_flags & CANDIDATES == 0 && count != 0)
            || (target_flags & CANDIDATES != 0 && count == 0)
        {
            return Err(MessageCodecError::InvalidField {
                field: "candidate_count",
            });
        }
        let mut resolved_addresses = Vec::with_capacity(count);
        for _ in 0..count {
            let family = reader.byte("address_family")?;
            let address = match family {
                4 => IpAddr::V4(Ipv4Addr::from(
                    <[u8; 4]>::try_from(reader.take(4, "ipv4")?).expect("four bytes checked"),
                )),
                6 => IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(reader.take(16, "ipv6")?).expect("sixteen bytes checked"),
                )),
                code => return Err(MessageCodecError::InvalidAddressFamily { code }),
            };
            resolved_addresses.push(address);
        }
        Ok(Self {
            association_id,
            target_flags,
            target: TargetEndpoint {
                hostname,
                port,
                resolved_addresses,
            },
        })
    }
}

impl_simple_codec!(
    UdpOpenOk,
    this,
    output,
    reader,
    {
        if this.target_visible_port == 0 {
            return Err(MessageCodecError::InvalidField {
                field: "target_visible_port",
            });
        }
        put_varint(this.association_id, output)?;
        output.extend_from_slice(&this.target_visible_port.to_be_bytes());
        Ok(())
    },
    {
        let value = Self {
            association_id: reader.varint("association_id")?,
            target_visible_port: reader.u16("target_visible_port")?,
        };
        if value.target_visible_port == 0 {
            return Err(MessageCodecError::InvalidField {
                field: "target_visible_port",
            });
        }
        Ok(value)
    }
);

impl UdpOpenErr {
    fn encode(
        &self,
        output: &mut Vec<u8>,
        limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        put_varint(self.association_id, output)?;
        put_error(self.error, output);
        put_bytes(&self.reason, limits.max_control_payload(), "reason", output)
    }

    fn decode(reader: &mut Reader<'_>, limits: ProtocolLimits) -> Result<Self, MessageCodecError> {
        Ok(Self {
            association_id: reader.varint("association_id")?,
            error: get_error(reader)?,
            reason: reader.bytes(limits.max_control_payload(), "reason")?,
        })
    }
}

impl UdpDatagram {
    fn encode(
        &self,
        output: &mut Vec<u8>,
        limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        put_varint(self.association_id, output)?;
        put_varint(self.datagram_seq, output)?;
        put_bytes(&self.payload, limits.max_frame_payload(), "payload", output)
    }

    fn decode(reader: &mut Reader<'_>, limits: ProtocolLimits) -> Result<Self, MessageCodecError> {
        Ok(Self {
            association_id: reader.varint("association_id")?,
            datagram_seq: reader.varint("datagram_seq")?,
            payload: reader.bytes(limits.max_frame_payload(), "payload")?,
        })
    }
}

impl UdpClose {
    fn encode(
        &self,
        output: &mut Vec<u8>,
        limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        put_varint(self.association_id, output)?;
        put_error(self.error, output);
        put_bytes(&self.reason, limits.max_control_payload(), "reason", output)
    }

    fn decode(reader: &mut Reader<'_>, limits: ProtocolLimits) -> Result<Self, MessageCodecError> {
        Ok(Self {
            association_id: reader.varint("association_id")?,
            error: get_error(reader)?,
            reason: reader.bytes(limits.max_control_payload(), "reason")?,
        })
    }
}

impl TrafficClassConfig {
    pub fn validate(&self) -> Result<(), MessageCodecError> {
        if self.name.is_empty()
            || self.name.len() > 256
            || !self
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-:".contains(&byte))
            || !(1..=1_000_000).contains(&self.share)
        {
            return Err(MessageCodecError::InvalidField {
                field: "traffic_class",
            });
        }
        Ok(())
    }
}
impl PathReadyCapabilities {
    fn encode(
        &self,
        output: &mut Vec<u8>,
        _limits: ProtocolLimits,
    ) -> Result<(), MessageCodecError> {
        self.limits.encode(output)?;
        put_varint(self.capabilities, output)
    }
    fn decode(reader: &mut Reader<'_>, _limits: ProtocolLimits) -> Result<Self, MessageCodecError> {
        Ok(Self {
            limits: PathReady::decode(reader)?,
            capabilities: reader.varint("capabilities")?,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FrameType, ProtocolLimits};

    fn endpoint() -> TargetEndpoint {
        TargetEndpoint {
            hostname: b"example.test".to_vec(),
            port: 443,
            resolved_addresses: vec!["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
        }
    }

    #[test]
    fn stream_ack_requires_a_range_in_both_directions() {
        let limits = ProtocolLimits::default();
        let empty = Message::StreamAck(StreamAck {
            stream_id: StreamId::new(1).unwrap(),
            ranges: Vec::new(),
        });
        assert!(empty.encode(limits).is_err());
        assert!(Message::decode(FrameType::StreamAck, &[1, 0], limits).is_err());
    }

    #[test]
    fn stream_open_payload_has_a_golden_vector() {
        let message = Message::StreamOpen(StreamOpen {
            stream_id: StreamId::new(7).unwrap(),
            request_id: RequestId::new(0x1122),
            target: endpoint(),
        });
        let encoded = message.encode(ProtocolLimits::default()).unwrap();
        let decoded =
            Message::decode(FrameType::StreamOpen, &encoded, ProtocolLimits::default()).unwrap();
        assert_eq!(decoded, message);
        assert_eq!(&encoded[..16], &RequestId::new(0x1122).to_be_bytes());
        assert_eq!(encoded[16], 7);
    }

    #[test]
    fn malformed_payloads_are_rejected_before_allocation() {
        let limits = ProtocolLimits::default();
        assert!(matches!(
            Message::decode(FrameType::Heartbeat, &[0x40], limits),
            Err(MessageCodecError::VarInt(VarIntError::Truncated { .. }))
        ));

        let mut encoded = Message::Heartbeat(Heartbeat { control_seq: 3 })
            .encode(limits)
            .unwrap();
        encoded.push(0);
        assert!(matches!(
            Message::decode(FrameType::Heartbeat, &encoded, limits),
            Err(MessageCodecError::Trailing { remaining: 1 })
        ));
    }

    #[test]
    fn target_without_hostname_or_candidates_is_rejected_on_decode() {
        let mut payload = vec![7];
        payload.extend_from_slice(&RequestId::new(1).to_be_bytes());
        payload.push(0);
        payload.extend_from_slice(&443_u16.to_be_bytes());
        payload.push(0);
        assert_eq!(
            Message::decode(FrameType::StreamOpen, &payload, ProtocolLimits::default()),
            Err(MessageCodecError::InvalidField { field: "target" })
        );
    }

    #[test]
    fn session_attach_ids_must_be_utf8() {
        let invalid = Message::SessionAttach(SessionAttach {
            ingress_id: vec![0xff],
            session_id: SessionId::new(1),
            egress_id: b"egress".to_vec(),
            control_seq: 0,
            replication_budget_bytes_per_second: 0,
        });
        assert_eq!(
            invalid.encode(ProtocolLimits::default()),
            Err(MessageCodecError::InvalidField {
                field: "ingress_id"
            })
        );

        let mut payload = vec![1, 0xff];
        payload.extend_from_slice(&SessionId::new(1).to_be_bytes());
        payload.push(6);
        payload.extend_from_slice(b"egress");
        payload.push(0);
        assert_eq!(
            Message::decode(
                FrameType::SessionAttach,
                &payload,
                ProtocolLimits::default()
            ),
            Err(MessageCodecError::InvalidField {
                field: "ingress_id"
            })
        );
    }

    #[test]
    fn session_attach_replication_budget_has_a_golden_vector() {
        let limits = ProtocolLimits::default();
        let attach = Message::SessionAttach(SessionAttach {
            ingress_id: b"ingress".to_vec(),
            session_id: SessionId::new(5),
            egress_id: b"egress".to_vec(),
            control_seq: 0,
            replication_budget_bytes_per_second: 7,
        });
        let mut expected = vec![7];
        expected.extend_from_slice(b"ingress");
        expected.extend_from_slice(&SessionId::new(5).to_be_bytes());
        expected.push(6);
        expected.extend_from_slice(b"egress");
        expected.extend_from_slice(&[0, 7]);
        assert_eq!(attach.encode(limits).unwrap(), expected);
        assert_eq!(
            Message::decode(FrameType::SessionAttach, &expected, limits).unwrap(),
            attach
        );
        let attach_ok = Message::SessionAttachOk(SessionAttachOk {
            authorization_generation: 7,
            replication_budget_bytes_per_second: 8,
        });
        assert_eq!(attach_ok.encode(limits).unwrap(), vec![7, 8]);
    }

    #[test]
    fn session_attach_requires_a_canonical_egress_and_zero_control_sequence() {
        let limits = ProtocolLimits::default();
        let mut attach = SessionAttach {
            ingress_id: b"ingress".to_vec(),
            session_id: SessionId::new(5),
            egress_id: vec![b'e'; 128],
            control_seq: 0,
            replication_budget_bytes_per_second: 7,
        };
        let mut encoded = Message::SessionAttach(attach.clone())
            .encode(limits)
            .unwrap();
        let control_index = encoded.len() - 2;
        encoded[control_index] = 1;
        assert!(matches!(
            Message::decode(FrameType::SessionAttach, &encoded, limits),
            Err(MessageCodecError::InvalidField {
                field: "control_seq"
            })
        ));
        attach.control_seq = 1;
        assert!(
            Message::SessionAttach(attach.clone())
                .encode(limits)
                .is_err()
        );
        attach.control_seq = 0;
        for invalid in [vec![b'e'; 129], b"-egress".to_vec(), b"bad/name".to_vec()] {
            attach.egress_id = invalid;
            assert!(matches!(
                Message::SessionAttach(attach.clone()).encode(limits),
                Err(MessageCodecError::InvalidField { field: "egress_id" })
            ));
        }
    }

    #[test]
    fn status_reports_are_monotonic_and_freshness_bounded() {
        let report = |sequence, age| StatusReport {
            connected: true,
            service_state: EgressServiceState::Up,
            admission_allowed: true,
            admission_reason: AdmissionReason::None,
            load_basis_points: 0,
            connection_utilization_basis_points: 0,
            bandwidth_utilization_basis_points: 0,
            active_sessions: 0,
            active_streams: 0,
            active_target_connections: 0,
            configured_capacity_bps: 1,
            effective_capacity_bps: 1,
            current_wire_rate_bps: 0,
            replication_allowance_bps: 1,
            capacity_state: CapacityState::Measured,
            report_seqno: sequence,
            sample_age_ms: age,
            expires_after_ms: 100,
        };
        let mut tracker = StatusReportTracker::new();
        assert_eq!(
            tracker.apply(report(2, 10)),
            StatusReportDisposition::Accepted
        );
        assert_eq!(
            tracker.apply(report(2, 10)),
            StatusReportDisposition::Duplicate
        );
        assert_eq!(tracker.apply(report(1, 10)), StatusReportDisposition::Stale);
        assert_eq!(
            tracker.apply(report(3, 101)),
            StatusReportDisposition::Expired
        );
        assert_eq!(
            tracker.apply(report(1, 101)),
            StatusReportDisposition::Stale
        );
        assert_eq!(
            tracker.apply(report(3, 0)),
            StatusReportDisposition::Duplicate
        );
        assert_eq!(tracker.latest().expect("latest").report_seqno, 2);
    }

    #[test]
    fn status_report_capacity_and_admission_fields_round_trip() {
        let report = StatusReport {
            connected: true,
            service_state: EgressServiceState::Degraded,
            admission_allowed: false,
            admission_reason: AdmissionReason::ConnectionLimit,
            load_basis_points: 9_000,
            connection_utilization_basis_points: 10_000,
            bandwidth_utilization_basis_points: 8_000,
            active_sessions: 2,
            active_streams: 4,
            active_target_connections: 8,
            configured_capacity_bps: 1_000_000,
            effective_capacity_bps: 500_000,
            current_wire_rate_bps: 480_000,
            replication_allowance_bps: 100_000,
            capacity_state: CapacityState::Measured,
            report_seqno: 9,
            sample_age_ms: 0,
            expires_after_ms: 6_000,
        };
        for (capacity_state, effective_capacity_bps) in [
            (CapacityState::Unknown, 0),
            (CapacityState::Provisional, 500_000),
            (CapacityState::Measured, 500_000),
            (CapacityState::Stale, 500_000),
        ] {
            let report = StatusReport {
                capacity_state,
                effective_capacity_bps,
                ..report.clone()
            };
            let encoded = Message::StatusReport(report.clone())
                .encode(ProtocolLimits::default())
                .unwrap();
            assert_eq!(
                Message::decode(FrameType::StatusReport, &encoded, ProtocolLimits::default())
                    .unwrap(),
                Message::StatusReport(report)
            );
        }
        let invalid = StatusReport {
            admission_allowed: true,
            admission_reason: AdmissionReason::ConnectionLimit,
            ..report
        };
        assert!(
            Message::StatusReport(invalid)
                .encode(ProtocolLimits::default())
                .is_err()
        );
    }

    #[test]
    fn path_ready_capabilities_round_trip_and_class_config_stays_local() {
        let profile = TrafficClassConfig {
            name: "gaming:interactive".into(),
            priority: 255,
            share: 3,
        };
        let limits = ProtocolLimits::default();
        let message = Message::PathReadyCapabilities(PathReadyCapabilities {
            limits: PathReady {
                max_frame_payload: 1024,
                max_control_payload: 512,
                max_session_buffering: 4096,
            },
            capabilities: 3,
        });
        let encoded = message.encode(limits).unwrap();
        assert_eq!(
            Message::decode(message.frame_type(), &encoded, limits).unwrap(),
            message
        );
        for bad in [
            TrafficClassConfig {
                share: 0,
                ..profile.clone()
            },
            TrafficClassConfig {
                name: "bad class".into(),
                ..profile.clone()
            },
            TrafficClassConfig {
                name: "x".repeat(257),
                ..profile.clone()
            },
        ] {
            assert!(bad.validate().is_err());
        }
    }

    #[test]
    fn selective_acknowledgements_are_path_local() {
        let limits = ProtocolLimits::default();
        let ack = ControlAck {
            highest_contiguous: 3,
            ranges: vec![AckRange { start: 5, end: 6 }],
        };
        let heartbeat = Message::ControlAck(ack.clone());
        let encoded = heartbeat.encode(limits).unwrap();
        assert_eq!(
            Message::decode(FrameType::ControlAck, &encoded, limits).unwrap(),
            heartbeat
        );
        assert!(Message::SessionControlAck(ack).encode(limits).is_err());
        assert!(Message::decode(FrameType::SessionControlAck, &encoded, limits).is_err());
    }

    #[test]
    fn legacy_hello_and_bare_ready_are_not_registered() {
        let limits = ProtocolLimits::default();
        assert!(FrameType::try_from(5).is_err());
        let hello = PathHello {
            version: crate::WIRE_PROFILE_V2_VERSION,
            capabilities: 1,
            path_id: PathId::new(12),
            transport_metadata: Vec::new(),
        };
        let mut encoded = Message::PathHello(hello.clone()).encode(limits).unwrap();
        encoded[0] = 1;
        assert!(Message::decode(FrameType::PathHello, &encoded, limits).is_err());
        let old = PathHello {
            version: ProtocolVersion::try_new(1).unwrap(),
            ..hello
        };
        assert!(Message::PathHello(old).encode(limits).is_err());
    }

    #[test]
    fn legacy_path_hello_requires_empty_transport_metadata() {
        let limits = ProtocolLimits::default();
        let mut hello = PathHello {
            version: crate::WIRE_PROFILE_V2_VERSION,
            capabilities: 1,
            path_id: PathId::new(12),
            transport_metadata: Vec::new(),
        };
        let mut encoded = Message::PathHello(hello.clone()).encode(limits).unwrap();
        assert_eq!(encoded.pop(), Some(0));
        encoded.extend_from_slice(&[1, 42]);
        assert!(Message::decode(FrameType::PathHello, &encoded, limits).is_err());
        hello.transport_metadata.push(42);
        assert!(Message::PathHello(hello).encode(limits).is_err());
    }

    #[test]
    fn path_usage_v1_vectors_reject_reserved_bits_and_nonempty_promotion_payloads() {
        let limits = ProtocolLimits::default();
        // Version 2, TCP + PATH_USAGE, PathID 2 and one metadata byte.
        let mut bytes = [2, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 3];
        for flags in 0..=255 {
            bytes[19] = flags;
            let result = Message::decode(FrameType::PathHello, &bytes, limits);
            if flags <= 3 {
                let value = result.unwrap();
                assert_eq!(value.encode(limits).unwrap(), bytes);
                assert_eq!(PathUsage::from_byte(flags).unwrap().byte(), flags);
            } else {
                assert!(result.is_err());
            }
        }
        bytes[1] = 1;
        bytes[19] = 0;
        assert!(Message::decode(FrameType::PathHello, &bytes, limits).is_err());
        bytes[1] = 9;
        bytes[18] = 2;
        assert!(Message::decode(FrameType::PathHello, &bytes, limits).is_err());
        for (ty, code) in [
            (FrameType::PathPromote, 17),
            (FrameType::PathPromoteAck, 18),
        ] {
            assert_eq!(ty.code(), code);
            assert_eq!(FrameType::try_from(code), Ok(ty));
            assert_eq!(Message::decode(ty, &[], limits).unwrap().frame_type(), ty);
            assert!(Message::decode(ty, &[0], limits).is_err());
        }
    }

    #[test]
    fn all_v2_message_kinds_round_trip() {
        let limits = ProtocolLimits::default();
        let messages = vec![
            Message::PathHello(PathHello {
                version: crate::WIRE_PROFILE_V2_VERSION,
                capabilities: 3,
                path_id: PathId::new(4),
                transport_metadata: Vec::new(),
            }),
            Message::SessionAttach(SessionAttach {
                ingress_id: b"ingress".to_vec(),
                session_id: SessionId::new(5),
                egress_id: b"egress".to_vec(),
                control_seq: 0,
                replication_budget_bytes_per_second: 7,
            }),
            Message::SessionAttachOk(SessionAttachOk {
                authorization_generation: 7,
                replication_budget_bytes_per_second: 8,
            }),
            Message::SessionAttachReject(SessionAttachReject {
                error: ErrorClass::LocalPolicy,
                reason: b"denied".to_vec(),
            }),
            Message::TicketRefill,
            Message::PathPromote,
            Message::PathPromoteAck,
            Message::SessionControlAck(ControlAck {
                highest_contiguous: 42,
                ranges: vec![],
            }),
            Message::PathDrain(PathDrain {
                drain_reason: 1,
                deadline_ms: 500,
            }),
            Message::PathClose(PathClose {
                error: ErrorClass::PathFailure,
                reason: b"drained".to_vec(),
            }),
            Message::StatusReport(StatusReport {
                connected: true,
                service_state: EgressServiceState::Up,
                admission_allowed: true,
                admission_reason: AdmissionReason::None,
                load_basis_points: 100,
                connection_utilization_basis_points: 200,
                bandwidth_utilization_basis_points: 300,
                active_sessions: 1,
                active_streams: 2,
                active_target_connections: 3,
                configured_capacity_bps: 4,
                effective_capacity_bps: 4,
                current_wire_rate_bps: 0,
                replication_allowance_bps: 4,
                capacity_state: CapacityState::Measured,
                report_seqno: 6,
                sample_age_ms: 7,
                expires_after_ms: 1000,
            }),
            Message::Heartbeat(Heartbeat { control_seq: 8 }),
            Message::ControlAck(ControlAck {
                highest_contiguous: 9,
                ranges: vec![AckRange { start: 11, end: 12 }],
            }),
            Message::SessionClose(SessionClose {
                error: ErrorClass::EgressFailure,
                reason: b"offline".to_vec(),
            }),
            Message::StreamOpen(StreamOpen {
                stream_id: StreamId::new(13).unwrap(),
                request_id: RequestId::new(14),
                target: endpoint(),
            }),
            Message::StreamOpenOk(StreamOpenOk {
                stream_id: StreamId::new(13).unwrap(),
                result_metadata: b"ok".to_vec(),
            }),
            Message::StreamOpenErr(StreamOpenErr {
                stream_id: StreamId::new(13).unwrap(),
                error: ErrorClass::TargetFailure,
                reason: b"refused".to_vec(),
            }),
            Message::StreamData(StreamData {
                stream_id: StreamId::new(13).unwrap(),
                offset: 15,
                flags: 0,
                data: b"bytes".to_vec(),
            }),
            Message::StreamAck(StreamAck {
                stream_id: StreamId::new(13).unwrap(),
                ranges: vec![AckRange { start: 0, end: 4 }],
            }),
            Message::StreamWindow(StreamWindow {
                stream_id: StreamId::new(13).unwrap(),
                stream_limit: 16,
                session_limit: 17,
            }),
            Message::StreamFin(StreamFin {
                stream_id: StreamId::new(13).unwrap(),
                flags: 1,
            }),
            Message::StreamRst(StreamRst {
                stream_id: StreamId::new(13).unwrap(),
                error: ErrorClass::PathFailure,
                reason: b"reset".to_vec(),
            }),
            Message::UdpOpen(UdpOpen {
                association_id: 18,
                target_flags: 3,
                target: endpoint(),
            }),
            Message::UdpOpenOk(UdpOpenOk {
                association_id: 18,
                target_visible_port: 5353,
            }),
            Message::UdpOpenErr(UdpOpenErr {
                association_id: 18,
                error: ErrorClass::TargetFailure,
                reason: b"unreachable".to_vec(),
            }),
            Message::UdpDatagram(UdpDatagram {
                association_id: 18,
                datagram_seq: 19,
                payload: b"datagram".to_vec(),
            }),
            Message::UdpClose(UdpClose {
                association_id: 18,
                error: ErrorClass::EgressFailure,
                reason: b"closed".to_vec(),
            }),
        ];
        for message in messages {
            let frame_type = message.frame_type();
            let encoded = message.encode(limits).unwrap();
            assert_eq!(
                Message::decode(frame_type, &encoded, limits).unwrap(),
                message
            );
        }
    }

    #[test]
    fn session_control_has_a_canonical_envelope_and_rejects_invalid_types() {
        let limits = ProtocolLimits::default();
        let message = Message::SessionControl(SessionControl {
            sequence: 1,
            depends_on: Some(0),
            frame_type: FrameType::StreamFin,
            eligible_paths: Vec::new(),
            payload: vec![1, 1],
        });
        let encoded = message.encode(limits).unwrap();
        assert_eq!(encoded, [1, 1, 0, 38, 0, 2, 1, 1]);
        assert_eq!(
            Message::decode(FrameType::SessionControl, &encoded, limits).unwrap(),
            message
        );
        let nested = Message::SessionControl(SessionControl {
            sequence: 0,
            depends_on: None,
            frame_type: FrameType::SessionControl,
            eligible_paths: Vec::new(),
            payload: vec![],
        });
        assert!(nested.encode(limits).is_err());
        let forward_dependency = Message::SessionControl(SessionControl {
            sequence: 1,
            depends_on: Some(1),
            frame_type: FrameType::StreamFin,
            eligible_paths: Vec::new(),
            payload: vec![1, 1],
        });
        assert!(forward_dependency.encode(limits).is_err());
    }

    #[test]
    fn lifecycle_payloads_are_decoded_by_the_v2_registry() {
        assert!(matches!(
            Message::decode(FrameType::PathDrain, &[], ProtocolLimits::default()),
            Err(MessageCodecError::VarInt(VarIntError::Truncated { .. }))
        ));
    }
}

//! Shared admission checks for bootstrap and resumed TLS Paths.
use crate::CompleteFrameTransport;
use pathchord_core::{
    CAPABILITY_PATH_USAGE, CAPABILITY_SESSION_SUSPEND, CAPABILITY_TCP_STREAM,
    CAPABILITY_UDP_SESSION, ErrorClass, FrameCodecError, FrameFlags, FrameType, Message,
    MessageCodecError, PathFrame, PathId, PathReady, ProtocolLimits, SessionId,
};
use thiserror::Error;

pub(crate) const REGISTERED_CAPABILITIES: u64 = CAPABILITY_TCP_STREAM
    | CAPABILITY_UDP_SESSION
    | CAPABILITY_SESSION_SUSPEND
    | CAPABILITY_PATH_USAGE;

/// Protocol outcome for either side of Path admission.
#[derive(Debug)]
pub enum PathAdmissionOutcome<T> {
    Ready(T),
    Rejected { error: ErrorClass, reason: Vec<u8> },
}

#[derive(Debug, Error)]
pub enum PathAdmissionError {
    #[error("Path admission byte stream failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("Path admission TLS record exchange failed: {0}")]
    TlsRecord(#[from] crate::TlsRecordStreamError),
    #[error("Path admission frame failed: {0}")]
    Frame(#[from] FrameCodecError),
    #[error("Path admission message failed: {0}")]
    Message(#[from] MessageCodecError),
    #[error("Path admission identity is invalid")]
    InvalidIdentity,
    #[error("accepted Path has no resolved authorization record")]
    MissingResolvedAuthorization,
    #[error("peer closed during {stage}")]
    PeerClosed { stage: &'static str },
    #[error("expected {expected}, received {actual:?}")]
    UnexpectedMessage {
        expected: &'static str,
        actual: FrameType,
    },
    #[error("Path frame belongs to another Session or Path")]
    WrongPathIdentity,
    #[error("PATH_HELLO carries an unsupported version or mismatched PathID")]
    InvalidPathHello,
    #[error("SESSION_ATTACH fields do not match the authenticated Path")]
    InvalidSessionAttach,
    #[error("PATH_READY_CAPABILITIES limits exceed local or profile limits")]
    ReadyLimitsExceedLocal,
    #[error("Path capability negotiation is inconsistent with the local offer")]
    InvalidCapabilities,
}

pub(crate) async fn send_message<T>(
    records: &mut T,
    message: Message,
    session_id: SessionId,
    path_id: PathId,
    frame_seq: u64,
    limits: ProtocolLimits,
) -> Result<(), PathAdmissionError>
where
    T: CompleteFrameTransport,
    PathAdmissionError: From<T::Error>,
{
    let frame_type = message.frame_type();
    let payload = message.encode(limits)?;
    let frame = PathFrame::new(
        frame_type,
        FrameFlags::empty(),
        session_id,
        path_id,
        frame_seq,
        payload,
        limits,
    )?;
    records.send_frame(frame).await?;
    Ok(())
}

pub(crate) async fn receive_required<T>(
    records: &mut T,
    stage: &'static str,
) -> Result<PathFrame, PathAdmissionError>
where
    T: CompleteFrameTransport,
    PathAdmissionError: From<T::Error>,
{
    records
        .receive_frame()
        .await?
        .ok_or(PathAdmissionError::PeerClosed { stage })
}

pub(crate) fn decode_message(
    frame: &PathFrame,
    limits: ProtocolLimits,
) -> Result<Message, PathAdmissionError> {
    Ok(Message::decode(
        frame.header().frame_type(),
        frame.payload(),
        limits,
    )?)
}

pub(crate) fn validate_frame_ids(
    frame: &PathFrame,
    session_id: SessionId,
    path_id: PathId,
) -> Result<(), PathAdmissionError> {
    if frame.header().session_id() != session_id || frame.header().path_id() != path_id {
        return Err(PathAdmissionError::WrongPathIdentity);
    }
    Ok(())
}

pub(crate) fn valid_identifier(value: &[u8]) -> bool {
    value.len() <= ProtocolLimits::HARD_MAX_TARGET_NAME
        && value.first().is_some_and(u8::is_ascii_alphanumeric)
        && value
            .iter()
            .skip(1)
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b'-'))
}

pub(crate) fn negotiated_limits(
    ready: &PathReady,
    local: ProtocolLimits,
) -> Result<ProtocolLimits, PathAdmissionError> {
    validate_ready_limits(ready, local)?;
    let buffering = ready.max_session_buffering as usize;
    ProtocolLimits::try_new(
        ready.max_frame_payload as usize,
        ready.max_control_payload as usize,
        local.max_target_name(),
        local.max_stream_reordering().min(buffering),
        buffering,
    )
    .map_err(|_| PathAdmissionError::ReadyLimitsExceedLocal)
}

pub(crate) fn validate_ready_limits(
    ready: &PathReady,
    local_limits: ProtocolLimits,
) -> Result<(), PathAdmissionError> {
    if ready.max_frame_payload == 0
        || ready.max_control_payload == 0
        || ready.max_session_buffering == 0
        || ready.max_frame_payload > ProtocolLimits::HARD_MAX_FRAME_PAYLOAD as u64
        || ready.max_control_payload > ProtocolLimits::HARD_MAX_CONTROL_PAYLOAD as u64
        || ready.max_session_buffering > ProtocolLimits::HARD_MAX_SESSION_BUFFERING as u64
        || ready.max_control_payload > ready.max_frame_payload
        || ready.max_frame_payload > local_limits.max_frame_payload() as u64
        || ready.max_control_payload > local_limits.max_control_payload() as u64
        || ready.max_session_buffering > local_limits.max_session_buffering() as u64
    {
        return Err(PathAdmissionError::ReadyLimitsExceedLocal);
    }
    Ok(())
}

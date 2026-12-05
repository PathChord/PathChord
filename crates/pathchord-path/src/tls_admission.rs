use pathchord_core::{
    FrameType, Message, PathHello, PathId, PathReadyCapabilities, ProtocolLimits, SessionAttach,
    SessionAttachOk, SessionId, WIRE_PROFILE_V2_VERSION,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::admission::{
    REGISTERED_CAPABILITIES, decode_message, receive_required, send_message, valid_identifier,
    validate_frame_ids, validate_ready_limits,
};
use crate::{PathAdmissionError, PathAdmissionOutcome, TlsPathAdmission, TlsRecordStream};

/// The protected request shared by fresh Sessions and resumed Paths.
#[derive(Clone, Debug)]
pub struct TlsAttach {
    pub ingress_id: Vec<u8>,
    pub egress_id: Vec<u8>,
    pub session_id: SessionId,
    pub path_id: PathId,
    pub capabilities: u64,
    pub replication_budget_bytes_per_second: u64,
}

impl TlsAttach {
    pub async fn send<S: AsyncRead + AsyncWrite + Send + Unpin>(
        &self,
        records: &mut TlsRecordStream<S>,
        limits: ProtocolLimits,
    ) -> Result<(), PathAdmissionError> {
        if !valid_identifier(&self.ingress_id) || !valid_identifier(&self.egress_id) {
            return Err(PathAdmissionError::InvalidIdentity);
        }
        send_message(
            records,
            Message::PathHello(PathHello {
                version: WIRE_PROFILE_V2_VERSION,
                capabilities: self.capabilities,
                path_id: self.path_id,
                transport_metadata: Vec::new(),
            }),
            self.session_id,
            self.path_id,
            0,
            limits,
        )
        .await?;
        send_message(
            records,
            Message::SessionAttach(SessionAttach {
                ingress_id: self.ingress_id.clone(),
                session_id: self.session_id,
                egress_id: self.egress_id.clone(),
                control_seq: 0,
                replication_budget_bytes_per_second: self.replication_budget_bytes_per_second,
            }),
            self.session_id,
            self.path_id,
            1,
            limits,
        )
        .await
    }

    pub async fn receive<S: AsyncRead + AsyncWrite + Send + Unpin>(
        records: &mut TlsRecordStream<S>,
        limits: ProtocolLimits,
        ticket_session: Option<SessionId>,
    ) -> Result<Self, PathAdmissionError> {
        let frame = receive_required(records, "PATH_HELLO").await?;
        let path_id = frame.header().path_id();
        let session_id = frame.header().session_id();
        if ticket_session.is_some_and(|expected| expected != session_id) {
            return Err(PathAdmissionError::WrongPathIdentity);
        }
        let Message::PathHello(hello) = decode_message(&frame, limits)? else {
            return Err(PathAdmissionError::InvalidPathHello);
        };
        if frame.header().frame_seq() != 0
            || hello.path_id != path_id
            || hello.version != WIRE_PROFILE_V2_VERSION
            || !hello.transport_metadata.is_empty()
        {
            return Err(PathAdmissionError::InvalidPathHello);
        }
        let frame = receive_required(records, "SESSION_ATTACH").await?;
        validate_frame_ids(&frame, session_id, path_id)?;
        let Message::SessionAttach(attach) = decode_message(&frame, limits)? else {
            return Err(PathAdmissionError::InvalidSessionAttach);
        };
        if frame.header().frame_seq() != 1
            || attach.control_seq != 0
            || attach.session_id != session_id
            || !valid_identifier(&attach.ingress_id)
            || !valid_identifier(&attach.egress_id)
        {
            return Err(PathAdmissionError::InvalidSessionAttach);
        }
        Ok(Self {
            ingress_id: attach.ingress_id,
            egress_id: attach.egress_id,
            session_id,
            path_id,
            capabilities: hello.capabilities & REGISTERED_CAPABILITIES,
            replication_budget_bytes_per_second: attach.replication_budget_bytes_per_second,
        })
    }

    /// Confirm an attach after the Session owner commits it.
    pub async fn send_ready<S: AsyncRead + AsyncWrite + Send + Unpin>(
        &self,
        records: &mut TlsRecordStream<S>,
        admission: &TlsPathAdmission,
        generation: u64,
    ) -> Result<(), PathAdmissionError> {
        validate_ready_limits(&admission.ready, admission.limits)?;
        send_message(
            records,
            Message::SessionAttachOk(SessionAttachOk {
                authorization_generation: generation,
                replication_budget_bytes_per_second: admission.replication_budget_bytes_per_second,
            }),
            self.session_id,
            self.path_id,
            0,
            admission.limits,
        )
        .await?;
        send_message(
            records,
            Message::PathReadyCapabilities(PathReadyCapabilities {
                limits: admission.ready.clone(),
                capabilities: admission.capabilities,
            }),
            self.session_id,
            self.path_id,
            1,
            admission.limits,
        )
        .await
    }

    /// Build the confirmation that the Path writer emits after registration.
    pub fn encode_ready(
        &self,
        admission: &TlsPathAdmission,
        generation: u64,
    ) -> Result<Vec<u8>, PathAdmissionError> {
        use pathchord_core::{FrameFlags, PathFrame};

        validate_ready_limits(&admission.ready, admission.limits)?;
        let messages = [
            Message::SessionAttachOk(SessionAttachOk {
                authorization_generation: generation,
                replication_budget_bytes_per_second: admission.replication_budget_bytes_per_second,
            }),
            Message::PathReadyCapabilities(PathReadyCapabilities {
                limits: admission.ready.clone(),
                capabilities: admission.capabilities,
            }),
        ];
        let mut confirmation = Vec::new();
        for (sequence, message) in messages.into_iter().enumerate() {
            let frame = PathFrame::new(
                message.frame_type(),
                FrameFlags::empty(),
                self.session_id,
                self.path_id,
                sequence as u64,
                message.encode(admission.limits)?,
                admission.limits,
            )?;
            confirmation.extend(crate::tls_records::encode_frame(&frame, admission.limits)?);
        }
        Ok(confirmation)
    }

    pub async fn receive_ready<S: AsyncRead + AsyncWrite + Send + Unpin>(
        &self,
        records: &mut TlsRecordStream<S>,
        limits: ProtocolLimits,
        required_capabilities: u64,
        next_frame_seq: u64,
    ) -> Result<PathAdmissionOutcome<TlsPathAdmission>, PathAdmissionError> {
        let frame = receive_required(records, "SESSION_ATTACH result").await?;
        validate_frame_ids(&frame, self.session_id, self.path_id)?;
        if frame.header().frame_seq() != 0 {
            return Err(PathAdmissionError::InvalidSessionAttach);
        }
        let accepted = match decode_message(&frame, limits)? {
            Message::SessionAttachOk(accepted) => accepted,
            Message::SessionAttachReject(rejected) => {
                return Ok(PathAdmissionOutcome::Rejected {
                    error: rejected.error,
                    reason: rejected.reason,
                });
            }
            _ => return Err(PathAdmissionError::InvalidSessionAttach),
        };
        if accepted.replication_budget_bytes_per_second > self.replication_budget_bytes_per_second {
            return Err(PathAdmissionError::InvalidSessionAttach);
        }
        let frame = receive_required(records, "PATH_READY_CAPABILITIES").await?;
        validate_frame_ids(&frame, self.session_id, self.path_id)?;
        let Message::PathReadyCapabilities(ready) = decode_message(&frame, limits)? else {
            return Err(PathAdmissionError::UnexpectedMessage {
                expected: "PATH_READY_CAPABILITIES",
                actual: frame.header().frame_type(),
            });
        };
        let capabilities = ready.capabilities & REGISTERED_CAPABILITIES;
        if frame.header().frame_seq() != 1
            || frame.header().frame_type() != FrameType::PathReadyCapabilities
            || capabilities & !self.capabilities != 0
            || capabilities & required_capabilities != required_capabilities
        {
            return Err(PathAdmissionError::InvalidCapabilities);
        }
        validate_ready_limits(&ready.limits, limits)?;
        Ok(PathAdmissionOutcome::Ready(TlsPathAdmission {
            session_id: self.session_id,
            path_id: self.path_id,
            ready: ready.limits,
            capabilities,
            replication_budget_bytes_per_second: accepted.replication_budget_bytes_per_second,
            limits,
            next_frame_seq,
        }))
    }
}

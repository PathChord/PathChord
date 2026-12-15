use pathchord_core::{
    CAPABILITY_PATH_USAGE, FrameType, Message, PathHello, PathId, PathReadyCapabilities, PathUsage,
    ProtocolLimits, SessionAttach, SessionAttachOk, SessionId, WIRE_PROFILE_V2_VERSION,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::admission::{
    REGISTERED_CAPABILITIES, decode_message, receive_required, valid_identifier,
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
        self.send_with_retries(records, limits, Vec::new()).await?;
        Ok(())
    }

    /// Send the protected attach and any retained reliable retries in one flight.
    pub async fn send_with_retries<S: AsyncRead + AsyncWrite + Send + Unpin>(
        &self,
        records: &mut TlsRecordStream<S>,
        limits: ProtocolLimits,
        retries: Vec<Message>,
    ) -> Result<u64, PathAdmissionError> {
        self.send_flight(records, limits, retries, None).await
    }

    /// Send a join without permitting a downgrade to unrestricted use.
    pub async fn send_join_with_usage<S: AsyncRead + AsyncWrite + Send + Unpin>(
        &self,
        records: &mut TlsRecordStream<S>,
        limits: ProtocolLimits,
        retries: Vec<Message>,
        usage: PathUsage,
    ) -> Result<u64, PathAdmissionError> {
        if usage != PathUsage::default()
            && (self.capabilities & CAPABILITY_PATH_USAGE == 0 || !retries.is_empty())
        {
            return Err(PathAdmissionError::InvalidCapabilities);
        }
        self.send_flight(records, limits, retries, Some(usage))
            .await
    }

    async fn send_flight<S: AsyncRead + AsyncWrite + Send + Unpin>(
        &self,
        records: &mut TlsRecordStream<S>,
        limits: ProtocolLimits,
        retries: Vec<Message>,
        usage: Option<PathUsage>,
    ) -> Result<u64, PathAdmissionError> {
        if !valid_identifier(&self.ingress_id) || !valid_identifier(&self.egress_id) {
            return Err(PathAdmissionError::InvalidIdentity);
        }
        let attach = [
            Message::PathHello(PathHello {
                version: WIRE_PROFILE_V2_VERSION,
                capabilities: self.capabilities,
                path_id: self.path_id,
                transport_metadata: match usage {
                    Some(flags) if self.capabilities & CAPABILITY_PATH_USAGE != 0 => {
                        vec![flags.byte()]
                    }
                    _ => Vec::new(),
                },
            }),
            Message::SessionAttach(SessionAttach {
                ingress_id: self.ingress_id.clone(),
                session_id: self.session_id,
                egress_id: self.egress_id.clone(),
                control_seq: 0,
                replication_budget_bytes_per_second: self.replication_budget_bytes_per_second,
            }),
        ];
        let mut flight = Vec::new();
        let mut next_sequence = 0;
        for message in attach.into_iter().chain(retries) {
            if next_sequence >= 2
                && !matches!(
                    message,
                    Message::SessionControl(_)
                        | Message::SessionControlCancel(_)
                        | Message::StreamData(_)
                )
            {
                return Err(PathAdmissionError::UnexpectedMessage {
                    expected: "reliable retry",
                    actual: message.frame_type(),
                });
            }
            let frame = pathchord_core::PathFrame::new(
                message.frame_type(),
                pathchord_core::FrameFlags::empty(),
                self.session_id,
                self.path_id,
                next_sequence,
                message.encode(limits)?,
                limits,
            )?;
            flight.extend(crate::tls_records::encode_frame(&frame, limits)?);
            next_sequence += 1;
        }
        records.write_flight(&flight).await?;
        Ok(next_sequence)
    }

    pub async fn receive<S: AsyncRead + AsyncWrite + Send + Unpin>(
        records: &mut TlsRecordStream<S>,
        limits: ProtocolLimits,
        ticket_session: Option<SessionId>,
    ) -> Result<Self, PathAdmissionError> {
        let (request, usage) = Self::receive_with_usage(records, limits, ticket_session).await?;
        if usage != PathUsage::default() {
            return Err(PathAdmissionError::InvalidCapabilities);
        }
        Ok(request)
    }

    pub async fn receive_with_usage<S: AsyncRead + AsyncWrite + Send + Unpin>(
        records: &mut TlsRecordStream<S>,
        limits: ProtocolLimits,
        ticket_session: Option<SessionId>,
    ) -> Result<(Self, PathUsage), PathAdmissionError> {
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
        {
            return Err(PathAdmissionError::InvalidPathHello);
        }
        let usage = match (
            ticket_session.is_some() && hello.capabilities & CAPABILITY_PATH_USAGE != 0,
            hello.transport_metadata.as_slice(),
        ) {
            (false, []) => PathUsage::default(),
            (true, [byte]) => {
                PathUsage::from_byte(*byte).ok_or(PathAdmissionError::InvalidPathHello)?
            }
            _ => return Err(PathAdmissionError::InvalidPathHello),
        };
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
        Ok((
            Self {
                ingress_id: attach.ingress_id,
                egress_id: attach.egress_id,
                session_id,
                path_id,
                capabilities: hello.capabilities & REGISTERED_CAPABILITIES,
                replication_budget_bytes_per_second: attach.replication_budget_bytes_per_second,
            },
            usage,
        ))
    }

    /// Reject a valid protected request before committing its Path.
    pub async fn reject_capabilities<S: AsyncRead + AsyncWrite + Send + Unpin>(
        &self,
        records: &mut TlsRecordStream<S>,
        limits: ProtocolLimits,
    ) -> Result<(), PathAdmissionError> {
        crate::admission::send_message(
            records,
            Message::SessionAttachReject(pathchord_core::SessionAttachReject {
                error: pathchord_core::ErrorClass::EgressFailure,
                reason: b"required capability is missing".to_vec(),
            }),
            self.session_id,
            self.path_id,
            0,
            limits,
        )
        .await
    }

    /// Confirm an attach after the Session owner commits it.
    pub async fn send_ready<S: AsyncRead + AsyncWrite + Send + Unpin>(
        &self,
        records: &mut TlsRecordStream<S>,
        admission: &TlsPathAdmission,
        generation: u64,
    ) -> Result<(), PathAdmissionError> {
        records
            .write_flight(&self.encode_ready(admission, generation)?)
            .await?;
        records.set_limits(crate::admission::negotiated_limits(
            &admission.ready,
            admission.limits,
        )?);
        Ok(())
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
        let limits = crate::admission::negotiated_limits(&ready.limits, limits)?;
        records.set_limits(limits);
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

#[cfg(test)]
mod tests {
    use super::*;
    use pathchord_core::{CAPABILITY_SESSION_SUSPEND, CAPABILITY_TCP_STREAM, PathReady};
    use tokio::io::duplex;

    fn request(capabilities: u64) -> TlsAttach {
        TlsAttach {
            ingress_id: b"client".to_vec(),
            egress_id: b"exit".to_vec(),
            session_id: SessionId::new(1),
            path_id: PathId::new(2),
            capabilities,
            replication_budget_bytes_per_second: 0,
        }
    }

    fn admission(capabilities: u64) -> TlsPathAdmission {
        TlsPathAdmission {
            session_id: SessionId::new(1),
            path_id: PathId::new(2),
            ready: PathReady {
                max_frame_payload: 1024,
                max_control_payload: 512,
                max_session_buffering: 4096,
            },
            capabilities,
            replication_budget_bytes_per_second: 0,
            limits: ProtocolLimits::default(),
            next_frame_seq: 2,
        }
    }

    #[test]
    fn session_suspend_1_vectors_are_version_scoped() {
        let limits = ProtocolLimits::default();
        let supported = CAPABILITY_TCP_STREAM | CAPABILITY_SESSION_SUSPEND;
        let hello = Message::PathHello(PathHello {
            version: WIRE_PROFILE_V2_VERSION,
            capabilities: supported,
            path_id: PathId::new(2),
            transport_metadata: vec![],
        });
        let mut bytes = [2, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0];
        assert_eq!(hello.encode(limits).unwrap(), bytes);
        assert_eq!(
            Message::decode(FrameType::PathHello, &bytes, limits).unwrap(),
            hello
        );
        // The same bit in the retired v1 traffic-class registry must never
        // authorize a zero-Path recovery on a v2 connection.
        bytes[0] = 1;
        assert!(Message::decode(FrameType::PathHello, &bytes, limits).is_err());

        let ready = Message::PathReadyCapabilities(PathReadyCapabilities {
            limits: admission(supported).ready,
            capabilities: supported,
        });
        let bytes = [0x44, 0x00, 0x42, 0x00, 0x50, 0x00, 0x05];
        assert_eq!(ready.encode(limits).unwrap(), bytes);
        assert_eq!(
            Message::decode(FrameType::PathReadyCapabilities, &bytes, limits).unwrap(),
            ready
        );
    }

    #[tokio::test]
    async fn only_mutual_support_enables_session_suspension() {
        let limits = ProtocolLimits::default();
        let base = CAPABILITY_TCP_STREAM;
        let both = base | CAPABILITY_SESSION_SUSPEND;
        for (offer, support, expected) in [
            (base, base, base),
            (base, both, base),
            (both, base, base),
            (both, both, both),
            (base | 8, both | 8, base | 8),
            (base | 8, both, base),
            (both | 8, both | 8, both | 8),
            (both | (1 << 40), both, both),
        ] {
            let (left, right) = duplex(4096);
            let mut client = TlsRecordStream::new(left, limits);
            let mut server = TlsRecordStream::new(right, limits);
            let attach = request(offer);
            attach.send(&mut client, limits).await.unwrap();
            let received = TlsAttach::receive(&mut server, limits, None).await.unwrap();
            let negotiated = received.capabilities & support;
            assert_eq!(negotiated, expected);
            received
                .send_ready(&mut server, &admission(negotiated), 1)
                .await
                .unwrap();
            let PathAdmissionOutcome::Ready(ready) = attach
                .receive_ready(&mut client, limits, base, 2)
                .await
                .unwrap()
            else {
                panic!("optional capability caused a rejection")
            };
            assert_eq!(ready.capabilities, expected);
        }
    }

    #[tokio::test]
    async fn joins_require_usage_exactly_when_negotiated() {
        let limits = ProtocolLimits::default();
        let restricted = PathUsage {
            standby: true,
            no_copies: true,
        };
        for bit in [0, CAPABILITY_PATH_USAGE] {
            let attach = request(CAPABILITY_TCP_STREAM | bit);
            let (left, right) = duplex(4096);
            let mut client = TlsRecordStream::new(left, limits);
            let mut server = TlsRecordStream::new(right, limits);
            // Bootstrap always has empty metadata, even when offering bit 3.
            attach.send(&mut client, limits).await.unwrap();
            let (_, usage) = TlsAttach::receive_with_usage(&mut server, limits, None)
                .await
                .unwrap();
            assert_eq!(usage, PathUsage::default());
            if bit == 0 {
                assert!(
                    attach
                        .send_join_with_usage(&mut client, limits, vec![], restricted)
                        .await
                        .is_err()
                );
            } else {
                assert!(
                    attach
                        .send_join_with_usage(
                            &mut client,
                            limits,
                            vec![Message::PathClose(pathchord_core::PathClose {
                                error: pathchord_core::ErrorClass::PathFailure,
                                reason: vec![]
                            })],
                            restricted
                        )
                        .await
                        .is_err()
                );
            }
            let requested = if bit == 0 {
                PathUsage::default()
            } else {
                restricted
            };
            attach
                .send_join_with_usage(&mut client, limits, vec![], requested)
                .await
                .unwrap();
            let (_, usage) =
                TlsAttach::receive_with_usage(&mut server, limits, Some(attach.session_id))
                    .await
                    .unwrap();
            assert_eq!(usage, requested);
        }
        let attach = request(CAPABILITY_TCP_STREAM | CAPABILITY_PATH_USAGE);
        for bootstrap in [false, true] {
            let (left, right) = duplex(4096);
            let mut client = TlsRecordStream::new(left, limits);
            let mut server = TlsRecordStream::new(right, limits);
            if bootstrap {
                attach
                    .send_join_with_usage(&mut client, limits, vec![], restricted)
                    .await
                    .unwrap();
            } else {
                attach.send(&mut client, limits).await.unwrap();
            }
            assert!(
                TlsAttach::receive_with_usage(
                    &mut server,
                    limits,
                    (!bootstrap).then_some(attach.session_id)
                )
                .await
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn unsolicited_suspension_and_wrong_ticket_binding_fail_admission() {
        let limits = ProtocolLimits::default();
        let (left, right) = duplex(4096);
        let mut client = TlsRecordStream::new(left, limits);
        let mut server = TlsRecordStream::new(right, limits);
        let attach = request(CAPABILITY_TCP_STREAM);
        attach.send(&mut client, limits).await.unwrap();
        assert!(matches!(
            TlsAttach::receive(&mut server, limits, Some(SessionId::new(9))).await,
            Err(PathAdmissionError::WrongPathIdentity)
        ));
        let unsupported = admission(CAPABILITY_TCP_STREAM | CAPABILITY_SESSION_SUSPEND);
        attach
            .send_ready(&mut server, &unsupported, 1)
            .await
            .unwrap();
        assert!(matches!(
            attach
                .receive_ready(&mut client, limits, CAPABILITY_TCP_STREAM, 2)
                .await,
            Err(PathAdmissionError::InvalidCapabilities)
        ));
    }
}

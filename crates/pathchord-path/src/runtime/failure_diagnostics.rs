//! Bounded failure labels. Peer reasons, local I/O messages and nested errors
//! can contain private data and must never be formatted into diagnostic logs.

use super::{DiagnosticLevel, ErrorClass, PathId, SessionActor, SessionRuntimeError, StreamId};
use super::{Instant, ProtocolLimits, SessionControl, SessionControlEntry, queued_ack};
use crate::TlsRecordStreamError;
use std::io::ErrorKind;

// Peel off transport wrappers without logging peer-controlled error text.
fn tls_error_label(io: &std::io::Error) -> Option<(&'static str, bool)> {
    use rustls::{AlertDescription, Error, InvalidMessage};
    let inner = io.get_ref()?;
    // A carrier wrapping an outer TLS failure exposes its source. Preserve
    // the distinction from TLS errors reported directly by the Path.
    let (error, nested) = match inner.downcast_ref::<Error>() {
        Some(error) => (error, false),
        None => (inner.source()?.downcast_ref::<Error>()?, true),
    };
    let label = match error {
        Error::DecryptError => "decrypt_error",
        Error::EncryptError => "encrypt_error",
        Error::AlertReceived(AlertDescription::BadRecordMac) => "peer_bad_record_mac",
        Error::AlertReceived(AlertDescription::DecodeError) => "peer_decode_error",
        Error::AlertReceived(_) => "peer_alert",
        Error::InvalidMessage(InvalidMessage::InvalidContentType) => "invalid_content_type",
        Error::InvalidMessage(InvalidMessage::UnknownProtocolVersion) => "unknown_protocol_version",
        Error::InvalidMessage(_) => "invalid_message",
        Error::PeerMisbehaved(_) => "peer_misbehaved",
        Error::PeerSentOversizedRecord => "oversized_record",
        _ => "other_tls_error",
    };
    Some((label, nested))
}

impl SessionRuntimeError {
    fn tls_cause(&self) -> Option<(&'static str, bool)> {
        match self {
            Self::Io(io) | Self::Tls(TlsRecordStreamError::Io(io)) => tls_error_label(io),
            Self::PathWrite { source, .. } => source.tls_cause(),
            _ => None,
        }
    }

    fn diagnostic_cause(&self) -> (&'static str, Option<ErrorKind>) {
        let label = match self {
            Self::Io(err) => return ("io", Some(err.kind())),
            Self::Tls(TlsRecordStreamError::Io(err)) => return ("tls_io", Some(err.kind())),
            Self::Tls(TlsRecordStreamError::Frame(_)) => "tls_frame",
            Self::Tls(TlsRecordStreamError::InvalidFrameLength(_)) => "tls_frame_length",
            Self::Frame(_) => "frame",
            Self::Message(_) => "message",
            Self::Reliability(_) => "reliability",
            Self::FrameSequenceExhausted => "frame_sequence_exhausted",
            Self::WrongPathIdentity => "wrong_path_identity",
            Self::UnexpectedFrame(_) => "unexpected_frame",
            Self::PathWriteTimeout { .. } => "path_write_timeout",
            Self::PathClosed => "path_closed",
            Self::PathWrite { source, .. } => return source.diagnostic_cause(),
            Self::UnacknowledgedData { .. } => "unacknowledged_data",
            Self::InvalidRuntimeLimit => "invalid_runtime_limit",
            Self::SessionTrustFailure => "session_trust_failure",
            Self::WireBudgetExhausted => "wire_budget_exhausted",
            Self::EgressHardFailure => "egress_hard_failure",
            Self::RequestIdRandom => "request_id_random",
            Self::Task(_) => "task",
            Self::Multipath(_) => "multipath",
            Self::WrongSession => "wrong_session",
            Self::Udp(_) => "udp",
            Self::ShutdownTimeout => "shutdown_timeout",
        };
        (label, None)
    }
}

fn reset_reason(reason: &[u8]) -> &'static str {
    match reason {
        b"no eligible Path remains for this Stream" => "no_eligible_path",
        b"retransmission retry limit exceeded" => "retransmission_limit",
        b"Stream acknowledgment progress timeout" => "stream_ack_timeout",
        b"peer reset Stream" => "reset_flag",
        b"unknown Stream" => "unknown_stream",
        b"data exceeds the final Stream offset" => "data_past_fin",
        b"Stream receive buffer is full" => "stream_receive_buffer_full",
        b"peer exceeded advertised receive window" => "receive_window_exceeded",
        b"Session receive buffer is full" => "session_receive_buffer_full",
        b"Stream target writer is stalled" => "writer_stalled",
        b"peer decreased an absolute receive window" => "receive_window_decreased",
        b"invalid FIN flags" => "invalid_fin_flags",
        b"invalid final Stream offset" => "invalid_fin_offset",
        b"Stream target writer is unavailable" => "writer_unavailable",
        _ => "unspecified",
    }
}

#[derive(Clone, Copy)]
pub(super) enum ResetOrigin {
    Local,
    Peer,
    Io {
        operation: &'static str,
        kind: ErrorKind,
    },
}

// Preserve the sequence of one covering ACK for diagnosis. Adjacent
// partial ACKs may also cover the chunk without a single matching control.
fn acknowledges(
    control: &SessionControl,
    limits: ProtocolLimits,
    id: StreamId,
    start: u64,
    end: u64,
) -> bool {
    queued_ack::decode(control, limits).is_some_and(|ack| {
        ack.stream_id == id && ack.ranges.iter().any(|r| r.start <= start && r.end >= end)
    })
}

impl SessionActor {
    pub(super) fn log_exhausted_range(
        &self,
        id: StreamId,
        offset: u64,
        timeout_ms: u64,
        now: Instant,
    ) {
        let Some(diag) = &self.diagnostics else {
            return;
        };
        let Some(stream) = self.streams.get(&id) else {
            return;
        };
        let Some(chunk) = stream.retained.get(&offset) else {
            return;
        };
        diag.history.log(DiagnosticLevel::Warn, "retransmission_exhausted", || {
            let end = offset + chunk.data.len() as u64 - 1;
            let queued_ack = self.queued_session_controls.iter().find_map(|(seq,(_,entry))| {
                let SessionControlEntry::Control(c) = entry else { return None };
                acknowledges(c,self.receive_limits,id,offset,end).then_some(*seq)
            });
            serde_json::json!({
                "session_id":self.session_id.to_string(),"stream_id":id.to_string(),
                "path_id":chunk.last_path.to_string(),"offset":offset,"end_inclusive":end,
                "attempts":chunk.attempts,"timeout_ms":timeout_ms,
                "elapsed_ms":now.saturating_duration_since(stream.ack_progress_at).as_millis() as u64,
                "last_attempt_elapsed_ms":now.saturating_duration_since(chunk.last_sent_at).as_millis() as u64,
                "ack_prefix":stream.ack_prefix(),
                "next_control":self.next_session_control,"queued_controls":self.queued_session_controls.len(),
                "queued_covering_ack":queued_ack,
            })
        });
    }

    pub(super) fn log_path_error(
        &self,
        path_id: PathId,
        operation: &'static str,
        error: &SessionRuntimeError,
    ) {
        if let Some(diag) = &self.diagnostics {
            diag.history.log(DiagnosticLevel::Warn, "path_error", || {
                let (cause, kind) = error.diagnostic_cause();
                let tls = error.tls_cause();
                serde_json::json!({
                    "egress_id":diag.egress_id, "session_id":self.session_id.to_string(),
                    "path_id":path_id.to_string(), "operation":operation, "reason":cause,
                    "io_kind":kind.map(|k| format!("{k:?}")), "cause":tls.map(|(label,_)| label), "nested_tls":tls.map(|(_,nested)| nested),
                })
            });
        }
    }

    pub(super) fn log_stream_reset(
        &self,
        id: StreamId,
        origin: ResetOrigin,
        error: ErrorClass,
        reason: Option<&[u8]>,
    ) {
        let Some(diag) = &self.diagnostics else {
            return;
        };
        let Some(snapshot) = self
            .stream_observations
            .get(&id)
            .filter(|s| s.closed_at_ms.is_none())
        else {
            return;
        };
        diag.history.log(DiagnosticLevel::Warn, "stream_reset", || {
            let active = self.streams.get(&id);
            let (label, operation, io_kind) = match origin {
                ResetOrigin::Io { operation, kind } => ("local_io", Some(operation), Some(format!("{kind:?}"))),
                _ => (reason.map_or("flow_cancelled", reset_reason), None, None),
            };
            serde_json::json!({
                "egress_id":diag.egress_id, "session_id":self.session_id.to_string(), "stream_id":id.to_string(),
                "origin":if matches!(origin, ResetOrigin::Peer) {"peer"} else {"local"},
                "error_class":error.to_string(), "reason":label, "operation":operation, "io_kind":io_kind,
                "bytes_sent":snapshot.bytes_sent, "bytes_received":snapshot.bytes_received,
                "bytes_acked":snapshot.bytes_acked, "retransmissions":snapshot.retransmissions,
                "reorder_buffer_bytes":active.map(|s| s.receive.buffered_bytes()),
                "retained_chunks":active.map(|s| s.retained.len()),
                "ready_paths":self.multipath.ready_path_count(),
            })
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::{FrameType, Message};
    use super::*;
    #[test]
    fn queued_ack_must_cover_the_entire_chunk_on_the_same_stream() {
        let id = StreamId::new(1).unwrap();
        let limits = ProtocolLimits::default();
        let ack = Message::StreamAck(super::super::StreamAck {
            stream_id: id,
            ranges: vec![super::super::AckRange { start: 7, end: 18 }],
        });
        let mut control = SessionControl {
            sequence: 3,
            depends_on: None,
            frame_type: FrameType::StreamAck,
            eligible_paths: vec![],
            payload: ack.encode(limits).unwrap(),
        };
        assert!(acknowledges(&control, limits, id, 7, 18));
        assert!(!acknowledges(&control, limits, id, 7, 19));
        assert!(!acknowledges(
            &control,
            limits,
            StreamId::new(2).unwrap(),
            7,
            18
        ));
        control.payload.clear();
        assert!(!acknowledges(&control, limits, id, 7, 18));
    }
    #[test]
    fn reset_labels_never_include_peer_text() {
        assert_eq!(
            reset_reason(b"Stream acknowledgment progress timeout"),
            "stream_ack_timeout"
        );
        assert_eq!(
            reset_reason(b"retransmission retry limit exceeded"),
            "retransmission_limit"
        );
        assert_eq!(
            reset_reason(b"Stream target writer is stalled"),
            "writer_stalled"
        );
        assert_eq!(
            reset_reason(b"Stream target writer is stalled: private host"),
            "unspecified"
        );
        assert_eq!(reset_reason(&[0xff, 0x00]), "unspecified");
    }

    #[test]
    fn tls_causes_keep_local_decrypt_and_remote_alert_distinct() {
        for (error, label) in [
            (rustls::Error::DecryptError, "decrypt_error"),
            (
                rustls::Error::AlertReceived(rustls::AlertDescription::BadRecordMac),
                "peer_bad_record_mac",
            ),
            (rustls::Error::General("private".into()), "other_tls_error"),
        ] {
            let io = std::io::Error::new(ErrorKind::InvalidData, error);
            assert_eq!(tls_error_label(&io), Some((label, false)));
        }
        #[derive(Debug, thiserror::Error)]
        #[error("carrier")]
        struct Carrier(#[source] rustls::Error);
        let wrapped = std::io::Error::other(Carrier(rustls::Error::DecryptError));
        assert_eq!(tls_error_label(&wrapped), Some(("decrypt_error", true)));
        assert_eq!(tls_error_label(&std::io::Error::other("private")), None);
    }

    #[test]
    fn protocol_failure_distinguishes_tls_reset_without_logging_private_io_details() {
        let io = std::io::Error::new(ErrorKind::ConnectionReset, "private target");
        let error = SessionRuntimeError::Tls(TlsRecordStreamError::Io(io));
        assert_eq!(
            error.diagnostic_cause(),
            ("tls_io", Some(ErrorKind::ConnectionReset))
        );
        assert_eq!(
            SessionRuntimeError::Task("private".into()).diagnostic_cause(),
            ("task", None)
        );
    }
}

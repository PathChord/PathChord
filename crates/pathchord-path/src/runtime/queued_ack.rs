//! Advisory ACK coverage for the current retransmission pass only.
//! Ordered Session control processing still owns validation, retention and credit.

use super::{
    AckRange, FrameType, MAX_SESSION_CONTROL_MESSAGES, Message, ProtocolLimits, SessionActor,
    SessionControl, SessionControlEntry, StreamAck, StreamId,
};
use std::collections::BTreeMap;

pub(super) fn decode(control: &SessionControl, limits: ProtocolLimits) -> Option<StreamAck> {
    if control.frame_type != FrameType::StreamAck || !control.eligible_paths.is_empty() {
        return None;
    }
    match Message::decode(control.frame_type, &control.payload, limits) {
        Ok(Message::StreamAck(ack)) => Some(ack),
        _ => None,
    }
}

/// Both emission history and the hint index have coalesced, inclusive intervals.
pub(super) fn covers(ranges: &[AckRange], start: u64, end_inclusive: u64) -> bool {
    let index = ranges.partition_point(|r| r.end < start);
    start <= end_inclusive
        && ranges
            .get(index)
            .is_some_and(|r| r.start <= start && r.end >= end_inclusive)
}

impl SessionActor {
    pub(super) fn queued_ack_ranges(&self) -> BTreeMap<StreamId, Vec<AckRange>> {
        let mut by_stream = BTreeMap::<StreamId, Vec<AckRange>>::new();
        // Bound speculative work even if every control carries the maximum
        // wire range count. Missing a hint merely allows a normal retry.
        let mut remaining = MAX_SESSION_CONTROL_MESSAGES;
        for (_, entry) in self.queued_session_controls.values() {
            let SessionControlEntry::Control(control) = entry else {
                continue;
            };
            let Some(ack) = decode(control, self.receive_limits) else {
                continue;
            };
            let Some(left) = remaining.checked_sub(ack.ranges.len()) else {
                break;
            };
            remaining = left;
            let Some(stream) = self.streams.get(&ack.stream_id) else {
                continue;
            };
            // The Path writer publishes emission only after a full record.
            // Never delay that writer for a speculative hint.
            let Ok(emitted) = stream.emitted.try_lock() else {
                continue;
            };
            if ack.ranges.iter().any(|r| !covers(&emitted, r.start, r.end)) {
                continue;
            }
            drop(emitted);
            by_stream
                .entry(ack.stream_id)
                .or_default()
                .extend(ack.ranges);
        }
        for ranges in by_stream.values_mut() {
            ranges.sort_unstable_by_key(|r| r.start);
            ranges.dedup_by(|next, prior| {
                if next.start > prior.end.saturating_add(1) {
                    return false;
                }
                prior.end = prior.end.max(next.end);
                true
            });
        }
        by_stream
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{FlowReplicationBudget, tests::v2_actor_and_carrier};

    #[tokio::test]
    async fn hints_cover_only_emitted_bytes_and_never_advance_the_applied_prefix() {
        let (mut actor, _peer, admission, _) = v2_actor_and_carrier();
        let id = StreamId::new(1).unwrap();
        let (io, _app) = tokio::io::duplex(64);
        actor
            .spawn_active_stream(
                id,
                Box::new(io),
                None,
                None,
                FlowReplicationBudget::unlimited(0),
            )
            .unwrap();
        let range = |start, end| AckRange { start, end };
        actor.streams[&id]
            .emitted
            .lock()
            .unwrap()
            .push(range(0, 31));
        let before = actor.next_session_control;
        for (seq, ranges) in [
            (1, vec![range(10, 15)]),
            (2, vec![range(0, 5), range(17, 19)]),
            (3, vec![range(5, 9)]),
            // One future range invalidates the entire advisory control.
            (4, vec![range(16, 16), range(31, 32)]),
        ] {
            let ack = Message::StreamAck(StreamAck {
                stream_id: id,
                ranges,
            });
            let control = SessionControl {
                sequence: before + seq,
                depends_on: None,
                eligible_paths: vec![],
                frame_type: FrameType::StreamAck,
                payload: ack.encode(actor.receive_limits).unwrap(),
            };
            actor
                .handle_session_control(admission.path_id, control)
                .await
                .unwrap();
        }
        let hints = actor.queued_ack_ranges();
        assert_eq!(hints[&id], [range(0, 15), range(17, 19)]);
        assert!(covers(&hints[&id], 0, 15));
        assert!(!covers(&hints[&id], 15, 17));
        assert_eq!(actor.next_session_control, before);
        assert_eq!(actor.queued_session_controls.len(), 4);
        assert!(actor.streams[&id].acknowledged.is_empty());
        assert_eq!(actor.streams[&id].remote_receive_limit, 0);
        actor.cleanup().await;
    }
}

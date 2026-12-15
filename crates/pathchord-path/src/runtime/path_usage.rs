//! Each request and ACK belongs to the authenticated carrier itself. A lost
//! ACK can be retried without ever widening the scope of a different Path.
use super::*;

const MAX_PROMOTION_SENDS: u8 = 3;

pub(super) struct Promotion {
    reply: oneshot::Sender<Result<(), SessionRuntimeError>>,
    sent: u8,
    next: Instant,
}

impl IngressSessionHandle {
    /// Promote one confirmed reserve. The caller stays ineligible until the
    /// matching acknowledgement arrives. Cancelling the wait retires the Path.
    pub async fn promote_path(&self, path_id: PathId) -> Result<(), SessionRuntimeError> {
        let (reply, result) = oneshot::channel();
        self.commands
            .send(IngressCommand::Promote { path_id, reply })
            .await
            .map_err(|_| SessionRuntimeError::PathClosed)?;
        result.await.map_err(|_| SessionRuntimeError::PathClosed)?
    }
}

impl SessionActor {
    pub(super) fn reserve_only(&self) -> bool {
        self.capabilities & CAPABILITY_PATH_USAGE != 0
            && !self.path_io.is_empty()
            && self.path_io.keys().all(|id| self.multipath.is_standby(*id))
    }

    pub(super) fn business_paused(&self) -> bool {
        self.suspension.active() || self.reserve_only()
    }

    pub(super) fn reserve_allows(&self, path: PathId, frame: FrameType) -> bool {
        !self.multipath.is_standby(path)
            || matches!(
                frame,
                FrameType::PathPromote
                    | FrameType::PathPromoteAck
                    | FrameType::Heartbeat
                    | FrameType::ControlAck
                    | FrameType::StatusReport
                    | FrameType::TicketRefill
                    | FrameType::PathClose
                    | FrameType::PathDrain
            )
    }

    fn promotion_allowed(&self, id: PathId) -> bool {
        self.capabilities & CAPABILITY_PATH_USAGE != 0
            && !self.is_closing()
            && !self.closing_paths.contains_key(&id)
            && self.multipath.can_promote(id)
    }

    pub(super) async fn request_promotion(
        &mut self,
        id: PathId,
        reply: oneshot::Sender<Result<(), SessionRuntimeError>>,
    ) -> Result<(), SessionRuntimeError> {
        if !matches!(self.role, ActorRole::Ingress)
            || !self.promotion_allowed(id)
            || reply.is_closed()
        {
            let _ = reply.send(Err(SessionRuntimeError::PathClosed));
            return Ok(());
        }
        if !self.multipath.is_standby(id) {
            let _ = reply.send(Ok(()));
            return Ok(());
        }
        let Some(health) = self.path_health.get_mut(&id) else {
            return Ok(());
        };
        if health.promotion.is_some() {
            let _ = reply.send(Err(SessionRuntimeError::InvalidRuntimeLimit));
            return Ok(());
        }
        health.promotion = Some(Promotion {
            reply,
            sent: 1,
            next: Instant::now() + HEARTBEAT_INTERVAL,
        });
        self.send_raw_message_on_priority(id, Message::PathPromote, WirePriority::RequiredControl)
            .await
    }

    pub(super) fn process_promotion_timer(
        &mut self,
        now: Instant,
        outgoing: &mut Vec<(PathId, Message)>,
        failed: &mut Vec<(PathId, PathTerminationReason, Option<u64>)>,
    ) {
        for (&id, health) in &mut self.path_health {
            let Some(pending) = health.promotion.as_mut() else {
                continue;
            };
            if pending.reply.is_closed()
                || (pending.next <= now && pending.sent >= MAX_PROMOTION_SENDS)
            {
                failed.push((id, PathTerminationReason::HeartbeatTimeout, None));
            } else if pending.next <= now {
                pending.sent += 1;
                pending.next = now + HEARTBEAT_INTERVAL;
                outgoing.push((id, Message::PathPromote));
            }
        }
    }

    pub(super) async fn receive_promotion(
        &mut self,
        id: PathId,
        kind: FrameType,
    ) -> Result<bool, SessionRuntimeError> {
        let bad = || SessionRuntimeError::UnexpectedFrame(kind);
        if !self.promotion_allowed(id) {
            return Err(bad());
        }
        let mut completion = None;
        match (&self.role, kind) {
            (ActorRole::Egress { .. }, FrameType::PathPromote) => {
                // FIFO ordering is part of the protocol. A full writer must
                // leave the reserve restricted until the peer retries.
                self.send_raw_message_on_priority(
                    id,
                    Message::PathPromoteAck,
                    WirePriority::RequiredControl,
                )
                .await?;
            }
            (ActorRole::Ingress, FrameType::PathPromoteAck) => {
                if !self.multipath.is_standby(id) {
                    return Ok(false);
                }
                let pending = self
                    .path_health
                    .get_mut(&id)
                    .and_then(|h| h.promotion.take())
                    .ok_or_else(bad)?;
                if pending.reply.is_closed()
                    || (pending.sent >= MAX_PROMOTION_SENDS && pending.next <= Instant::now())
                {
                    return Err(bad());
                }
                completion = Some(pending.reply);
            }
            _ => return Err(bad()),
        }
        if self.multipath.is_standby(id) {
            self.multipath.promote(id)?;
            self.paths_changed = true;
            self.extend_unrestricted_paths(id);
            self.writer_backpressured = false;
        }
        if let Some(reply) = completion {
            self.publish_snapshot(false);
            let _ = reply.send(Ok(()));
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CompleteFrameTransport;
    use tokio::io::DuplexStream;

    async fn ingress_reserve() -> (SessionActor, TestPath<DuplexStream>, TestPath<DuplexStream>) {
        let (primary, mut original) = super::super::tests::admitted_pair_for(1).await;
        original.admission.capabilities |= CAPABILITY_PATH_USAGE;
        let mut actor = super::super::tests::writer_test_actor(original);
        let (standby, secondary) = super::super::tests::admitted_pair_for(2).await;
        let mut path = secondary.into_path();
        path.capabilities |= CAPABILITY_PATH_USAGE;
        path.usage = PathUsage {
            standby: true,
            no_copies: true,
        };
        actor.add_erased_path(path, Default::default()).unwrap();
        (actor, primary, standby)
    }

    #[tokio::test(start_paused = true)]
    async fn reserve_uses_a_slower_cadence_without_changing_failure_deadlines() {
        let (mut actor, _first, _second) = ingress_reserve().await;
        let active = PathId::new(1);
        let standby = PathId::new(2);
        tokio::time::advance(HEARTBEAT_INTERVAL).await;
        assert!(!actor.handle_path_health().await.unwrap());
        assert_eq!(actor.path_health[&active].sent_controls, 1);
        assert_eq!(actor.path_health[&standby].sent_controls, 0);
        tokio::time::advance(STANDBY_HEARTBEAT_INTERVAL - HEARTBEAT_INTERVAL).await;
        assert!(!actor.handle_path_health().await.unwrap());
        assert_eq!(actor.path_health[&standby].sent_controls, 1);
        tokio::time::advance(PATH_FAILED_AFTER - STANDBY_HEARTBEAT_INTERVAL).await;
        assert!(actor.handle_path_health().await.unwrap());
    }

    fn inbound(actor: &SessionActor, id: PathId, kind: FrameType, seq: u64) -> PathFrame {
        PathFrame::new(
            kind,
            FrameFlags::empty(),
            actor.session_id,
            id,
            seq,
            vec![],
            actor.limits,
        )
        .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn unsolicited_wrong_direction_cross_path_and_pipelined_business_are_rejected() {
        let (mut actor, _first, _second) = ingress_reserve().await;
        let id = PathId::new(2);
        for kind in [
            FrameType::PathPromoteAck,
            FrameType::PathPromote,
            FrameType::SessionControl,
            FrameType::StreamData,
            FrameType::UdpDatagram,
        ] {
            let frame = inbound(&actor, id, kind, 2);
            assert!(actor.handle_frame(id, frame).await.is_err());
            assert!(actor.multipath.is_standby(id));
        }
        let frame = inbound(&actor, PathId::new(1), FrameType::PathPromoteAck, 3);
        assert!(actor.handle_frame(id, frame).await.is_err());
        assert_eq!(actor.current_snapshot(false).usable_paths, 1);
        assert_eq!(actor.current_snapshot(false).standby_path_ids, [id]);
        actor.cleanup().await;
    }

    #[tokio::test(start_paused = true)]
    async fn lost_ack_retries_on_the_reserve_then_duplicate_ack_is_harmless() {
        let (mut actor, _first, mut reserve) = ingress_reserve().await;
        let id = PathId::new(2);
        let (reply, mut done) = oneshot::channel();
        actor.request_promotion(id, reply).await.unwrap();
        let first = reserve.records.receive_frame().await.unwrap().unwrap();
        assert_eq!(first.header().frame_type(), FrameType::PathPromote);
        tokio::time::advance(HEARTBEAT_INTERVAL).await;
        actor.handle_path_health().await.unwrap();
        let retry = reserve.records.receive_frame().await.unwrap().unwrap();
        assert_eq!(retry.header().frame_type(), FrameType::PathPromote);
        assert!(retry.header().frame_seq() > first.header().frame_seq());
        assert!(done.try_recv().is_err());
        assert!(actor.multipath.is_standby(id));
        for seq in 2..4 {
            let ack = inbound(&actor, id, FrameType::PathPromoteAck, seq);
            actor.handle_frame(id, ack).await.unwrap();
        }
        done.await.unwrap().unwrap();
        assert!(!actor.multipath.is_standby(id));
        assert!(!actor.multipath.copy_allowed(id));
        actor.cleanup().await;
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_and_expired_promotions_cannot_reactivate_a_retired_path() {
        for cancel in [false, true] {
            let (mut actor, _first, _reserve) = ingress_reserve().await;
            let id = PathId::new(2);
            let (reply, mut done) = oneshot::channel();
            actor.request_promotion(id, reply).await.unwrap();
            if cancel {
                done.close();
            }
            for _ in 0..MAX_PROMOTION_SENDS {
                tokio::time::advance(HEARTBEAT_INTERVAL).await;
                assert!(!actor.handle_path_health().await.unwrap());
            }
            assert!(done.await.is_err());
            assert!(!actor.path_io.contains_key(&id));
            let ack = inbound(&actor, id, FrameType::PathPromoteAck, 9);
            assert!(actor.handle_frame(id, ack).await.is_err());
            assert_eq!(actor.multipath.ready_path_ids(), [PathId::new(1)]);
            actor.cleanup().await;
        }
    }
}

//! UDP Association lifecycle and datagram handling within the Session actor.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

use pathchord_core::{
    CAPABILITY_UDP_SESSION, ErrorClass, MAX_VARINT, Message, PathId, SessionControlFlow,
    TargetEndpoint, TrafficClassConfig, UdpClose, UdpDatagram, UdpOpen, UdpOpenErr,
};
use tokio::sync::{Notify, OwnedSemaphorePermit, mpsc, oneshot};
use tokio::time::Instant;

use super::path_io::UdpWrite;
use super::{
    ActorRole, FlowReplicationBudget, MAX_SESSION_STREAMS, OpenUdpError,
    STREAM_COMMAND_QUEUE_CAPACITY, SessionActor, SessionRuntimeError, target_flags,
};
use crate::traffic_queue::FlowKey;
use crate::udp::{UdpTargetEvent, UdpTargetOutcome, UdpTargetWorker, udp_datagram_fits};
use crate::{DemandKey, MultipathConfig, UdpAssociationRuntime, WirePriority};

struct PendingIngressUdp {
    traffic_class: Option<TrafficClassConfig>,
    demand_key: Option<DemandKey>,
    replication_budget: FlowReplicationBudget,
    datagrams: mpsc::Sender<Vec<u8>>,
    eligible_paths: Option<BTreeMap<PathId, u32>>,
    reply: oneshot::Sender<Result<u64, OpenUdpError>>,
}

struct IngressUdpAssociation {
    traffic_class: Option<TrafficClassConfig>,
    next_sequence: u64,
    datagrams: mpsc::Sender<Vec<u8>>,
    eligible_paths: Option<BTreeMap<PathId, u32>>,
    demand_key: Option<DemandKey>,
    replication_budget: FlowReplicationBudget,
}

struct PendingUdpSend {
    datagram: UdpDatagram,
    reply: Option<oneshot::Sender<Result<(), OpenUdpError>>>,
    _permit: OwnedSemaphorePermit,
}

pub(super) struct UdpAssociations {
    outbound: HashMap<u64, VecDeque<PendingUdpSend>>,
    closing: HashMap<u64, Vec<oneshot::Sender<Result<(), OpenUdpError>>>>,
    in_flight: HashMap<u64, Arc<()>>,
    drained: Arc<Notify>,
    opening: HashMap<u64, PendingIngressUdp>,
    active: HashMap<u64, IngressUdpAssociation>,
    workers: HashMap<u64, UdpTargetWorker>,
    visible_workers: usize,
    retired: BTreeSet<u64>,
    next_id: u64,
}

impl UdpAssociations {
    pub(super) fn new() -> Self {
        Self {
            outbound: HashMap::new(),
            closing: HashMap::new(),
            in_flight: HashMap::new(),
            drained: Arc::default(),
            opening: HashMap::new(),
            active: HashMap::new(),
            workers: HashMap::new(),
            visible_workers: 0,
            retired: BTreeSet::new(),
            next_id: 1,
        }
    }

    pub(super) fn reap_abandoned(&mut self) {
        // The receiver is owned by the open future and then by its handle.
        // This also observes cancellation when Drop cannot enqueue CloseUdp.
        for (id, pending) in &self.opening {
            if pending.datagrams.is_closed() {
                self.closing.entry(*id).or_default();
            }
        }
        for (id, active) in &self.active {
            if active.datagrams.is_closed() {
                self.closing.entry(*id).or_default();
            }
        }

        let now = Instant::now();
        let expired: Vec<_> = self
            .workers
            .iter()
            .filter_map(|(id, worker)| {
                worker
                    .drain_deadline
                    .is_some_and(|deadline| now >= deadline)
                    .then_some(*id)
            })
            .collect();
        for id in expired {
            self.clear(id)
        }
    }

    pub(super) fn retire_drained(&mut self) {
        let drained: Vec<_> = self
            .retired
            .iter()
            .copied()
            .filter(|id| self.is_drained(*id))
            .collect();
        for id in drained {
            self.clear(id)
        }
    }

    fn clear(&mut self, association_id: u64) {
        self.opening.remove(&association_id);
        if let Some(waiters) = self.closing.remove(&association_id) {
            for waiter in waiters {
                let _ = waiter.send(Ok(()));
            }
        }
        self.active.remove(&association_id);
        if self
            .workers
            .remove(&association_id)
            .is_some_and(|worker| worker.visible_port.is_some())
        {
            self.visible_workers -= 1;
        }
        self.in_flight.remove(&association_id);
        self.retired.remove(&association_id);
        self.outbound.remove(&association_id);
    }

    fn is_drained(&self, id: u64) -> bool {
        // The table retains one reference. Each Path writer drops its reference
        // and wakes the Session actor when it releases the datagram.
        self.outbound.get(&id).is_none_or(VecDeque::is_empty)
            && self
                .in_flight
                .get(&id)
                .is_none_or(|writes| Arc::strong_count(writes) == 1)
    }

    fn drained_closes(&self) -> Vec<u64> {
        self.closing
            .keys()
            .copied()
            .filter(|id| self.is_drained(*id))
            .collect()
    }

    pub(super) fn has_pending_drains(&self) -> bool {
        !self.closing.is_empty() || !self.retired.is_empty()
    }

    pub(super) fn drain_notification(&self) -> tokio::sync::futures::Notified<'_> {
        self.drained.notified()
    }

    pub(super) fn request_close(
        &mut self,
        association_id: u64,
        reply: oneshot::Sender<Result<(), OpenUdpError>>,
    ) {
        if self.active.contains_key(&association_id) {
            self.closing.entry(association_id).or_default().push(reply);
        } else {
            let _ = reply.send(Ok(()));
        }
    }

    pub(super) fn cancel_unroutable(&mut self, id: u64) {
        if let Some(pending) = self.opening.remove(&id) {
            let _ = pending.reply.send(Err(OpenUdpError::Rejected {
                error: ErrorClass::PathFailure,
                reason: b"no eligible Path remains".to_vec(),
            }));
        }
        if let Some(waiters) = self.closing.remove(&id) {
            for waiter in waiters {
                let _ = waiter.send(Err(OpenUdpError::SessionClosed));
            }
        }
        self.clear(id);
    }

    pub(super) fn collect_unroutable(
        &self,
        unavailable: impl Fn(&BTreeMap<PathId, u32>) -> bool,
        flows: &mut BTreeSet<SessionControlFlow>,
    ) {
        for (id, pending) in &self.opening {
            if pending.eligible_paths.as_ref().is_some_and(&unavailable) {
                flows.insert(SessionControlFlow::Udp(*id));
            }
        }
        for (id, association) in &self.active {
            if association
                .eligible_paths
                .as_ref()
                .is_some_and(&unavailable)
            {
                flows.insert(SessionControlFlow::Udp(*id));
            }
        }
    }

    pub(super) fn append_ready(
        &self,
        ready: &mut Vec<(FlowKey, Option<TrafficClassConfig>, usize)>,
    ) {
        for (id, queue) in &self.outbound {
            if let Some(front) = queue.front() {
                ready.push((
                    FlowKey::Udp(*id),
                    self.active
                        .get(id)
                        .and_then(|association| association.traffic_class.clone()),
                    front.datagram.payload.len(),
                ));
            }
        }
    }

    pub(super) fn active_count(&self, role: &ActorRole) -> usize {
        match role {
            ActorRole::Ingress => self.active.len(),
            ActorRole::Egress { .. } => self.visible_workers,
        }
    }

    pub(super) fn has_work(&self) -> bool {
        !self.active.is_empty() || !self.opening.is_empty() || !self.workers.is_empty()
    }

    pub(super) fn discard_datagrams(&mut self) -> u64 {
        let mut dropped = 0;
        for (_, queue) in self.outbound.drain() {
            for item in queue {
                dropped += 1;
                if let Some(reply) = item.reply {
                    let _ = reply.send(Ok(()));
                }
            }
        }
        dropped
    }

    pub(super) fn fail_pending_writes(&mut self) {
        self.outbound.clear();
        for (_, waiters) in self.closing.drain() {
            for waiter in waiters {
                let _ = waiter.send(Err(OpenUdpError::SessionClosed));
            }
        }
    }

    pub(super) fn shutdown_associations(&mut self) {
        for (_, pending) in self.opening.drain() {
            let _ = pending.reply.send(Err(OpenUdpError::SessionClosed));
        }
        self.active.clear();
        self.workers.clear();
        self.visible_workers = 0;
        self.in_flight.clear();
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.opening.is_empty()
            && self.active.is_empty()
            && self.workers.is_empty()
            && self.visible_workers == 0
            && self.outbound.is_empty()
            && self.closing.is_empty()
            && self.retired.is_empty()
            && self.in_flight.is_empty()
    }
}

impl SessionActor {
    pub(super) async fn open_udp(
        &mut self,
        target: TargetEndpoint,
        datagrams: mpsc::Sender<Vec<u8>>,
        multipath_config: Option<MultipathConfig>,
        reply: oneshot::Sender<Result<u64, OpenUdpError>>,
    ) -> Result<(), SessionRuntimeError> {
        if self.capabilities & CAPABILITY_UDP_SESSION == 0 {
            let _ = reply.send(Err(OpenUdpError::Rejected {
                error: ErrorClass::EgressFailure,
                reason: b"UDP capability was not negotiated".to_vec(),
            }));
            return Ok(());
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
            return Ok(());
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
            return Ok(());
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
                return Ok(());
            }
        };
        if !matches!(self.role, ActorRole::Ingress)
            || self.udp.opening.len() + self.udp.active.len() >= MAX_SESSION_STREAMS
        {
            let _ = reply.send(Err(OpenUdpError::ResourceLimit));
            return Ok(());
        }
        let association_id = self.udp.next_id;
        if association_id > MAX_VARINT {
            let _ = reply.send(Err(OpenUdpError::ResourceLimit));
            return Ok(());
        }
        self.udp.next_id = association_id
            .checked_add(1)
            .ok_or(SessionRuntimeError::FrameSequenceExhausted)?;
        let target_flags = target_flags(&target);
        if target_flags == 0 {
            let _ = reply.send(Err(OpenUdpError::ResourceLimit));
            return Ok(());
        }
        let request = UdpOpen {
            association_id,
            target_flags,
            target,
        };
        if let Err(error) = self
            .send_session_control(Message::UdpOpen(request), None)
            .await
        {
            if matches!(error, SessionRuntimeError::Message(_)) {
                let _ = reply.send(Err(OpenUdpError::Rejected {
                    error: ErrorClass::LocalPolicy,
                    reason: error.to_string().into_bytes(),
                }));
                return Ok(());
            }
            return Err(error);
        }
        self.udp.opening.insert(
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
        Ok(())
    }

    pub(super) fn send_ingress_datagram(
        &mut self,
        association_id: u64,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<(), OpenUdpError>>,
    ) -> Result<(), SessionRuntimeError> {
        let Some(association) = self
            .udp
            .active
            .get_mut(&association_id)
            .filter(|_| !self.udp.closing.contains_key(&association_id))
        else {
            let _ = reply.send(Err(OpenUdpError::SessionClosed));
            return Ok(());
        };
        let datagram_seq = association.next_sequence;
        if !udp_datagram_fits(
            association_id,
            datagram_seq,
            payload.len(),
            self.udp_limits.max_frame_payload(),
        ) {
            let _ = reply.send(Err(OpenUdpError::ResourceLimit));
            return Ok(());
        }
        association.next_sequence = datagram_seq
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
        Ok(())
    }

    pub(super) async fn handle_udp_message(
        &mut self,
        message: Message,
    ) -> Result<(), SessionRuntimeError> {
        if matches!(self.role, ActorRole::Egress { .. }) {
            return self.handle_egress_udp(message).await;
        }

        match message {
            Message::UdpOpenOk(response) => {
                if let Some(pending) = self.udp.opening.remove(&response.association_id) {
                    self.udp.active.insert(
                        response.association_id,
                        IngressUdpAssociation {
                            next_sequence: 0,
                            traffic_class: pending.traffic_class,
                            datagrams: pending.datagrams,
                            eligible_paths: pending.eligible_paths,
                            demand_key: pending.demand_key,
                            replication_budget: pending.replication_budget,
                        },
                    );
                    let _ = pending.reply.send(Ok(response.association_id));
                }
            }
            Message::UdpOpenErr(response) => {
                if let Some(pending) = self.udp.opening.remove(&response.association_id) {
                    let _ = pending.reply.send(Err(OpenUdpError::Rejected {
                        error: response.error,
                        reason: response.reason,
                    }));
                }
                self.udp.clear(response.association_id);
            }
            Message::UdpDatagram(datagram) => {
                if let Some(delivery) = self.udp.active.get(&datagram.association_id)
                    && delivery.datagrams.try_send(datagram.payload).is_err()
                {
                    let association_id = datagram.association_id;
                    self.udp.clear(association_id);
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
                self.udp.clear(close.association_id);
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
                } else if let Some(worker) = self.udp.workers.get(&id) {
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
                } else if self.multipath.ready_path_count() == 0 || self.is_closing() {
                    (ErrorClass::EgressFailure, "Session is draining")
                } else if self.udp.workers.len() >= MAX_SESSION_STREAMS {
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
                    self.udp.workers.insert(
                        id,
                        UdpTargetWorker::start(
                            open,
                            runtime,
                            self.udp_event_tx.clone(),
                            Arc::clone(&self.send_budget.bytes),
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
                if let Some(worker) = self.udp.workers.get(&datagram.association_id) {
                    worker.send(datagram, &self.udp_target_queue_budget);
                    return Ok(());
                }
                // Repeated late datagrams must not consume the slots reserved
                // for terminal controls of still-active Associations.
                if !self.pressure.accepts_open() {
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
                if let Some(worker) = self.udp.workers.get_mut(&close.association_id) {
                    if worker.visible_port.is_some() {
                        worker.drain();
                    } else {
                        self.udp.clear(close.association_id);
                    }
                }
                Ok(())
            }
            _ => Err(SessionRuntimeError::UnexpectedFrame(message.frame_type())),
        }
    }

    pub(super) async fn handle_udp_target_event(
        &mut self,
        event: UdpTargetEvent,
    ) -> Result<(), SessionRuntimeError> {
        let id = event.association_id;
        let reserve_only = self.reserve_only();
        let Some(worker) = self.udp.workers.get_mut(&id) else {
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
                        self.udp.visible_workers += 1;
                    }
                } else {
                    self.udp.clear(id);
                }
                self.send_udp_message(id, message).await
            }
            UdpTargetOutcome::Datagram(datagram, permit) => {
                if reserve_only || self.suspension.drop_datagram(event.queued) {
                    return Ok(());
                }
                let queue = self.udp.outbound.entry(id).or_default();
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
                self.udp.retired.insert(id);
                Ok(())
            }
        }
    }

    pub(super) async fn finish_pending_udp_closes(&mut self) -> Result<(), SessionRuntimeError> {
        for id in self.udp.drained_closes() {
            self.send_udp_message(
                id,
                Message::UdpClose(UdpClose {
                    association_id: id,
                    error: ErrorClass::PathFailure,
                    reason: b"UDP Association closed locally".to_vec(),
                }),
            )
            .await?;
            self.udp.clear(id);
        }
        Ok(())
    }

    pub(super) fn queue_udp(
        &mut self,
        datagram: UdpDatagram,
        reply: Option<oneshot::Sender<Result<(), OpenUdpError>>>,
    ) {
        let demand_key = self
            .udp
            .active
            .get(&datagram.association_id)
            .and_then(|association| association.demand_key.clone());
        let demand_bytes = datagram.payload.len() as u64;
        let permit = Arc::clone(&self.send_budget.bytes)
            .try_acquire_many_owned(datagram.payload.len().max(1) as u32);
        let queue = self
            .udp
            .outbound
            .entry(datagram.association_id)
            .or_default();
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

    pub(super) async fn flush_udp(&mut self, id: u64) -> Result<(), SessionRuntimeError> {
        if let Some(chunk) = self.udp.outbound.get_mut(&id).and_then(VecDeque::pop_front) {
            let mut completion = Some(UdpWrite {
                reply: chunk.reply,
                _permit: chunk._permit,
                association: Some(Arc::clone(self.udp.in_flight.entry(id).or_default())),
                drained: Arc::clone(&self.udp.drained),
            });
            let result = self
                .send_udp_now(id, Message::UdpDatagram(chunk.datagram), &mut completion)
                .await;
            if let Some(reply) = completion.as_mut().and_then(|write| write.reply.take()) {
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
        Ok(())
    }

    pub(super) async fn send_udp_message(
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
        // current scheduler does not create optional datagram replicas.
        // Keeping the read here prevents a later Session-wide policy update
        // from silently changing that flow's accounting context.
        let _flow_replication_budget = self
            .udp
            .active
            .get(&association_id)
            .map(|association| association.replication_budget);
        let eligible = self.active_control_eligible.clone().unwrap_or_else(|| {
            self.udp
                .active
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outstanding_writes_delay_only_their_own_association_close_or_retirement() {
        let mut associations = UdpAssociations::new();
        associations.closing.insert(1, Vec::new());
        associations.retired.insert(2);
        let closing_write = Arc::clone(associations.in_flight.entry(1).or_default());
        let retiring_write = Arc::clone(associations.in_flight.entry(2).or_default());

        assert!(associations.drained_closes().is_empty());
        associations.retire_drained();
        assert!(associations.retired.contains(&2));

        drop(closing_write);
        assert_eq!(associations.drained_closes(), [1]);
        associations.retire_drained();
        assert!(associations.retired.contains(&2));

        drop(retiring_write);
        associations.retire_drained();
        assert!(associations.retired.is_empty());
        assert_eq!(associations.drained_closes(), [1]);
    }
}

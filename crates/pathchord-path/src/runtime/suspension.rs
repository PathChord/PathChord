//! Actor-owned recovery. No detached timer can resurrect a retired generation.
use super::*;
use pathchord_core::{CAPABILITY_SESSION_SUSPEND, SessionState};

pub const SESSION_SUSPEND_GRACE: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SuspensionStats {
    pub count: u64,
    pub recoveries: u64,
    pub expired: u64,
    pub rejected: u64,
    pub udp_drops: u64,
    pub duration_ms: u64,
    pub last_reason: Option<&'static str>,
}

pub(super) struct ClientInventory {
    available: Arc<dyn Fn() -> bool + Send + Sync>,
    retire: Option<Box<dyn FnOnce() + Send + Sync>>,
}
impl ClientInventory {
    pub(super) fn new(
        available: Arc<dyn Fn() -> bool + Send + Sync>,
        retire: impl FnOnce() + Send + Sync + 'static,
    ) -> Self {
        Self {
            available,
            retire: Some(Box::new(retire)),
        }
    }
}
impl Drop for ClientInventory {
    fn drop(&mut self) {
        if let Some(retire) = self.retire.take() {
            retire();
        }
    }
}

#[derive(Default)]
pub(super) struct Suspension {
    pub(super) client: Option<ClientInventory>,
    pub(super) stats: SuspensionStats,
    started: Option<Instant>,
    resumed: Option<Instant>,
}

impl Suspension {
    pub(super) fn active(&self) -> bool {
        self.started.is_some()
    }
    pub(super) fn expired(&self, now: Instant) -> bool {
        self.started
            .is_some_and(|start| now >= start + SESSION_SUSPEND_GRACE)
    }
    pub(super) fn begin(&mut self, now: Instant) {
        if self.active() {
            return;
        }
        self.started = Some(now);
        self.stats.count = self.stats.count.saturating_add(1);
        self.stats.last_reason = Some("transport_loss");
    }
    pub(super) fn snapshot(&self) -> SuspensionStats {
        let mut stats = self.stats;
        if let Some(start) = self.started {
            stats.duration_ms = start.elapsed().as_millis() as u64;
        }
        stats
    }
    pub(super) fn finish(&mut self, reason: &'static str) {
        if !self.active() {
            return;
        }
        self.stats = self.snapshot();
        self.started = None;
        self.stats.last_reason = Some(reason);
        match reason {
            "resumed" => {
                self.resumed = Some(Instant::now());
                self.stats.recoveries = self.stats.recoveries.saturating_add(1);
            }
            "expired" => self.stats.expired = self.stats.expired.saturating_add(1),
            _ => self.stats.rejected = self.stats.rejected.saturating_add(1),
        }
    }
    // Meter the first retry of each pre-gap item. Attempts already made on
    // the new carrier continue to use their ordinary backoff and jitter.
    pub(super) fn retry_batch(&self) -> RecoveryBatch {
        RecoveryBatch {
            cutoff: self.resumed,
            remaining: 8,
        }
    }

    pub(super) fn drop_datagram(&mut self, queued: Instant) -> bool {
        if self.active() || self.resumed.is_some_and(|at| queued < at) {
            self.stats.udp_drops = self.stats.udp_drops.saturating_add(1);
            return true;
        }
        false
    }
}

impl SessionActor {
    fn recovery_viable(&self) -> bool {
        match &self.role {
            ActorRole::Ingress => self
                .suspension
                .client
                .as_ref()
                .is_some_and(|c| (c.available)()),
            ActorRole::Egress { .. } => self
                .ticket_registration
                .as_ref()
                .is_some_and(|r| r.store.can_recover(self.session_id)),
        }
    }
    fn retained_work(&self) -> bool {
        !self.streams.is_empty()
            || !self.pending_ingress.is_empty()
            || !self.opening_tasks.is_empty()
            || self.udp.has_work()
    }
    pub(super) fn can_suspend(&self, reason: PathTerminationReason) -> bool {
        self.capabilities & CAPABILITY_SESSION_SUSPEND != 0
            && matches!(
                reason,
                PathTerminationReason::ReadError
                    | PathTerminationReason::WriteError
                    | PathTerminationReason::PeerEof
                    | PathTerminationReason::WriteTimeout
                    | PathTerminationReason::HeartbeatTimeout
            )
            && !self.is_closing()
            && matches!(
                self.multipath.state(),
                SessionState::Active | SessionState::Degraded
            )
            && self.multipath.lifecycle().ready_path_count() == 1
            && self.multipath.lifecycle().schedulable_path_count() == 1
            && self.retained_work()
            && self.recovery_viable()
    }

    pub(super) fn check_suspension(&mut self) -> Result<(), SessionRuntimeError> {
        if !self.suspension.active() {
            return Ok(());
        }
        let reason = if self.suspension.expired(Instant::now()) {
            "expired"
        } else if !self.retained_work() {
            "no_business"
        } else if !self.recovery_viable() {
            "no_ticket"
        } else {
            return Ok(());
        };
        self.suspension.finish(reason);
        self.multipath.retire_suspended()?;
        Err(SessionRuntimeError::PathClosed)
    }
}

pub(super) struct RecoveryBatch {
    cutoff: Option<Instant>,
    remaining: usize,
}

impl RecoveryBatch {
    pub(super) fn admit(&mut self, sent: Instant) -> bool {
        if self.cutoff.is_none_or(|resumed| sent >= resumed) {
            return true;
        }
        if self.remaining == 0 {
            return false;
        }
        self.remaining -= 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn recovery_paces_backlog_and_never_extends_a_gap() {
        let mut owner = Suspension::default();
        let now = Instant::now();
        owner.begin(now);
        tokio::time::advance(Duration::from_secs(10)).await;
        owner.begin(Instant::now());
        assert!(owner.expired(now + SESSION_SUSPEND_GRACE));
        owner.finish("resumed");
        let mut batch = owner.retry_batch();
        assert_eq!((0..40).filter(|_| batch.admit(now)).count(), 8);
        assert!(batch.admit(Instant::now()));
        assert!(owner.retry_batch().admit(now));
    }
}

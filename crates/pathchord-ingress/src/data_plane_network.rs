//! Physical Path assignment is orthogonal to Transit eligibility. The actor
//! owns admission and scheduling. Network changes use the per-Egress dial gate.
use super::*;
use pathchord_transit::outbound::{NetworkId, NetworkMode};

/// None is reserved for a standalone daemon. A mobile host with no permitted
/// carrier returns an explicit offline plan, never an unbound socket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct PathBinding {
    network: Option<(NetworkId, NetworkPlan)>,
    pub(super) usage: PathUsage,
    suppress: bool,
}

impl PathBinding {
    pub(super) fn primary() -> Result<Self, DataPlaneError> {
        match outbound::network_plan() {
            None => Ok(Self::default()),
            Some(plan) => plan
                .primary
                .map(|id| Self::new(plan, id, false))
                .ok_or(DataPlaneError::NoUsableRoute),
        }
    }

    fn new(plan: NetworkPlan, id: NetworkId, standby: bool) -> Self {
        let suppress = plan.cellular == Some(id) && plan.suppress_cellular_copies;
        Self {
            network: Some((id, plan)),
            usage: PathUsage {
                standby,
                no_copies: suppress,
            },
            suppress,
        }
    }

    /// A bootstrap always has empty metadata. A legacy peer can
    /// guarantee a no-copy join only under a zero Session replication cap.
    pub(super) fn negotiate(
        mut self,
        caps: u64,
        bootstrap: bool,
        budget: u64,
    ) -> Result<(Self, u64), &'static str> {
        if self.usage.standby && (bootstrap || caps & CAPABILITY_PATH_USAGE == 0) {
            return Err("unsupported");
        }
        if bootstrap || caps & CAPABILITY_PATH_USAGE == 0 {
            if self.suppress && budget != 0 && !bootstrap {
                return Err("copy_restriction");
            }
            self.usage = PathUsage::default();
            if self.suppress {
                return Ok((self, 0));
            }
        }
        Ok((self, budget))
    }

    pub(super) fn allow_pipelining(self) -> bool {
        !self.suppress && !self.usage.standby
    }

    pub(super) fn check_current(self) -> Result<(), DataPlaneError> {
        if self.network.map(|(_, plan)| plan) == outbound::network_plan() {
            Ok(())
        } else {
            Err(DataPlaneError::NoUsableRoute)
        }
    }

    pub(super) async fn run<T>(
        self,
        dial: impl Future<Output = Result<T, DataPlaneError>>,
    ) -> Result<T, DataPlaneError> {
        let Some((id, _)) = self.network else {
            return dial.await;
        };
        let mut changes = outbound::network_changes().ok_or(DataPlaneError::NoUsableRoute)?;
        self.check_current()?;
        // Release the dial gate promptly on loss, even if a resolver or
        // Transit handshake would otherwise block until its timeout.
        tokio::select! {
            biased;
            _ = changes.changed() => Err(DataPlaneError::NoUsableRoute),
            result = outbound::with_network(id,dial) => result,
        }
    }
}

pub(super) fn aggregating(plan: NetworkPlan) -> bool {
    plan.mode == NetworkMode::Aggregate
        && plan.primary.is_some()
        && plan.cellular.is_some()
        && plan.primary != plan.cellular
}

#[derive(Default)]
pub(super) struct NetworkPool {
    plan: Option<NetworkPlan>,
    paths: BTreeMap<PathId, PathBinding>,
    // An unreachable standby network must not back off the ordinary pool.
    retry: Option<PathRetryState>,
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Hold(&'static str),
    Retire(Vec<PathId>),
    Promote(PathId),
    Join(PathBinding),
}

impl NetworkPool {
    pub(super) fn observe(&mut self, plan: NetworkPlan) -> bool {
        if self.plan == Some(plan) {
            return false;
        }
        self.plan = Some(plan);
        self.retry = None;
        true
    }

    pub(super) fn clear_paths(&mut self) {
        self.paths.clear();
        self.retry = None;
    }

    pub(super) fn record(&mut self, id: PathId, binding: PathBinding) {
        if binding.network.is_some() {
            self.paths.insert(id, binding);
        }
    }

    /// An aggregate must not drain the final active member of either network.
    pub(super) fn required_carriers(&self, ready: &BTreeSet<PathId>) -> BTreeSet<PathId> {
        let mut seen = BTreeSet::new();
        if !self.plan.is_some_and(aggregating) {
            return BTreeSet::new();
        }
        self.paths
            .iter()
            .filter_map(|(id, binding)| {
                let network = binding.network?.0;
                (ready.contains(id) && seen.insert(network)).then_some(*id)
            })
            .collect()
    }

    fn choose(&self, plan: NetworkPlan, available: Inventory<'_>) -> Action {
        let Inventory {
            ready,
            reserves,
            minimum,
            has_room,
            budget,
            caps,
        } = available;
        let Some(primary) = plan.primary else {
            return Action::Hold("offline");
        };
        let secondary = plan.cellular.filter(|&cell| cell != primary);
        let mut on_primary = 0;
        let mut cellular = Vec::new();
        let mut standby = None;
        let mut retire = Vec::new();
        for (id, binding) in &self.paths {
            let Some((network, _)) = binding.network else {
                continue;
            };
            let is_cell = Some(network) == plan.cellular;
            let reserve = reserves.contains(id);
            if !reserve && !ready.contains(id) {
                continue;
            }
            if is_cell && budget != 0 && plan.suppress_cellular_copies && !binding.usage.no_copies {
                retire.push(*id);
            } else if reserve {
                if !is_cell
                    || !matches!(plan.mode, NetworkMode::Hot | NetworkMode::Aggregate)
                    || standby.is_some()
                {
                    retire.push(*id);
                } else {
                    standby = Some(*id);
                }
            } else if network == primary {
                on_primary += 1;
            } else if is_cell {
                cellular.push(*id);
            }
        }
        if !retire.is_empty() {
            return Action::Retire(retire);
        }
        // Also promote when the physical Wi-Fi link is still up but every
        // business Path on it failed. An ACK is required before data dispatch.
        if let Some(id) = standby
            && (ready.is_empty()
                || plan.mode == NetworkMode::Aggregate
                || plan.cellular == Some(primary))
        {
            return Action::Promote(id);
        }
        if on_primary == 0 {
            return if !ready.is_empty() && has_room {
                Action::Join(PathBinding::new(plan, primary, false))
            } else if !ready.is_empty() {
                Action::Hold("no_capacity")
            } else {
                Action::Hold("recovering")
            };
        }
        if plan.cellular == Some(primary) {
            return Action::Hold(if plan.mode == NetworkMode::System {
                "active"
            } else {
                "cellular_fallback"
            });
        }
        if !cellular.is_empty() {
            return if plan.mode == NetworkMode::Aggregate {
                Action::Hold("aggregating")
            } else {
                // Return to the preferred carrier only after a Wi-Fi Path
                // has actually committed. Standby requires a fresh join.
                Action::Retire(cellular)
            };
        }
        if !matches!(plan.mode, NetworkMode::Hot | NetworkMode::Aggregate) {
            return Action::Hold("active");
        }
        if standby.is_some() {
            return Action::Hold("standby");
        }
        let Some(cell) = secondary else {
            return Action::Hold("unavailable");
        };
        if plan.mode == NetworkMode::Hot && caps & CAPABILITY_PATH_USAGE == 0 {
            return Action::Hold("unsupported");
        }
        if !has_room {
            return Action::Hold("no_capacity");
        }
        if plan.mode == NetworkMode::Hot && on_primary < minimum {
            return Action::Hold("recovering");
        }
        Action::Join(PathBinding::new(plan, cell, plan.mode == NetworkMode::Hot))
    }
}

struct Inventory<'a> {
    ready: &'a [PathId],
    reserves: &'a [PathId],
    minimum: usize,
    has_room: bool,
    budget: u64,
    caps: u64,
}

impl IngressDataPlane {
    /// Run before ordinary capacity maintenance. Keep the Session slot even if
    /// the OS temporarily withdraws every network. A suspended Session owns its
    /// own recovery deadline and must not be replaced by bootstrap here.
    pub(super) async fn reconcile_networks(&self, slot: &SessionSlot, plan: NetworkPlan) -> bool {
        let _gate = slot.dial_gate.lock().await;
        if self.shutting_down.load(Ordering::Acquire) || outbound::network_plan() != Some(plan) {
            return false;
        }
        let report = |state| outbound::report_network_state(slot.egress.id.as_str(), state);
        let Some(owner) = slot.session.lock().await.clone() else {
            return false;
        };
        let snapshot = owner.handle.snapshot();
        if snapshot.closed {
            return false;
        }
        if plan.primary.is_none() {
            report("offline");
            return false;
        }
        if snapshot.state == SessionState::Suspended {
            report("recovering");
            return true;
        }
        let budget = self.session_replication_budget_bytes(slot).await;
        let max_paths = slot
            .autoscaler
            .lock()
            .await
            .config()
            .max_paths
            .min(DEFAULT_MAX_SESSION_PATHS);
        let action = {
            let mut pool = slot.networks.lock().await;
            pool.paths.retain(|id, _| {
                snapshot.ready_path_ids.contains(id) || snapshot.standby_path_ids.contains(id)
            });
            pool.choose(
                plan,
                Inventory {
                    ready: &snapshot.ready_path_ids,
                    reserves: &snapshot.standby_path_ids,
                    minimum: configured_minimum_paths(&slot.egress),
                    has_room: live_path_count(&snapshot) < max_paths,
                    budget,
                    caps: owner.tls.capabilities,
                },
            )
        };
        match action {
            Action::Hold(state) => {
                report(state);
                true
            }
            Action::Retire(ids) => {
                for id in ids {
                    if outbound::network_plan() != Some(plan) {
                        break;
                    }
                    let _ = owner.handle.close_path(id).await;
                }
                false
            }
            Action::Promote(id) => {
                report("promoting");
                if outbound::network_plan() != Some(plan) {
                    return false;
                }
                let promoted = owner.handle.promote_path(id).await;
                if outbound::network_plan() != Some(plan) || promoted.is_err() {
                    let _ = owner.handle.close_path(id).await;
                    report("unavailable");
                } else if plan.mode == NetworkMode::Aggregate {
                    report("aggregating");
                } else {
                    report("cellular_fallback");
                }
                false
            }
            Action::Join(binding) => {
                if let Err(reason) = binding.negotiate(owner.tls.capabilities, false, budget) {
                    report(reason);
                    return true;
                }
                if slot
                    .networks
                    .lock()
                    .await
                    .retry
                    .as_ref()
                    .is_some_and(|retry| Instant::now() < retry.next_attempt)
                {
                    return true;
                }
                let state = if binding.network.map(|(id, _)| id) == plan.primary {
                    "waiting_for_wifi"
                } else {
                    "unavailable"
                };
                if !owner.tls.tickets.has_ticket() {
                    if owner.tls.tickets.needs_refill() {
                        owner.handle.request_tls_tickets();
                    }
                    report(state);
                    return true;
                }
                if snapshot
                    .egress_status
                    .as_ref()
                    .is_some_and(|status| !status.fresh || !status.report.admission_allowed)
                {
                    report(state);
                    return true;
                }
                let added = self.join_network(slot, &owner, binding).await.is_ok();
                if outbound::network_plan() != Some(plan) {
                    return false;
                }
                slot.networks
                    .lock()
                    .await
                    .retry
                    .get_or_insert_with(|| PathRetryState::new(Instant::now()))
                    .finish(added);
                report(if !added {
                    state
                } else if binding.usage.standby {
                    "standby"
                } else if aggregating(plan) {
                    "aggregating"
                } else {
                    "active"
                });
                !added
            }
        }
    }

    /// Pick from the same authorized Transit set as any other join. The
    /// carrier choice is independent of endpoint rotation and node ranking.
    async fn join_network(
        &self,
        slot: &SessionSlot,
        owner: &AdmittedSession,
        binding: PathBinding,
    ) -> Result<(), DataPlaneError> {
        let eligible = self
            .eligible_transits_for_egress(&slot.egress)
            .await
            .into_iter()
            .collect();
        let sources = self.transit_sources(&eligible).await;
        let ranks = self.transit_ranks(slot, &eligible).await;
        let cursor = slot.warmup_cursor.fetch_add(1, Ordering::Relaxed);
        let candidates = plan_transit_candidates(
            &eligible,
            &*slot.transit_paths.lock().await,
            &sources,
            &ranks,
            1,
            cursor,
            false,
        );
        let transit = candidates.first().ok_or(DataPlaneError::NoUsableRoute)?;
        let path_id = PathId::new(random_u128()?);
        let (path, attribution) = binding
            .run(self.dial_selected_path(
                slot,
                transit,
                PathIntent::Join(owner),
                path_id,
                BACKGROUND_PATH_CONNECT_TIMEOUT.min(self.path_connect_timeout),
                binding,
            ))
            .await?;
        self.attach_session_path(slot, &owner.handle, transit, path, attribution)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIFI: NetworkId = 7;
    const MOBILE: NetworkId = 8;
    const FIRST: PathId = PathId::new(1);
    const SECOND: PathId = PathId::new(2);
    const THIRD: PathId = PathId::new(3);

    fn plan(mode: NetworkMode) -> NetworkPlan {
        NetworkPlan {
            generation: 1,
            mode,
            primary: Some(WIFI),
            cellular: Some(MOBILE),
            suppress_cellular_copies: true,
        }
    }

    fn inventory<'a>(ready: &'a [PathId], reserves: &'a [PathId]) -> Inventory<'a> {
        Inventory {
            ready,
            reserves,
            minimum: 1,
            has_room: true,
            budget: 20,
            caps: CAPABILITY_PATH_USAGE,
        }
    }

    #[test]
    fn default_and_cold_never_request_an_extra_carrier() {
        for mode in [NetworkMode::System, NetworkMode::Cold] {
            let p = plan(mode);
            let mut pool = NetworkPool::default();
            pool.record(FIRST, PathBinding::new(p, WIFI, false));
            assert_eq!(
                pool.choose(p, inventory(&[FIRST], &[])),
                Action::Hold("active")
            );
            assert_eq!(
                pool.choose(NetworkPlan { primary: None, ..p }, inventory(&[FIRST], &[])),
                Action::Hold("offline")
            );
            let fallback = NetworkPlan {
                primary: Some(MOBILE),
                generation: 2,
                ..p
            };
            let cell = PathBinding::new(fallback, MOBILE, false);
            assert_eq!(
                pool.choose(fallback, inventory(&[FIRST], &[])),
                Action::Join(cell)
            );
            pool.record(SECOND, cell);
            assert_eq!(
                pool.choose(p, inventory(&[SECOND], &[])),
                Action::Join(PathBinding::new(p, WIFI, false))
            );
            assert_eq!(
                pool.choose(p, inventory(&[FIRST, SECOND], &[])),
                Action::Retire(vec![SECOND])
            );
        }
    }

    #[test]
    fn reserve_requires_negotiation_and_uses_a_separate_slot() {
        let p = plan(NetworkMode::Hot);
        let mut pool = NetworkPool::default();
        pool.record(FIRST, PathBinding::new(p, WIFI, false));
        let mut current = inventory(&[FIRST], &[]);
        current.caps = CAPABILITY_SESSION_SUSPEND;
        assert_eq!(pool.choose(p, current), Action::Hold("unsupported"));
        let mut current = inventory(&[FIRST], &[]);
        current.has_room = false;
        assert_eq!(pool.choose(p, current), Action::Hold("no_capacity"));
        let mut below_min = inventory(&[FIRST], &[]);
        below_min.minimum = 2;
        assert_eq!(pool.choose(p, below_min), Action::Hold("recovering"));
        let cell = PathBinding::new(p, MOBILE, true);
        assert_eq!(pool.choose(p, inventory(&[FIRST], &[])), Action::Join(cell));
        pool.record(SECOND, cell);
        assert_eq!(
            pool.choose(p, inventory(&[FIRST], &[SECOND])),
            Action::Hold("standby")
        );
        assert_eq!(
            pool.choose(p, inventory(&[], &[SECOND])),
            Action::Promote(SECOND)
        );
        let loss = NetworkPlan {
            primary: Some(MOBILE),
            generation: 2,
            ..p
        };
        assert_eq!(
            pool.choose(loss, inventory(&[FIRST], &[SECOND])),
            Action::Promote(SECOND)
        );
        assert_eq!(
            pool.choose(loss, inventory(&[SECOND], &[])),
            Action::Hold("cellular_fallback")
        );
        assert_eq!(
            pool.choose(p, inventory(&[SECOND], &[])),
            Action::Join(PathBinding::new(p, WIFI, false))
        );
        assert_eq!(
            pool.choose(p, inventory(&[FIRST, SECOND], &[])),
            Action::Retire(vec![SECOND])
        );
    }

    #[test]
    fn reserve_never_promotes_after_policy_withdrawal() {
        let p = plan(NetworkMode::Hot);
        let mut pool = NetworkPool::default();
        pool.record(SECOND, PathBinding::new(p, MOBILE, true));
        let restricted = NetworkPlan {
            cellular: None,
            generation: 2,
            ..p
        };
        assert_eq!(
            pool.choose(restricted, inventory(&[], &[SECOND])),
            Action::Retire(vec![SECOND])
        );
        let stale = PathBinding::new(
            NetworkPlan {
                suppress_cellular_copies: false,
                ..p
            },
            MOBILE,
            false,
        );
        pool.record(SECOND, stale);
        assert_eq!(
            pool.choose(p, inventory(&[SECOND], &[])),
            Action::Retire(vec![SECOND])
        );
    }

    #[test]
    fn cellular_copy_policy_also_binds_bootstrap_and_legacy_joins() {
        let p = plan(NetworkMode::Hot);
        let cell = PathBinding::new(p, MOBILE, false);
        let reserve = PathBinding::new(p, MOBILE, true);
        // Following the default cellular route also respects suppression.
        for mode in [
            NetworkMode::System,
            NetworkMode::Cold,
            NetworkMode::Hot,
            NetworkMode::Aggregate,
        ] {
            let primary = NetworkPlan {
                mode,
                primary: Some(MOBILE),
                ..p
            };
            let data_path = PathBinding::new(primary, MOBILE, false);
            assert_eq!(
                data_path
                    .negotiate(CAPABILITY_SESSION_SUSPEND, true, 1024)
                    .unwrap()
                    .1,
                0
            );
        }
        for caps in [
            0,
            CAPABILITY_SESSION_SUSPEND,
            CAPABILITY_PATH_USAGE,
            CAPABILITY_SESSION_SUSPEND | CAPABILITY_PATH_USAGE,
        ] {
            let (bootstrap, cap) = cell.negotiate(caps, true, 20).unwrap();
            assert_eq!(cap, 0);
            assert_eq!(bootstrap.usage, PathUsage::default());
            assert!(!bootstrap.allow_pipelining());
            assert!(reserve.negotiate(caps, true, 0).is_err());
            if caps & CAPABILITY_PATH_USAGE != 0 {
                assert_eq!(reserve.negotiate(caps, false, 20), Ok((reserve, 20)));
                assert_eq!(cell.negotiate(caps, false, 20), Ok((cell, 20)));
            } else {
                assert_eq!(reserve.negotiate(caps, false, 0), Err("unsupported"));
                assert_eq!(cell.negotiate(caps, false, 20), Err("copy_restriction"));
                assert_eq!(
                    cell.negotiate(caps, false, 0).unwrap().0.usage,
                    PathUsage::default()
                );
            }
        }
    }

    #[test]
    fn aggregate_scale_in_retains_a_business_path_on_each_live_network() {
        let p = plan(NetworkMode::Aggregate);
        let mut pool = NetworkPool::default();
        assert!(pool.observe(p));
        assert!(!pool.observe(p));
        pool.record(FIRST, PathBinding::new(p, WIFI, false));
        pool.record(SECOND, PathBinding::new(p, WIFI, false));
        let cell = PathBinding::new(p, MOBILE, false);
        assert_eq!(
            pool.choose(p, inventory(&[FIRST, SECOND], &[])),
            Action::Join(cell)
        );
        pool.record(THIRD, cell);
        assert_eq!(
            pool.choose(p, inventory(&[FIRST, SECOND, THIRD], &[])),
            Action::Hold("aggregating")
        );
        assert_eq!(
            pool.required_carriers(&BTreeSet::from([FIRST, SECOND, THIRD])),
            BTreeSet::from([FIRST, THIRD])
        );
    }
}

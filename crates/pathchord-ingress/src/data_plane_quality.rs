//! Egress-local evidence for choosing carriers. The packet scheduler owns
//! directional capacity and service weights after a Path has been admitted.
use super::*;
use crate::TransitProbeObservation;
use pathchord_core::PathState;

const SAMPLE_LIFETIME: Duration = Duration::from_secs(300);
const FAILURE_LIFETIME: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct TransitHistory(BTreeMap<TransitProxyId, History>);

#[derive(Default)]
struct History {
    sample: Option<(Instant, Estimate)>,
    failure: Option<Instant>,
    drained_at: Option<Instant>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Estimate {
    impaired: bool,
    cost: Option<u64>,
}

// Scale the latency by the expected delivery fraction. Loss is a control
// retransmission signal. Do not infer available bandwidth from idle Paths.
fn cost(rtt_ms: u64, jitter_ms: u64, loss_ppm: u32) -> u64 {
    let latency = u128::from(rtt_ms.saturating_add(jitter_ms).max(1));
    let delivery = 1_000_000_u32.saturating_sub(loss_ppm).max(1);
    (latency * 1_000_000)
        .div_ceil(u128::from(delivery))
        .min(u128::from(u64::MAX)) as u64
}

impl Estimate {
    fn from_path(state: PathState, path: &PathQualitySnapshot) -> Self {
        Self {
            impaired: state == PathState::Degraded || path.exclusion_reason.is_some(),
            cost: path
                .sampled_rtt
                .then(|| cost(path.rtt_ms, path.jitter_ms, path.loss_ppm)),
        }
    }

    fn from_probe(probe: &TransitProbeObservation) -> Option<Self> {
        if !probe.adapter_ready || probe.age_ms? >= SAMPLE_LIFETIME.as_millis() as u64 {
            return None;
        }
        Some(Self {
            impaired: probe.last_error.is_some(),
            cost: probe.rtt_ms.map(|rtt| {
                cost(
                    rtt,
                    probe.jitter_ms.unwrap_or_default(),
                    probe.loss_ppm.unwrap_or_default(),
                )
            }),
        })
    }
}

impl TransitHistory {
    pub(super) fn forget(&mut self, id: &TransitProxyId) {
        self.0.remove(id);
    }

    pub(super) fn failed(&mut self, id: &TransitProxyId, now: Instant) {
        self.0.entry(id.clone()).or_default().failure = Some(now);
    }

    pub(super) fn drained(&mut self, id: &TransitProxyId, now: Instant) {
        self.0.entry(id.clone()).or_default().drained_at = Some(now);
    }

    // Do not spend a spare retrying the node just removed by scale-in on
    // the strength of the same measurements. Baseline recovery, new flows
    // and capacity expansion remain free to use it immediately.
    pub(super) fn can_probe_spare(&self, id: &TransitProxyId, now: Instant) -> bool {
        self.0
            .get(id)
            .and_then(|entry| entry.drained_at)
            .is_none_or(|at| now.saturating_duration_since(at) >= SAMPLE_LIFETIME)
    }

    pub(super) fn admitted(&mut self, id: &TransitProxyId) {
        if let Some(entry) = self.0.get_mut(id) {
            entry.failure = None;
            entry.drained_at = None;
        }
    }

    // Record a failure before maintenance removes its Path ID, never after
    // a planned drain or a credential revocation.
    pub(super) fn observe(
        &mut self,
        paths: &BTreeMap<TransitProxyId, BTreeSet<PathId>>,
        snapshot: &SessionSnapshot,
    ) {
        let now = Instant::now();
        for (id, attached) in paths {
            let mut best: Option<Estimate> = None;
            for path in attached {
                let Some(&state) = snapshot.path_states.get(path) else {
                    continue;
                };
                if state == PathState::Failed {
                    self.failed(id, now);
                    continue;
                }
                if !matches!(state, PathState::Active | PathState::Degraded) {
                    continue;
                }
                let Some(observation) = snapshot.path_quality.get(path) else {
                    continue;
                };
                let estimate = Estimate::from_path(state, observation);
                if estimate.cost.is_some()
                    && best.is_none_or(|old| {
                        (estimate.impaired, estimate.cost) < (old.impaired, old.cost)
                    })
                {
                    best = Some(estimate);
                }
            }
            if let Some(estimate) = best {
                self.0.entry(id.clone()).or_default().sample = Some((now, estimate));
            }
        }
    }

    fn estimate(
        &self,
        id: &TransitProxyId,
        probe: Option<&TransitProbeObservation>,
        now: Instant,
    ) -> Estimate {
        let entry = self.0.get(id);
        let mut estimate = entry
            .and_then(|entry| entry.sample)
            .filter(|(time, _)| now.saturating_duration_since(*time) < SAMPLE_LIFETIME)
            .map(|(_, estimate)| estimate)
            .or_else(|| probe.and_then(Estimate::from_probe))
            .unwrap_or_default();
        estimate.impaired |= entry
            .and_then(|entry| entry.failure)
            .is_some_and(|time| now.saturating_duration_since(time) < FAILURE_LIFETIME);
        estimate
    }
}

/// Cost bands start at the best remaining cost, so a sequence of small
/// increases cannot chain a very slow node into the best group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct QualityBand {
    pub(super) impaired: bool,
    pub(super) tier: usize,
    pub(super) unknown: bool,
}

impl QualityBand {
    pub(super) fn competitive(self) -> bool {
        !self.impaired && self.tier == 0
    }
}

fn bands<K: Ord>(estimates: impl Iterator<Item = (K, Estimate)>) -> BTreeMap<K, QualityBand> {
    let mut ordered = estimates.collect::<Vec<_>>();
    ordered.sort_unstable_by_key(|(_, e)| (e.impaired, e.cost));
    let mut leader: Option<(bool, u64)> = None;
    let mut tier = 0;
    ordered
        .into_iter()
        .map(|(id, estimate)| {
            if let Some(cost) = estimate.cost {
                match leader {
                    Some((impaired, start)) if impaired == estimate.impaired => {
                        if cost > start.saturating_add(start / 5) {
                            tier += 1;
                            leader = Some((impaired, cost));
                        }
                    }
                    _ => {
                        tier = 0;
                        leader = Some((estimate.impaired, cost));
                    }
                }
            }
            (
                id,
                QualityBand {
                    impaired: estimate.impaired,
                    tier: if estimate.cost.is_none() { 0 } else { tier },
                    unknown: estimate.cost.is_none(),
                },
            )
        })
        .collect()
}

pub(super) type TransitRanks = BTreeMap<TransitProxyId, QualityBand>;

impl IngressDataPlane {
    pub(super) async fn transit_ranks(
        &self,
        slot: &SessionSlot,
        eligible: &BTreeMap<TransitProxyId, u32>,
    ) -> TransitRanks {
        let probes = {
            let store = self.probes.lock().await;
            if store.config.borrow().is_some() {
                store.observations(eligible.keys().map(|id| (id.clone(), true)))
            } else {
                BTreeMap::new()
            }
        };
        let runtime = self.runtime.read().await;
        let history = slot.transit_history.lock().await;
        let now = Instant::now();
        bands(eligible.keys().map(|id| {
            let mut estimate = history.estimate(id, probes.get(id), now);
            estimate.impaired |= runtime
                .transit_proxy(id)
                .is_some_and(|node| node.state == RuntimeNodeState::Degraded);
            (id.clone(), estimate)
        }))
    }
}

pub(super) fn drain_ranks(
    ready: &BTreeSet<PathId>,
    snapshot: &SessionSnapshot,
) -> BTreeMap<PathId, QualityBand> {
    bands(ready.iter().map(|id| {
        let state = snapshot.path_states[id];
        let estimate = snapshot
            .path_quality
            .get(id)
            .map(|q| Estimate::from_path(state, q))
            .unwrap_or_default();
        (*id, estimate)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn measured(cost: u64) -> Estimate {
        Estimate {
            impaired: false,
            cost: Some(cost),
        }
    }

    #[test]
    fn measured_quality_overrides_relationship_and_source_priority_outside_the_close_band() {
        let [a, b, c] = ["fast", "also-fast", "slow"].map(TransitProxyId::new);
        let eligible = [a.clone(), b.clone(), c.clone()]
            .into_iter()
            .map(|id| (id, 100))
            .collect();
        let current = BTreeMap::from([(a.clone(), BTreeSet::from([PathId::new(1)]))]);
        let sources = TransitSources::from([
            (a.clone(), "first".into()),
            (b.clone(), "first".into()),
            (c.clone(), "other".into()),
        ]);
        for start in 0..6 {
            for (remote, expected) in [(120, &c), (121, &b)] {
                let ranks = bands(
                    [
                        (a.clone(), measured(100)),
                        (b.clone(), measured(115)),
                        (c.clone(), measured(remote)),
                    ]
                    .into_iter(),
                );
                let plan =
                    plan_transit_candidates(&eligible, &current, &sources, &ranks, 1, start, false);
                assert_eq!(&plan[0], expected);
                assert_eq!(ranks[&c].competitive(), remote == 120);
            }
            let ranks = bands(
                [
                    (a.clone(), measured(30)),
                    (b.clone(), measured(115)),
                    (c.clone(), measured(200)),
                ]
                .into_iter(),
            );
            let plan =
                plan_transit_candidates(&eligible, &current, &sources, &ranks, 1, start, false);
            assert_eq!(
                plan[0], a,
                "a slower unused node cannot outrank the fast carrier"
            );
        }
    }

    #[test]
    fn exploration_and_recovery_stay_bounded_and_keep_fallback_candidates() {
        let [good, unused, failed] = ["known", "untested", "failed"].map(TransitProxyId::new);
        let eligible = [good.clone(), unused.clone(), failed.clone()]
            .into_iter()
            .map(|id| (id, 100))
            .collect();
        let sources = TransitSources::new();
        let ranks = bands(
            [
                (good.clone(), measured(100)),
                (unused.clone(), Estimate::default()),
                (
                    failed.clone(),
                    Estimate {
                        impaired: true,
                        cost: Some(10),
                    },
                ),
            ]
            .into_iter(),
        );
        let plan =
            plan_transit_candidates(&eligible, &BTreeMap::new(), &sources, &ranks, 3, 0, false);
        assert_eq!(plan, [good.clone(), unused.clone(), failed]);
        let current = BTreeMap::from([(good, BTreeSet::from([PathId::new(1)]))]);
        assert_eq!(
            plan_transit_candidates(&eligible, &current, &sources, &ranks, 1, 0, true),
            [unused]
        );
    }

    #[test]
    fn scale_in_prefers_the_poor_singleton_before_a_fast_duplicate() {
        let [a, b] = ["a", "b"].map(TransitProxyId::new);
        let [p, q, r] = [1, 2, 3].map(PathId::new);
        let paths = BTreeMap::from([
            (a.clone(), BTreeSet::from([p, q])),
            (b.clone(), BTreeSet::from([r])),
        ]);
        let sources = TransitSources::from([(a, "first".into()), (b.clone(), "second".into())]);
        let ranks = bands([(p, measured(100)), (q, measured(110)), (r, measured(400))].into_iter());
        let ready = BTreeSet::from([p, q, r]);
        assert_eq!(drain_order(&paths, &ready, 2, &sources, &ranks), [(r, b)]);
        assert!(drain_order(&paths, &ready, 3, &sources, &ranks).is_empty());
    }

    #[test]
    fn planned_drain_prevents_immediate_spare_reprobe_but_preserves_recovery() {
        let id = TransitProxyId::new("recent");
        let mut history = TransitHistory::default();
        let now = Instant::now();
        history.0.entry(id.clone()).or_default().sample = Some((now, measured(100)));
        history.drained(&id, now);
        let later = now + Duration::from_secs(35);
        assert!(!history.can_probe_spare(&id, later));
        let estimate = history.estimate(&id, None, later);
        assert!(!estimate.impaired);
        assert_eq!(estimate.cost, Some(100));
        assert!(history.can_probe_spare(&id, now + SAMPLE_LIFETIME));
        history.admitted(&id);
        assert!(history.can_probe_spare(&id, later));
        history.drained(&id, later);
        history.forget(&id);
        assert!(history.can_probe_spare(&id, later));
    }

    #[test]
    fn loss_and_jitter_decrease_quality_without_overflow() {
        assert_eq!(cost(100, 20, 250_000), 160);
        assert_eq!(cost(u64::MAX, 10, u32::MAX), u64::MAX);
    }

    #[test]
    fn recent_measurements_override_probe_data_and_expire_independently_of_failures() {
        let id = TransitProxyId::new("edge");
        let probe = TransitProbeObservation {
            adapter_ready: true,
            rtt_ms: Some(25),
            age_ms: Some(0),
            ..Default::default()
        };
        let mut history = TransitHistory::default();
        let now = Instant::now();
        history.0.entry(id.clone()).or_default().sample = Some((now, measured(120)));
        history.failed(&id, now);
        let estimate = history.estimate(&id, Some(&probe), now);
        assert_eq!(estimate.cost, Some(120));
        assert!(estimate.impaired);
        assert!(!history.estimate(&id, None, now + FAILURE_LIFETIME).impaired);
        assert_eq!(
            history
                .estimate(&id, Some(&probe), now + SAMPLE_LIFETIME)
                .cost,
            Some(25)
        );
        assert_eq!(
            history.estimate(&id, None, now + SAMPLE_LIFETIME).cost,
            None
        );
        history.failed(&id, now);
        history.admitted(&id);
        assert!(!history.estimate(&id, None, now).impaired);
        history.forget(&id);
        assert_eq!(history.estimate(&id, None, now).cost, None);
    }
}

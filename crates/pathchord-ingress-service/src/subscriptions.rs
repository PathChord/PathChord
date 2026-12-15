//! Fetch and prepare sources independently. Only this owner can install a cache
//! receipt or publish to the manager, data plane and control inventory.

use super::*;
use pathchord_ingress::{ControlError, SubscriptionRefreshState};
use pathchord_policy::{SubscriptionConfig, SubscriptionId};
use pathchord_transit::{CacheLoadOutcome, PreparedSubscriptionRefresh};
use tokio::sync::Notify;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;

const MAX_PARALLEL_REFRESHES: usize = 4;
const RECONCILE_INTERVAL: Duration = Duration::from_secs(1);

struct SourceSchedule {
    epoch: u64,
    due: Instant,
    retry_after: Option<Instant>,
    running: Option<AbortHandle>,
    release: bool,
    imported: usize,
    static_conflicts: usize,
}

impl SourceSchedule {
    fn new(epoch: u64) -> Self {
        Self {
            epoch,
            due: Instant::now(),
            retry_after: None,
            running: None,
            release: false,
            imported: 0,
            static_conflicts: 0,
        }
    }
}

impl Drop for SourceSchedule {
    fn drop(&mut self) {
        if let Some(task) = self.running.take() {
            task.abort();
        }
    }
}

struct Refresh {
    config: SubscriptionConfig,
    epoch: u64,
    candidate: Result<PreparedSubscriptionRefresh, RefreshOutcome>,
}

#[derive(Default)]
struct Schedule {
    initialized: bool,
    sources: BTreeMap<SubscriptionId, SourceSchedule>,
    jobs: JoinSet<Refresh>,
    // Drain completion and registration can outlive a rejected SQLite write.
    removed: BTreeSet<NodeId>,
    synced_generation: Option<(u64, u64, u64)>,
}

impl SubscriptionWorker {
    pub(super) async fn run(
        mut self,
        shutdown: tokio::sync::watch::Receiver<bool>,
        refresh_requested: Option<&Notify>,
    ) -> Result<(), ServiceError> {
        cancellable_ingress_work(shutdown, self.drive(refresh_requested))
            .await
            .unwrap_or(Ok(()))
    }

    async fn drive(&mut self, refresh_requested: Option<&Notify>) -> Result<(), ServiceError> {
        let mut tick = tokio::time::interval(RECONCILE_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut schedule = Schedule::default();
        let mut deadline = Some(Instant::now());
        loop {
            let reconcile = async {
                if let Some(wake) = refresh_requested {
                    match deadline {
                        Some(at) => tokio::select! {
                            _ = tokio::time::sleep_until(at) => (),
                            _ = wake.notified() => (),
                        },
                        None => wake.notified().await,
                    }
                } else {
                    tick.tick().await;
                }
            };
            let completed = tokio::select! {
                _ = reconcile => None,
                Some(job) = schedule.jobs.join_next(), if !schedule.jobs.is_empty() => {
                    match job {
                        Ok(refresh) => Some(refresh),
                        Err(error) if error.is_cancelled() => None,
                        Err(error) => return Err(error.into()),
                    }
                }
            };
            let result = self.advance(&mut schedule, completed).await;
            if refresh_requested.is_some() {
                // A failed publication must retry even if all sources are
                // inactive. start_refreshes still enforces per-source backoff.
                deadline = if result.is_err() {
                    Some(Instant::now() + RECONCILE_INTERVAL)
                } else {
                    self.managed_deadline(&schedule, Instant::now())
                };
            }
            match result {
                Err(ServiceError::Control(ControlError::PersistenceUnavailable)) => {
                    log_service_event(
                        DiagnosticRole::Ingress,
                        DiagnosticLevel::Warn,
                        "subscription_storage_unavailable",
                        Some("persistence_unavailable"),
                    );
                }
                Err(ServiceError::Control(ControlError::ResourceLimit { .. })) => {
                    log_service_event(
                        DiagnosticRole::Ingress,
                        DiagnosticLevel::Warn,
                        "subscription_nodes_over_limit",
                        Some("control_node_capacity"),
                    );
                }
                result => result?,
            }
        }
    }

    fn managed_deadline(&self, schedule: &Schedule, now: Instant) -> Option<Instant> {
        // Pending adapters and live drains have no completion notification.
        let mut deadline = self
            .manager
            .snapshot()
            .nodes
            .values()
            .any(|node| {
                matches!(
                    node.state,
                    DynamicNodeState::Pending | DynamicNodeState::Draining
                )
            })
            .then_some(now + RECONCILE_INTERVAL);
        // A completed job always drives another pass. A due source waiting
        // for capacity must not keep a timer permanently ready.
        if schedule.jobs.len() < MAX_PARALLEL_REFRESHES {
            for config in &self.configs {
                if !config.enabled || config.source.source_type == SubscriptionSourceType::Static {
                    continue;
                }
                let Some(source) = schedule.sources.get(&config.id) else {
                    return Some(now + RECONCILE_INTERVAL);
                };
                if source.running.is_none() {
                    let due = source.retry_after.unwrap_or(source.due);
                    deadline = Some(deadline.map_or(due, |prior| due.min(prior)));
                }
            }
        }
        deadline
    }

    async fn advance(
        &mut self,
        schedule: &mut Schedule,
        completed: Option<Refresh>,
    ) -> Result<(), ServiceError> {
        if let Some(refresh) = completed
            && let Some(source) = schedule.sources.get_mut(&refresh.config.id)
            && source.epoch == refresh.epoch
        {
            source.running = None;
            self.finish_refresh(source, refresh).await?;
        }
        if !self.reconcile(schedule).await? {
            return Ok(());
        }
        self.publish(schedule).await?;
        self.start_refreshes(schedule).await
    }

    async fn finish_refresh(
        &mut self,
        source: &mut SourceSchedule,
        refresh: Refresh,
    ) -> Result<(), ServiceError> {
        let config = refresh.config;
        let id = ControlSubscriptionId::new(config.id.as_str())?;
        let mut dispatcher = self.control.lock().await;
        // An unrelated edit may change global generation. Recheck the source
        // epoch and complete spec, and validate capacity against the latest graph.
        let current = dispatcher.service().current_snapshot();
        if dispatcher.service().subscription_epoch(&id) != Some(refresh.epoch)
            || current
                .subscriptions
                .get(&id)
                .and_then(|s| s.runtime_config().ok())
                .as_ref()
                != Some(&config)
        {
            return Ok(());
        }
        set_subscription_node_inventory(&mut self.manager, current, &id);
        let result = commit_subscription_refresh(
            &mut self.manager,
            refresh.candidate,
            refresh.epoch,
            &mut dispatcher,
            &id,
            &self.data_plane,
            &self.registry,
            &self.protection,
        )
        .await;
        if matches!(
            result,
            Err(ServiceError::Control(ControlError::PersistenceUnavailable))
        ) {
            source.retry_after =
                Some(Instant::now() + Duration::from_secs(config.refresh.backoff_seconds));
        }
        let outcome = result?;
        source.retry_after = None;
        source.release |= matches!(outcome, RefreshOutcome::Published { .. });
        source.due = Instant::now() + Duration::from_secs(config.refresh.interval_seconds);
        Ok(())
    }

    async fn reconcile(&mut self, schedule: &mut Schedule) -> Result<bool, ServiceError> {
        let dispatcher = self.control.lock().await;
        let service = dispatcher.service();
        let snapshot = service.current_snapshot();
        let latest = snapshot
            .subscriptions
            .values()
            .map(|s| s.runtime_config())
            .collect::<Result<Vec<_>, _>>()?;
        let observations = service.observation_handle();
        let mut changed = Vec::new();
        for config in &latest {
            let id = ControlSubscriptionId::new(config.id.as_str())?;
            let epoch = service
                .subscription_epoch(&id)
                .expect("current subscription");
            if let Some(known) = schedule.sources.get(&config.id) {
                if known.epoch == epoch {
                    continue;
                }
            } else if !schedule.initialized
                && self.configs.contains(config)
                && snapshot.subscriptions[&id].revision > 0
            {
                // Startup loaded the cache before serving commands. A fresh
                // row could have replaced that owner before our first tick.
                schedule
                    .sources
                    .insert(config.id.clone(), SourceSchedule::new(epoch));
                continue;
            }
            changed.push((id, config, epoch));
        }
        schedule.initialized = true;
        if changed.is_empty() && self.configs == latest {
            return Ok(true);
        }
        let snapshot = snapshot.clone();
        drop(dispatcher);

        self.protection.subscriptions(&latest);
        for (id, config, _) in &changed {
            // Deletion and recreation can both happen between two ticks.
            // A new row with no successful refresh cannot inherit even the
            // in-memory fallback nodes of an identically configured provider.
            if snapshot.subscriptions[id].revision == 0 {
                self.manager.retire_source(&config.id);
            }
        }
        self.manager.reconcile(&latest);
        for config in &self.configs {
            if !latest.iter().any(|item| item.id == config.id) {
                schedule.sources.remove(&config.id);
                observations.remove_subscription_runtime(&ControlSubscriptionId::new(
                    config.id.as_str(),
                )?)?;
            }
        }
        // Record the graph we reconciled before awaiting cache I/O. A stale
        // read may end this pass at any point. Missing schedule entries force
        // a retry even if the control graph returns to its original value.
        self.configs.clone_from(&latest);
        for (id, config, epoch) in changed {
            let mut source = SourceSchedule::new(epoch);
            source.release =
                config.enabled && config.source.source_type == SubscriptionSourceType::Static;
            // Invalidate in-flight work even if two edits restored the same spec.
            schedule.sources.remove(&config.id);
            let receipt = snapshot.subscriptions[&id].cache_commit();
            let prepared = self
                .manager
                .prepare_cache_load_with_commit(config, receipt)
                .await;
            let mut dispatcher = self.control.lock().await;
            let current = dispatcher.service().current_snapshot();
            if dispatcher.service().subscription_epoch(&id) != Some(epoch)
                || !current.subscriptions.get(&id).is_some_and(|state| {
                    state.runtime_config().ok().as_ref() == Some(config)
                        && state.cache_commit() == receipt
                })
            {
                // A stale read has no authority to change the live snapshot.
                // The next reconciliation handles any source retirement.
                return Ok(false);
            }
            set_subscription_node_inventory(&mut self.manager, current, &id);
            let loaded = self.manager.commit_cache_load(prepared);
            if matches!(loaded, Ok(CacheLoadOutcome::Loaded { .. })) {
                dispatcher
                    .service_mut()
                    .set_subscription_cache_metadata(&id, BTreeMap::new())?;
                source.release = true;
            } else if let Some(code) = cache_rejection(&loaded) {
                dispatcher.service_mut().set_subscription_cache_metadata(
                    &id,
                    BTreeMap::from([("cache_diagnostic".to_owned(), code.to_owned())]),
                )?;
            }
            schedule.sources.insert(config.id.clone(), source);
        }
        Ok(true)
    }

    async fn start_refreshes(&self, schedule: &mut Schedule) -> Result<(), ServiceError> {
        let dispatcher = self.control.lock().await;
        let snapshot = dispatcher.service().current_snapshot();
        let now = Instant::now();
        let mut ready = Vec::new();
        for config in &self.configs {
            let id = ControlSubscriptionId::new(config.id.as_str())?;
            let source = &schedule.sources[&config.id];
            if !config.enabled
                || config.source.source_type == SubscriptionSourceType::Static
                || source.running.is_some()
                || source.retry_after.is_some_and(|deadline| now < deadline)
                || dispatcher.service().subscription_epoch(&id) != Some(source.epoch)
            {
                continue;
            }
            let queued =
                snapshot.subscriptions[&id].refresh_state == SubscriptionRefreshState::Queued;
            if queued || now >= source.due {
                ready.push((!queued, source.due, config));
            }
        }
        drop(dispatcher);
        ready.sort_by_key(|(automatic, due, _)| (*automatic, *due));
        for (_, _, config) in ready
            .into_iter()
            .take(MAX_PARALLEL_REFRESHES.saturating_sub(schedule.jobs.len()))
        {
            let source = schedule
                .sources
                .get_mut(&config.id)
                .expect("scheduled source");
            let config = config.clone();
            let epoch = source.epoch;
            let work =
                self.manager
                    .prepare_source_refresh(config.clone(), epoch, self.registry.clone());
            source.running = Some(schedule.jobs.spawn(async move {
                Refresh {
                    config,
                    epoch,
                    candidate: work.await,
                }
            }));
        }
        Ok(())
    }

    async fn publish(&mut self, schedule: &mut Schedule) -> Result<(), ServiceError> {
        let mut completed = BTreeSet::new();
        for node in self
            .manager
            .snapshot()
            .nodes
            .values()
            .filter(|node| node.state == DynamicNodeState::Draining)
        {
            let id = &node.config.id;
            self.data_plane.drain_transit(id).await;
            if !self.data_plane.transit_in_use(id).await {
                completed.insert(id.clone());
            }
        }
        if !completed.is_empty() {
            self.manager.complete_draining(&completed);
            for id in completed {
                self.data_plane.remove_dynamic_transit(&id).await;
                if !self.manager.snapshot().nodes.contains_key(&id) {
                    schedule.removed.insert(NodeId::new(id.as_str())?);
                }
            }
        }

        // Normal refreshes are already prepared off the critical path. Cache
        // restores and promotions after drain may still need an adapter.
        let prepared = if self
            .manager
            .snapshot()
            .nodes
            .values()
            .any(|n| n.state == DynamicNodeState::Pending)
        {
            Some(
                self.manager
                    .snapshot()
                    .prepare_adapters(self.registry.as_ref())
                    .await,
            )
        } else {
            None
        };
        let mut dispatcher = self.control.lock().await;
        let current = dispatcher.service().current_snapshot();
        if current.subscriptions.len() != schedule.sources.len()
            || current.subscriptions.keys().any(|id| {
                schedule
                    .sources
                    .get(&SubscriptionId::new(id.as_str()))
                    .map(|schedule| schedule.epoch)
                    != dispatcher.service().subscription_epoch(id)
            })
        {
            // Pending admissions and release intents survive this pass.
            return Ok(());
        }
        if schedule.synced_generation.map(|(control, _, _)| control) != Some(current.generation)
            || schedule.sources.values().any(|source| source.release)
        {
            schedule.removed.extend(stale_subscription_nodes(
                current,
                self.manager.snapshot(),
                |owner| {
                    schedule
                        .sources
                        .get(&SubscriptionId::new(owner.as_str()))
                        .is_some_and(|source| source.release)
                },
            ));
        }
        schedule.removed.retain(|id| {
            !self
                .manager
                .snapshot()
                .nodes
                .contains_key(&pathchord_policy::TransitProxyId::new(id.as_str()))
        });
        dispatcher
            .service_mut()
            .remove_nodes(schedule.removed.iter().cloned())?;
        schedule.removed.clear();
        if let Some(prepared) = prepared {
            self.manager.commit_prepared_adapters(prepared)?;
        }
        let mut published = self.dynamic_snapshot.write().await;
        if published.generation != self.manager.snapshot().generation
            || schedule.sources.values().any(|s| s.release)
        {
            self.protection.adapters(self.manager.snapshot());
            let changed: BTreeSet<_> = self
                .manager
                .snapshot()
                .changed_nodes(&published)
                .cloned()
                .collect();
            let release = schedule
                .sources
                .iter()
                .filter(|(_, source)| source.release)
                .map(|(id, _)| id.clone())
                .collect();
            self.adapter_diagnostics.retain(|id, _| {
                self.manager.snapshot().nodes.contains_key(id) && !changed.contains(id)
            });
            self.adapter_diagnostics.extend(
                self.data_plane
                    .publish_subscription_nodes(
                        &mut self.manager,
                        changed,
                        &release,
                        dispatcher.service(),
                    )
                    .await,
            );
            for source in schedule.sources.values_mut() {
                source.release = false;
            }
            *published = self.manager.snapshot().clone();
        }
        let generation = dispatcher.service().current_snapshot().generation;
        let synced = (
            generation,
            published.generation,
            self.data_plane.policy_generation(),
        );
        drop(published);
        if schedule.synced_generation != Some(synced) {
            let policy = self.reload.snapshot()?.config;
            sync_control_nodes_locked(
                &mut dispatcher,
                &policy,
                self.manager.snapshot(),
                &self.adapter_diagnostics,
                &self.configs,
                generation,
            )?;
            // Report collisions on the source without attaching the rejected
            // node's diagnostic to the declared node that owns the ID.
            let declared: BTreeSet<_> = policy.transit_proxies.iter().map(|n| &n.id).collect();
            for source in schedule.sources.values_mut() {
                source.imported = 0;
                source.static_conflicts = 0;
            }
            for node in self.manager.snapshot().nodes.values() {
                if node.state == DynamicNodeState::Draining {
                    continue;
                }
                if let Some(source) = schedule.sources.get_mut(&node.source_subscription) {
                    if declared.contains(&node.config.id) {
                        source.static_conflicts += 1;
                    } else {
                        source.imported += 1;
                    }
                }
            }
            schedule.synced_generation = Some(synced);
        }
        let observations = dispatcher.service().observation_handle();
        for config in &self.configs {
            let source = &schedule.sources[&config.id];
            let next = (config.enabled
                && config.source.source_type != SubscriptionSourceType::Static)
                .then(|| {
                    let due = source.due;
                    let wait = due.saturating_duration_since(Instant::now());
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .saturating_add(wait)
                        .as_millis()
                        .min(u128::from(u64::MAX)) as u64
                });
            observations.set_subscription_runtime(
                ControlSubscriptionId::new(config.id.as_str())?,
                next,
                source.imported,
                source.static_conflicts,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_observation_tests::{
        ObservationFetcher, declare_subscription, observation_test_control, observation_test_plane,
        observation_test_subscription,
    };
    use pathchord_core::RequestId;
    use pathchord_ingress::NodeAdminPatch;

    async fn fixture(directory: &std::path::Path) -> SubscriptionWorker {
        let (mut source, _) = observation_test_subscription().await;
        source.cache = Some(pathchord_policy::SubscriptionCache {
            path: "source.json".into(),
            max_age_seconds: 3600,
        });
        let control = observation_test_control();
        declare_subscription(&control, &source).await;
        let mut manager = SubscriptionManager::new(
            Arc::new(ObservationFetcher),
            directory,
            BTreeSet::from(["http".into()]),
        );
        manager.reconcile(std::slice::from_ref(&source));
        SubscriptionWorker {
            manager,
            configs: vec![source],
            control,
            data_plane: observation_test_plane(),
            adapter_diagnostics: BTreeMap::new(),
            registry: Arc::new(AdapterRegistry::native(
                Arc::new(FileTransitCredentialProvider::new(directory).unwrap()),
                Duration::from_secs(1),
            )),
            reload: ConfigReloadHandle::from_yaml(
                include_str!("../../../examples/ingress-direct.yaml"),
                1,
            )
            .unwrap(),
            protection: EndpointProtection::new(&PolicyConfig::default()),
            dynamic_snapshot: Arc::new(tokio::sync::RwLock::new(DynamicTransitSnapshot::default())),
        }
    }

    fn directory(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pathchord-subscription-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        path
    }

    #[tokio::test]
    async fn managed_refresh_sleeps_until_due_except_for_backoff_and_drain() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = fixture(dir.path()).await;
        let id = worker.configs[0].id.clone();
        let mut schedule = Schedule::default();
        worker.advance(&mut schedule, None).await.unwrap();
        // The initial job itself will wake the worker.
        assert_eq!(schedule.jobs.len(), 1);
        assert_eq!(worker.managed_deadline(&schedule, Instant::now()), None);
        let refresh = schedule.jobs.join_next().await.unwrap().unwrap();
        worker.advance(&mut schedule, Some(refresh)).await.unwrap();
        let due = schedule.sources[&id].due;
        let now = due - Duration::from_secs(3600);
        assert_eq!(worker.managed_deadline(&schedule, now), Some(due));

        let retry = now + Duration::from_secs(5);
        schedule.sources.get_mut(&id).unwrap().retry_after = Some(retry);
        assert_eq!(worker.managed_deadline(&schedule, now), Some(retry));
        worker.manager.retire_source(&id);
        assert_eq!(
            worker.managed_deadline(&schedule, now),
            Some(now + RECONCILE_INTERVAL)
        );
        worker.publish(&mut schedule).await.unwrap();
        assert_eq!(worker.managed_deadline(&schedule, now), Some(retry));
        worker.configs[0].enabled = false;
        assert_eq!(worker.managed_deadline(&schedule, now), None);
    }

    #[tokio::test]
    async fn managed_refresh_waits_for_capacity_instead_of_spinning_on_due_work() {
        let dir = tempfile::tempdir().unwrap();
        let mut worker = fixture(dir.path()).await;
        let mut schedule = Schedule::default();
        assert!(worker.reconcile(&mut schedule).await.unwrap());
        let now = Instant::now();
        assert!(worker.managed_deadline(&schedule, now).unwrap() <= now);
        for _ in 0..MAX_PARALLEL_REFRESHES {
            schedule.jobs.spawn(std::future::pending());
        }
        assert_eq!(worker.managed_deadline(&schedule, now), None);
    }

    #[test]
    fn changing_schedule_during_a_cache_read_keeps_live_admissions() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap()
            .block_on(async {
                // Neither a cache miss nor a successful stale read may
                // publish a generation or revoke the current admission.
                for missing in [true, false] {
                    let dir = directory("schedule-change");
                    let mut worker = fixture(&dir).await;
                    let mut schedule = Schedule::default();
                    worker.advance(&mut schedule, None).await.unwrap();
                    let refresh = schedule.jobs.join_next().await.unwrap().unwrap();
                    worker.advance(&mut schedule, Some(refresh)).await.unwrap();
                    assert_eq!(worker.manager.snapshot().selectable_nodes().count(), 1);
                    let control = Arc::clone(&worker.control);
                    let mut config = worker.configs[0].clone();
                    let generation = worker.manager.snapshot().generation;
                    if missing {
                        std::fs::remove_file(dir.join("source.json")).unwrap();
                    }
                    config.refresh.interval_seconds += 1;
                    declare_subscription(&control, &config).await;
                    let (release, hold) = tokio::sync::oneshot::channel::<()>();
                    let blocker = tokio::task::spawn_blocking(move || hold.blocking_recv());
                    {
                        let mut reading = std::pin::pin!(worker.reconcile(&mut schedule));
                        std::future::poll_fn(|cx| {
                            assert!(reading.as_mut().poll(cx).is_pending());
                            std::task::Poll::Ready(())
                        })
                        .await;
                        config.refresh.interval_seconds += 1;
                        declare_subscription(&control, &config).await;
                        release.send(()).unwrap();
                        blocker.await.unwrap().unwrap();
                        assert!(!reading.await.unwrap());
                    }
                    assert_eq!(worker.manager.snapshot().generation, generation);
                    assert_eq!(worker.manager.snapshot().selectable_nodes().count(), 1);
                    assert!(worker.reconcile(&mut schedule).await.unwrap());
                    worker.publish(&mut schedule).await.unwrap();
                    assert_eq!(worker.manager.snapshot().selectable_nodes().count(), 1);
                    assert_eq!(
                        worker
                            .dynamic_snapshot
                            .read()
                            .await
                            .selectable_nodes()
                            .count(),
                        1
                    );
                    std::fs::remove_dir_all(dir).unwrap();
                }
            });
    }

    #[test]
    fn delete_while_cache_read_is_pending_discards_stale_results_and_keeps_worker_running() {
        // Hold the sole blocking executor so cache metadata cannot finish
        // before deletion. No timing assumptions about the disk are needed.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap()
            .block_on(async {
                let dir = directory("delete");
                let mut worker = fixture(&dir).await;
                let config = worker.configs.pop().unwrap();
                assert!(matches!(
                    worker.manager.refresh(&config).await,
                    RefreshOutcome::Published { .. }
                ));
                let mut schedule = Schedule::default();
                let control = Arc::clone(&worker.control);
                let id = ControlSubscriptionId::new(config.id.as_str()).unwrap();
                let (release, hold) = tokio::sync::oneshot::channel::<()>();
                let blocker = tokio::task::spawn_blocking(move || hold.blocking_recv());
                {
                    let mut reading = std::pin::pin!(worker.reconcile(&mut schedule));
                    std::future::poll_fn(|cx| {
                        assert!(reading.as_mut().poll(cx).is_pending());
                        std::task::Poll::Ready(())
                    })
                    .await;
                    let mut dispatcher = control.lock().await;
                    let generation = dispatcher.service().current_snapshot().generation;
                    dispatcher
                        .service_mut()
                        .delete_subscription("test", RequestId::new(1), generation, &id)
                        .unwrap();
                    drop(dispatcher);
                    release.send(()).unwrap();
                    blocker.await.unwrap().unwrap();
                    assert!(!reading.await.unwrap());
                }
                worker.advance(&mut schedule, None).await.unwrap();
                assert!(worker.manager.snapshot().nodes.is_empty());
                assert!(worker.dynamic_snapshot.read().await.nodes.is_empty());
                assert!(schedule.sources.is_empty());
                assert!(
                    control
                        .lock()
                        .await
                        .service()
                        .snapshot()
                        .subscriptions
                        .is_empty()
                );
                std::fs::remove_dir_all(dir).unwrap();
            });
    }

    #[tokio::test]
    async fn recreation_between_ticks_cannot_reuse_in_memory_or_compacted_nodes() {
        let dir = directory("recreate");
        let mut worker = fixture(&dir).await;
        let mut schedule = Schedule::default();
        worker.advance(&mut schedule, None).await.unwrap();
        let refresh = schedule.jobs.join_next().await.unwrap().unwrap();
        worker.advance(&mut schedule, Some(refresh)).await.unwrap();
        assert_eq!(worker.manager.snapshot().selectable_nodes().count(), 1);
        let id = ControlSubscriptionId::new(worker.configs[0].id.as_str()).unwrap();
        {
            let mut dispatcher = worker.control.lock().await;
            let service = dispatcher.service_mut();
            let current = service.current_snapshot();
            let spec = current.subscriptions[&id].spec.clone();
            assert!(current.subscriptions[&id].cache_commit().is_some());
            let deleted = service
                .delete_subscription("test", RequestId::new(1), current.generation, &id)
                .unwrap();
            service
                .add_subscription("test", RequestId::new(2), deleted.generation, spec)
                .unwrap();
        }
        worker.reconcile(&mut schedule).await.unwrap();
        assert!(
            worker
                .manager
                .snapshot()
                .nodes
                .values()
                .all(|node| node.state == DynamicNodeState::Draining)
        );
        worker.publish(&mut schedule).await.unwrap();
        assert!(worker.dynamic_snapshot.read().await.nodes.is_empty());
        assert!(worker.data_plane.transit_observations().await.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn subscription_reports_static_conflict_without_claiming_the_node() {
        let dir = directory("conflict");
        let mut worker = fixture(&dir).await;
        let yaml = format!(
            "{}\n---\napiVersion: pathchord.io/v1\nkind: TransitProxy\nmetadata: {{name: provider-node}}\nspec: {{protocol: direct}}\n",
            include_str!("../../../examples/ingress-direct.yaml")
        );
        worker.reload = ConfigReloadHandle::from_yaml(&yaml, 1).unwrap();
        let mut policy = (*worker.reload.snapshot().unwrap().config).clone();
        policy.subscriptions = worker.configs.clone();
        worker
            .control
            .lock()
            .await
            .service_mut()
            .reconcile_policy_resources(2, &policy)
            .unwrap();
        let snapshot =
            pathchord_policy::ValidatedPolicySnapshot::new(Generation::new(1), policy).unwrap();
        worker.data_plane = Arc::new(
            IngressDataPlane::new(IngressDataPlaneConfig::new("test", None, snapshot)).unwrap(),
        );
        let mut schedule = Schedule::default();
        worker.advance(&mut schedule, None).await.unwrap();
        let refresh = schedule.jobs.join_next().await.unwrap().unwrap();
        worker.advance(&mut schedule, Some(refresh)).await.unwrap();
        worker.publish(&mut schedule).await.unwrap();
        let observed = worker.control.lock().await.service().observation_snapshot();
        let source =
            &observed.subscription_runtime[&ControlSubscriptionId::new("provider").unwrap()];
        assert_eq!(source.static_node_conflict_count, 1);
        assert_eq!(source.imported_node_count, 0);
        assert_eq!(worker.manager.snapshot().selectable_nodes().count(), 0);
        let declared = &observed.node_metadata[&NodeId::new("provider-node").unwrap()];
        assert_eq!(declared.protocol.as_deref(), Some("direct"));
        assert_eq!(declared.source_subscription, None);
        drop(worker);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn uncached_subscription_replaces_its_own_inventory_at_capacity_after_restart() {
        let dir = directory("inventory");
        let mut worker = fixture(&dir).await;
        let config = &mut worker.configs[0];
        config.cache = None;
        // Mirror startup: install the effective graph before the first tick,
        // including the absence of a cache path for this source.
        worker.manager.reconcile(std::slice::from_ref(config));
        let owner = ControlSubscriptionId::new(config.id.as_str()).unwrap();
        let old = NodeId::new("provider-old").unwrap();
        let store = Arc::new(IngressControlStore::open(dir.join("control.sqlite")).unwrap());
        let mut service = IngressControlService::open(store.clone()).unwrap();
        service
            .reconcile_declarative_resources(
                1,
                [],
                [pathchord_ingress::SubscriptionSpec::try_from(&*config).unwrap()],
            )
            .unwrap();
        service
            .add_nodes((1..MAX_NODE_COUNT).map(|n| NodeId::new(format!("other-{n}")).unwrap()))
            .unwrap();
        service
            .add_subscription_nodes([(old.clone(), owner.clone())])
            .unwrap();
        service
            .complete_subscription_refresh(&owner, true, None)
            .unwrap();
        drop(service);
        let mut service = IngressControlService::open(store.clone()).unwrap();
        let policy = PolicyConfig {
            subscriptions: worker.configs.clone(),
            ..Default::default()
        };
        service.reconcile_policy_resources(1, &policy).unwrap();
        worker.control = Arc::new(tokio::sync::Mutex::new(
            LocalControlDispatcher::with_service(SystemProxyPlatform::current(), service),
        ));
        let mut schedule = Schedule::default();
        worker.advance(&mut schedule, None).await.unwrap();
        assert!(
            worker
                .control
                .lock()
                .await
                .service()
                .node_admin(&old)
                .is_some()
        );
        let refresh = schedule.jobs.join_next().await.unwrap().unwrap();
        worker.advance(&mut schedule, Some(refresh)).await.unwrap();
        let current = worker.manager.snapshot().nodes.keys().next().unwrap();
        let current = NodeId::new(current.as_str()).unwrap();
        let mut reopened = IngressControlService::open(store).unwrap();
        assert_eq!(
            reopened.current_snapshot().subscriptions[&owner].revision,
            2
        );
        assert_eq!(reopened.current_snapshot().nodes.len(), MAX_NODE_COUNT);
        assert!(reopened.node_admin(&old).is_none());
        assert_eq!(
            reopened
                .node_admin(&current)
                .unwrap()
                .subscription_owner
                .as_ref(),
            Some(&owner)
        );

        // Deleting the declaration offline must free the slot before the
        // replacement static declaration is checked.
        let replacement = NodeId::new("declared").unwrap();
        reopened
            .reconcile_declarative_resources(2, [replacement.clone()], [])
            .unwrap();
        assert!(reopened.node_admin(&current).is_none());
        assert!(reopened.node_admin(&replacement).is_some());
        assert_eq!(reopened.current_snapshot().nodes.len(), MAX_NODE_COUNT);
        drop(reopened);
        drop(worker);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn unrelated_edits_during_fetch_and_after_commit_preserve_source_publication() {
        let dir = directory("patch");
        let mut worker = fixture(&dir).await;
        let mut schedule = Schedule::default();
        worker.reconcile(&mut schedule).await.unwrap();
        let config = worker.configs[0].clone();
        let id = ControlSubscriptionId::new(config.id.as_str()).unwrap();
        let source = schedule.sources.get_mut(&config.id).unwrap();
        let epoch = source.epoch;
        let candidate = worker
            .manager
            .prepare_source_refresh(config.clone(), epoch, worker.registry.clone())
            .await;
        let control = Arc::clone(&worker.control);
        let unrelated = NodeId::new("unrelated").unwrap();
        control
            .lock()
            .await
            .service_mut()
            .add_node(unrelated.clone())
            .unwrap();
        let patch = async |n| {
            let mut dispatcher = control.lock().await;
            let generation = dispatcher.service().current_snapshot().generation;
            dispatcher
                .service_mut()
                .patch_node(
                    "test",
                    RequestId::new(n),
                    unrelated.clone(),
                    generation,
                    NodeAdminPatch {
                        add_tags: BTreeSet::from([format!("tag-{n}")]),
                        ..Default::default()
                    },
                )
                .unwrap();
        };
        patch(1).await;
        worker
            .finish_refresh(
                source,
                Refresh {
                    config,
                    epoch,
                    candidate,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            control.lock().await.service().snapshot().subscriptions[&id].revision,
            1
        );
        patch(2).await;
        worker.publish(&mut schedule).await.unwrap();
        let snapshot = control.lock().await.service().snapshot();
        assert_eq!(snapshot.subscriptions[&id].revision, 1);
        assert_eq!(snapshot.nodes[&unrelated].tags.len(), 2);
        assert_eq!(
            worker
                .dynamic_snapshot
                .read()
                .await
                .selectable_nodes()
                .count(),
            1
        );
        assert_eq!(worker.data_plane.transit_observations().await.len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn rapid_reenable_rejects_the_pre_disable_job_and_reschedules_even_with_unchanged_spec() {
        let dir = directory("epoch");
        let mut worker = fixture(&dir).await;
        let mut schedule = Schedule::default();
        worker.reconcile(&mut schedule).await.unwrap();
        let config = worker.configs[0].clone();
        let id = ControlSubscriptionId::new(config.id.as_str()).unwrap();
        let source = schedule.sources.get_mut(&config.id).unwrap();
        source.due = Instant::now() + Duration::from_secs(3600);
        let epoch = source.epoch;
        let candidate = worker
            .manager
            .prepare_source_refresh(config.clone(), epoch, worker.registry.clone())
            .await;
        let mut dispatcher = worker.control.lock().await;
        for (n, enabled) in [(1, false), (2, true)] {
            let generation = dispatcher.service().current_snapshot().generation;
            dispatcher
                .service_mut()
                .set_subscription_enabled("test", RequestId::new(n), generation, &id, enabled)
                .unwrap();
        }
        drop(dispatcher);
        worker
            .advance(
                &mut schedule,
                Some(Refresh {
                    config,
                    epoch,
                    candidate,
                }),
            )
            .await
            .unwrap();
        assert_eq!(
            worker
                .control
                .lock()
                .await
                .service()
                .snapshot()
                .subscriptions[&id]
                .revision,
            0
        );
        assert_eq!(schedule.jobs.len(), 1);
        let fresh = schedule.jobs.join_next().await.unwrap().unwrap();
        assert!(fresh.epoch > epoch);
        worker.advance(&mut schedule, Some(fresh)).await.unwrap();
        assert_eq!(
            worker
                .dynamic_snapshot
                .read()
                .await
                .selectable_nodes()
                .count(),
            1
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}

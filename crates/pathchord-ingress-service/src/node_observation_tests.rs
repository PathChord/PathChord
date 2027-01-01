use super::*;

pub(super) fn observation_test_plane() -> Arc<IngressDataPlane> {
    let policy = pathchord_policy::ValidatedPolicySnapshot::new(
        Generation::new(1),
        PolicyConfig {
            fallback: Some(FallbackAction::Reject),
            ..Default::default()
        },
    )
    .unwrap();
    Arc::new(
        IngressDataPlane::new(IngressDataPlaneConfig::new("test-ingress", None, policy)).unwrap(),
    )
}

pub(super) fn observation_test_control() -> Arc<tokio::sync::Mutex<LocalControlDispatcher>> {
    Arc::new(tokio::sync::Mutex::new(
        LocalControlDispatcher::with_service(
            SystemProxyPlatform::current(),
            IngressControlService::new(),
        ),
    ))
}

fn test_usage() -> pathchord_transit::SubscriptionUsage {
    pathchord_transit::SubscriptionUsage {
        upload_bytes: Some(12),
        download_bytes: Some(34),
        total_bytes: Some(1_000),
        expires_at: None,
        traffic_multiplier_basis_points: Some(10_000),
    }
}

fn test_probe() -> pathchord_ingress::TransitProbeObservation {
    pathchord_ingress::TransitProbeObservation {
        adapter_ready: true,
        state: TransitProbeState::Up,
        rtt_ms: Some(12),
        jitter_ms: Some(3),
        loss_ppm: Some(100),
        ..Default::default()
    }
}

pub(super) struct ObservationFetcher;

#[async_trait]
impl pathchord_transit::SubscriptionFetcher for ObservationFetcher {
    async fn fetch(
        &self,
        _: pathchord_transit::SubscriptionFetchRequest,
    ) -> Result<Vec<u8>, pathchord_transit::SubscriptionError> {
        Ok(b"proxies: [{name: node, type: http, server: 127.0.0.1, port: 8080}]".to_vec())
    }

    async fn fetch_document(
        &self,
        request: pathchord_transit::SubscriptionFetchRequest,
    ) -> Result<pathchord_transit::SubscriptionDocument, pathchord_transit::SubscriptionError> {
        Ok(pathchord_transit::SubscriptionDocument {
            body: self.fetch(request).await?,
            usage: Some(test_usage()),
        })
    }
}

pub(super) async fn observation_test_subscription()
-> (pathchord_policy::SubscriptionConfig, DynamicTransitSnapshot) {
    let subscription = pathchord_policy::SubscriptionConfig {
        id: pathchord_policy::SubscriptionId::new("provider"),
        enabled: true,
        source: pathchord_policy::SubscriptionSource {
            source_type: SubscriptionSourceType::Clash,
            url: "https://example.invalid/subscription".into(),
            credentials_ref: None,
            user_agent: None,
        },
        refresh: Default::default(),
        cache: None,
    };
    let mut manager = SubscriptionManager::new(
        Arc::new(ObservationFetcher),
        std::env::temp_dir(),
        BTreeSet::from(["http".to_owned()]),
    );
    assert!(matches!(
        manager.refresh(&subscription).await,
        RefreshOutcome::Published { .. }
    ));
    (subscription, manager.snapshot().clone())
}

pub(super) async fn declare_subscription(
    control: &Arc<tokio::sync::Mutex<LocalControlDispatcher>>,
    subscription: &pathchord_policy::SubscriptionConfig,
) -> u64 {
    let policy = PolicyConfig {
        subscriptions: vec![subscription.clone()],
        ..Default::default()
    };
    let mut dispatcher = control.lock().await;
    dispatcher
        .service_mut()
        .reconcile_policy_resources(1, &policy)
        .unwrap();
    dispatcher.service().snapshot().generation
}

#[tokio::test]
async fn probe_updates_skip_missing_nodes_at_capacity_and_keep_subscription_fields() {
    let control = observation_test_control();
    let plane = observation_test_plane();
    let dynamic = tokio::sync::RwLock::new(DynamicTransitSnapshot::default());
    let node = NodeId::new("node-0").unwrap();
    let diagnostic = pathchord_transit::NodeDiagnostic {
        code: pathchord_transit::NodeUnavailableReason::AdapterUnavailable,
        fields: Vec::new(),
        message: "test diagnostic".into(),
    };
    {
        let mut dispatcher = control.lock().await;
        let nodes = (0..pathchord_ingress::MAX_NODE_COUNT)
            .map(|index| NodeId::new(format!("node-{index}")).unwrap());
        dispatcher
            .service_mut()
            .reconcile_declarative_resources(1, nodes, [])
            .unwrap();
        dispatcher
            .service()
            .observation_handle()
            .set_node_metadata(
                node.clone(),
                Some("default".into()),
                Some("http".into()),
                Some("127.0.0.1:8080".into()),
                Some("provider".into()),
                BTreeMap::new(),
            )
            .unwrap();
        let mut previous = empty_node_observation();
        previous.diagnostic = Some(diagnostic.clone());
        previous.usage = Some(test_usage());
        dispatcher
            .service_mut()
            .set_node_observation(node.clone(), previous)
            .unwrap();
    }
    let fence = probe_observation_fence(&control, &plane, &dynamic).await;
    apply_probe_observations(
        &control,
        &plane,
        &dynamic,
        fence,
        BTreeMap::from([
            (
                pathchord_policy::TransitProxyId::new("node-0"),
                test_probe(),
            ),
            (
                pathchord_policy::TransitProxyId::new("missing"),
                test_probe(),
            ),
        ]),
    )
    .await
    .unwrap();
    let dispatcher = control.lock().await;
    assert_eq!(
        dispatcher.service().snapshot().nodes.len(),
        pathchord_ingress::MAX_NODE_COUNT
    );
    assert!(
        !dispatcher
            .service()
            .snapshot()
            .nodes
            .contains_key(&NodeId::new("missing").unwrap())
    );
    let observations = dispatcher.service().observation_snapshot();
    let observation = &observations.nodes[&node];
    assert_eq!(observation.rtt_ms, Some(12));
    assert_eq!(observation.diagnostic.as_ref(), Some(&diagnostic));
    assert_eq!(observation.usage, Some(test_usage()));
    assert_eq!(observation.state, NodeHealthState::Down);
}

#[tokio::test]
async fn subscription_sync_preserves_probes_and_probe_updates_preserve_diagnostic_and_usage() {
    let control = observation_test_control();
    let plane = observation_test_plane();
    let (subscription, snapshot) = observation_test_subscription().await;
    let generation = declare_subscription(&control, &subscription).await;
    let dynamic = tokio::sync::RwLock::new(snapshot.clone());
    let node = snapshot.nodes.values().next().unwrap();
    let id = NodeId::new(node.config.id.as_str()).unwrap();
    let policy = PolicyConfig::default();
    sync_control_nodes(
        &control,
        &policy,
        &snapshot,
        &BTreeMap::new(),
        std::slice::from_ref(&subscription),
        generation,
    )
    .await
    .unwrap();
    let fence = probe_observation_fence(&control, &plane, &dynamic).await;
    apply_probe_observations(
        &control,
        &plane,
        &dynamic,
        fence,
        BTreeMap::from([(node.config.id.clone(), test_probe())]),
    )
    .await
    .unwrap();
    let diagnostic = pathchord_transit::NodeDiagnostic {
        code: pathchord_transit::NodeUnavailableReason::AdapterUnavailable,
        fields: Vec::new(),
        message: "test diagnostic".into(),
    };
    sync_control_nodes(
        &control,
        &policy,
        &snapshot,
        &BTreeMap::from([(node.config.id.clone(), diagnostic.clone())]),
        std::slice::from_ref(&subscription),
        generation,
    )
    .await
    .unwrap();
    {
        let dispatcher = control.lock().await;
        let observations = dispatcher.service().observation_snapshot();
        let observation = &observations.nodes[&id];
        assert_eq!(observation.rtt_ms, Some(12));
        assert_eq!(observation.jitter_ms, Some(3));
        assert_eq!(observation.diagnostic.as_ref(), Some(&diagnostic));
        assert_eq!(observation.usage, Some(test_usage()));
    }
    let fence = probe_observation_fence(&control, &plane, &dynamic).await;
    apply_probe_observations(
        &control,
        &plane,
        &dynamic,
        fence,
        BTreeMap::from([(node.config.id.clone(), test_probe())]),
    )
    .await
    .unwrap();
    {
        let dispatcher = control.lock().await;
        let observations = dispatcher.service().observation_snapshot();
        let observation = &observations.nodes[&id];
        assert_eq!(observation.rtt_ms, Some(12));
        assert_eq!(observation.diagnostic.as_ref(), Some(&diagnostic));
        assert_eq!(observation.usage, Some(test_usage()));
        assert_eq!(observation.state, NodeHealthState::Down);
    }
    let mut replacement = snapshot.clone();
    replacement
        .nodes
        .get_mut(&node.config.id)
        .unwrap()
        .config
        .endpoint
        .port = 9090;
    sync_control_nodes(
        &control,
        &policy,
        &replacement,
        &BTreeMap::new(),
        std::slice::from_ref(&subscription),
        generation,
    )
    .await
    .unwrap();
    let dispatcher = control.lock().await;
    let observations = dispatcher.service().observation_snapshot();
    let observation = &observations.nodes[&id];
    assert_eq!(observation.rtt_ms, None);
    assert_eq!(observation.diagnostic, None);
    assert_eq!(observation.usage, Some(test_usage()));
}

#[tokio::test]
async fn rejected_dynamic_node_cannot_replace_static_metadata_or_probe_health() {
    let control = observation_test_control();
    let (subscription, snapshot) = observation_test_subscription().await;
    let node = snapshot.nodes.values().next().unwrap();
    let id = NodeId::new(node.config.id.as_str()).unwrap();
    let mut declared = node.config.clone();
    declared.source = None;
    declared.endpoint.port = 9090;
    let policy = PolicyConfig {
        transit_proxies: vec![declared],
        subscriptions: vec![subscription.clone()],
        ..Default::default()
    };
    let mut dispatcher = control.lock().await;
    dispatcher
        .service_mut()
        .reconcile_policy_resources(1, &policy)
        .unwrap();
    let generation = dispatcher.service().current_snapshot().generation;
    let diagnostics = BTreeMap::from([(
        node.config.id.clone(),
        pathchord_transit::NodeDiagnostic {
            code: pathchord_transit::NodeUnavailableReason::AdapterUnavailable,
            fields: Vec::new(),
            message: "static conflict".into(),
        },
    )]);
    let sync = |dispatcher: &mut LocalControlDispatcher| {
        sync_control_nodes_locked(
            dispatcher,
            &policy,
            &snapshot,
            &diagnostics,
            std::slice::from_ref(&subscription),
            generation,
        )
        .unwrap();
    };
    sync(&mut dispatcher);
    let mut healthy = empty_node_observation();
    healthy.state = NodeHealthState::Up;
    dispatcher
        .service_mut()
        .set_node_observation(id.clone(), healthy.clone())
        .unwrap();
    sync(&mut dispatcher);
    let observed = dispatcher.service().observation_snapshot();
    let metadata = &observed.node_metadata[&id];
    assert_eq!(metadata.endpoint.as_deref(), Some("127.0.0.1:9090"));
    assert_eq!(metadata.source_subscription, None);
    assert_eq!(observed.nodes[&id], healthy);
}

#[tokio::test]
async fn stale_subscription_registration_cannot_follow_deletion() {
    let control = observation_test_control();
    let (subscription, snapshot) = observation_test_subscription().await;
    let generation = declare_subscription(&control, &subscription).await;
    let node_id = NodeId::new(snapshot.nodes.values().next().unwrap().config.id.as_str()).unwrap();
    let mut dispatcher = control.lock().await;
    let registration = tokio::spawn({
        let control = Arc::clone(&control);
        let subscription = subscription.clone();
        let snapshot = snapshot.clone();
        async move {
            sync_control_nodes(
                &control,
                &PolicyConfig::default(),
                &snapshot,
                &BTreeMap::new(),
                &[subscription],
                generation,
            )
            .await
        }
    });
    tokio::task::yield_now().await;
    dispatcher
        .service_mut()
        .delete_subscription(
            "test",
            pathchord_core::RequestId::new(1),
            generation,
            &ControlSubscriptionId::new(subscription.id.as_str()).unwrap(),
        )
        .unwrap();
    let after_delete = dispatcher.service().snapshot().generation;
    drop(dispatcher);
    tokio::time::timeout(Duration::from_secs(2), registration)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    sync_control_nodes(
        &control,
        &PolicyConfig::default(),
        &snapshot,
        &BTreeMap::new(),
        std::slice::from_ref(&subscription),
        after_delete,
    )
    .await
    .unwrap();
    let mut replacement = subscription.clone();
    replacement.source.url = "https://example.invalid/replacement".into();
    let spec = pathchord_ingress::SubscriptionSpec::try_from(&replacement).unwrap();
    let replacement_generation = {
        let mut dispatcher = control.lock().await;
        dispatcher
            .service_mut()
            .add_subscription(
                "test",
                pathchord_core::RequestId::new(2),
                after_delete,
                spec,
            )
            .unwrap();
        dispatcher.service().snapshot().generation
    };
    sync_control_nodes(
        &control,
        &PolicyConfig::default(),
        &snapshot,
        &BTreeMap::new(),
        std::slice::from_ref(&subscription),
        replacement_generation,
    )
    .await
    .unwrap();
    let dispatcher = control.lock().await;
    assert!(!dispatcher.service().snapshot().nodes.contains_key(&node_id));
    assert!(
        !dispatcher
            .service()
            .observation_snapshot()
            .node_metadata
            .contains_key(&node_id)
    );
}

async fn publish_dynamic_transit(
    plane: &IngressDataPlane,
    manager: &mut SubscriptionManager,
) -> BTreeMap<pathchord_policy::TransitProxyId, pathchord_transit::NodeDiagnostic> {
    let ids = manager.snapshot().nodes.keys().cloned().collect();
    publish_dynamic_nodes(plane, manager, ids, &IngressControlService::new()).await
}

#[tokio::test]
async fn unchanged_refresh_keeps_verified_siblings_selectable_before_republication() {
    struct UnchangedFetcher;
    #[async_trait]
    impl pathchord_transit::SubscriptionFetcher for UnchangedFetcher {
        async fn fetch(
            &self,
            _: pathchord_transit::SubscriptionFetchRequest,
        ) -> Result<Vec<u8>, pathchord_transit::SubscriptionError> {
            Ok(b"proxies: [{name: node, type: http, server: 127.0.0.1, port: 8080}, {name: unsupported, type: ssr, server: 127.0.0.1, port: 1}]".to_vec())
        }
    }
    let (subscription, _) = observation_test_subscription().await;
    let mut manager = SubscriptionManager::new(
        Arc::new(UnchangedFetcher),
        std::env::temp_dir(),
        BTreeSet::from(["http".into()]),
    );
    manager.refresh(&subscription).await;
    let registry = AdapterRegistry::for_configs(
        Arc::new(FileTransitCredentialProvider::new(std::env::temp_dir()).unwrap()),
        Duration::from_secs(1),
        manager.snapshot().nodes.values().map(|node| &node.config),
    )
    .unwrap();
    let prepared = manager.snapshot().prepare_adapters(&registry).await;
    manager.commit_prepared_adapters(prepared).unwrap();
    let plane = observation_test_plane();
    assert!(
        publish_dynamic_transit(&plane, &mut manager)
            .await
            .is_empty()
    );
    let prior = manager.snapshot().clone();
    let old = prior.selectable_nodes().next().unwrap();
    let old_admission = prior.validated_admission(&old.config.id).unwrap();
    let control = observation_test_control();
    let generation = declare_subscription(&control, &subscription).await;
    let candidate = manager.prepare_refresh(&subscription, generation).await;
    let mut dispatcher = control.lock().await;
    let outcome = commit_subscription_refresh(
        &mut manager,
        candidate,
        generation,
        &mut dispatcher,
        &ControlSubscriptionId::new("provider").unwrap(),
        &plane,
        &registry,
        &EndpointProtection::new(&PolicyConfig::default()),
    )
    .await
    .unwrap();
    assert!(matches!(outcome, RefreshOutcome::Published { .. }));
    assert!(old_admission.matches_config(&old.config));
    assert_eq!(prior.selectable_nodes().count(), 1);
    assert_eq!(manager.snapshot().selectable_nodes().count(), 1);
    let retained = manager
        .snapshot()
        .validated_admission(&old.config.id)
        .unwrap();
    assert!(Arc::ptr_eq(&old_admission.adapter(), &retained.adapter()));
}

#[tokio::test]
async fn changed_connection_fences_only_its_node_and_routing_weight_reuses_the_adapter() {
    use std::collections::VecDeque;

    struct Documents(std::sync::Mutex<VecDeque<Vec<u8>>>);
    #[async_trait]
    impl pathchord_transit::SubscriptionFetcher for Documents {
        async fn fetch(
            &self,
            _: pathchord_transit::SubscriptionFetchRequest,
        ) -> Result<Vec<u8>, pathchord_transit::SubscriptionError> {
            Ok(self.0.lock().unwrap().pop_front().unwrap())
        }
    }

    let document = |port: u16, weight: u32| {
        format!("proxies: [{{name: moved, type: http, server: 127.0.0.1, port: {port}}}, {{name: sibling, type: http, server: 127.0.0.1, port: 9080, weight: {weight}}}]").into_bytes()
    };
    let (source, _) = observation_test_subscription().await;
    let mut other = source.clone();
    other.id = pathchord_policy::SubscriptionId::new("other-source");
    let mut manager = SubscriptionManager::new(
        Arc::new(Documents(std::sync::Mutex::new(VecDeque::from([
            document(8880, 100),
            b"proxies: [{name: untouched, type: http, server: 127.0.0.1, port: 9081}]".to_vec(),
            document(8881, 200),
        ])))),
        std::env::temp_dir(),
        BTreeSet::from(["http".into()]),
    );
    manager.refresh(&source).await;
    manager.refresh(&other).await;
    let registry = AdapterRegistry::native(
        Arc::new(FileTransitCredentialProvider::new(std::env::temp_dir()).unwrap()),
        Duration::from_secs(1),
    );
    manager
        .commit_prepared_adapters(manager.snapshot().prepare_adapters(&registry).await)
        .unwrap();
    let plane = observation_test_plane();
    assert!(
        publish_dynamic_transit(&plane, &mut manager)
            .await
            .is_empty()
    );
    let prior = manager.snapshot().clone();
    let id_for = |name: &str| {
        prior
            .nodes
            .iter()
            .find(|(_, node)| node.config.labels["source.name"] == name)
            .unwrap()
            .0
            .clone()
    };
    let moved = id_for("moved");
    let sibling = id_for("sibling");
    let untouched = id_for("untouched");
    let previous_sibling = prior.validated_admission(&sibling).unwrap();
    let control = observation_test_control();
    let generation = declare_subscription(&control, &source).await;
    let candidate = manager.prepare_refresh(&source, generation).await;
    let mut dispatcher = control.lock().await;
    assert!(matches!(
        commit_subscription_refresh(
            &mut manager,
            candidate,
            generation,
            &mut dispatcher,
            &ControlSubscriptionId::new(source.id.as_str()).unwrap(),
            &plane,
            &registry,
            &EndpointProtection::new(&PolicyConfig::default()),
        )
        .await
        .unwrap(),
        RefreshOutcome::Published { .. }
    ));
    assert!(prior.validated_adapter(&moved).is_none());
    assert!(!previous_sibling.matches_config(&prior.nodes[&sibling].config));
    assert!(previous_sibling.revocation().is_valid());
    assert!(Arc::ptr_eq(
        &previous_sibling.adapter(),
        &manager.snapshot().validated_adapter(&sibling).unwrap()
    ));
    assert!(Arc::ptr_eq(
        &prior.validated_adapter(&untouched).unwrap(),
        &manager.snapshot().validated_adapter(&untouched).unwrap()
    ));
    manager
        .commit_prepared_adapters(manager.snapshot().prepare_adapters(&registry).await)
        .unwrap();
    let changed: BTreeSet<_> = manager.snapshot().changed_nodes(&prior).cloned().collect();
    assert_eq!(changed, BTreeSet::from([moved, sibling.clone()]));
    assert!(
        publish_dynamic_nodes(&plane, &mut manager, changed, dispatcher.service())
            .await
            .is_empty()
    );
    assert_eq!(manager.snapshot().nodes[&sibling].config.weight, 200);
}

#[tokio::test]
async fn queued_refresh_preserves_last_good_nodes_and_backs_off_until_sqlite_recovers() {
    struct Fetcher {
        requests: tokio::sync::mpsc::UnboundedSender<tokio::time::Instant>,
        call: std::sync::atomic::AtomicUsize,
        resume: Arc<tokio::sync::Notify>,
    }
    #[async_trait]
    impl pathchord_transit::SubscriptionFetcher for Fetcher {
        async fn fetch(
            &self,
            _: pathchord_transit::SubscriptionFetchRequest,
        ) -> Result<Vec<u8>, pathchord_transit::SubscriptionError> {
            let call = self.call.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.requests.send(tokio::time::Instant::now()).unwrap();
            if call == 2 {
                self.resume.notified().await;
            }
            let port = if call == 0 { 8080 } else { 8081 };
            Ok(
                format!("proxies: [{{name: node, type: http, server: 127.0.0.1, port: {port}}}]")
                    .into_bytes(),
            )
        }
    }

    let directory = std::env::temp_dir().join(format!(
        "pathchord-storage-retry-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("control.db");
    let store = Arc::new(IngressControlStore::open(&path).unwrap());
    let control = Arc::new(tokio::sync::Mutex::new(
        LocalControlDispatcher::with_service(
            SystemProxyPlatform::current(),
            IngressControlService::open(store).unwrap(),
        ),
    ));
    let (mut source, _) = observation_test_subscription().await;
    source.refresh.backoff_seconds = 1;
    source.cache = Some(pathchord_policy::SubscriptionCache {
        path: "provider.snapshot".into(),
        max_age_seconds: 3600,
    });
    declare_subscription(&control, &source).await;
    let id = ControlSubscriptionId::new(source.id.as_str()).unwrap();
    let (requests, mut fetches) = tokio::sync::mpsc::unbounded_channel();
    let resume = Arc::new(tokio::sync::Notify::new());
    let mut manager = SubscriptionManager::new(
        Arc::new(Fetcher {
            requests,
            resume: resume.clone(),
            call: Default::default(),
        }),
        &directory,
        BTreeSet::from(["http".to_owned()]),
    );
    assert!(matches!(
        manager.refresh(&source).await,
        RefreshOutcome::Published { .. }
    ));
    fetches.recv().await.unwrap();
    {
        let mut dispatcher = control.lock().await;
        dispatcher
            .service_mut()
            .complete_subscription_refresh(&id, true, None)
            .unwrap();
        dispatcher
            .service_mut()
            .request_subscription_refresh("admin", pathchord_core::RequestId::new(1), &id)
            .unwrap();
    }
    let revision = control.lock().await.service().snapshot().subscriptions[&id].revision;
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER reject_refresh BEFORE UPDATE OF revision ON subscriptions
        WHEN NEW.revision > OLD.revision BEGIN SELECT RAISE(FAIL, 'injected store failure'); END;",
    )
    .unwrap();
    let registry = Arc::new(
        AdapterRegistry::for_configs(
            Arc::new(FileTransitCredentialProvider::new(&directory).unwrap()),
            Duration::from_secs(1),
            manager.snapshot().nodes.values().map(|node| &node.config),
        )
        .unwrap(),
    );
    manager
        .commit_prepared_adapters(manager.snapshot().prepare_adapters(&registry).await)
        .unwrap();
    let plane = observation_test_plane();
    publish_dynamic_transit(&plane, &mut manager).await;
    let published = Arc::new(tokio::sync::RwLock::new(manager.snapshot().clone()));
    let (shutdown, stopping) = tokio::sync::watch::channel(false);
    let worker = SubscriptionWorker {
        manager,
        configs: vec![source],
        registry,
        data_plane: plane,
        control: control.clone(),
        adapter_diagnostics: BTreeMap::new(),
        reload: ConfigReloadHandle::from_yaml(
            include_str!("../../../examples/ingress-direct.yaml"),
            1,
        )
        .unwrap(),
        protection: EndpointProtection::new(&PolicyConfig::default()),
        dynamic_snapshot: published.clone(),
    };
    let verify = async {
        let first = fetches.recv().await.unwrap();
        let retry = fetches.recv().await.unwrap();
        assert!(retry.duration_since(first) >= Duration::from_secs(1));
        {
            let dispatcher = control.lock().await;
            assert_eq!(
                dispatcher.service().next_queued_subscription_refresh(),
                Some(id.clone())
            );
            assert_eq!(
                dispatcher.service().snapshot().subscriptions[&id].revision,
                revision
            );
        }
        assert_eq!(
            published
                .read()
                .await
                .selectable_nodes()
                .next()
                .unwrap()
                .config
                .endpoint
                .port,
            8080
        );
        db.execute_batch("DROP TRIGGER reject_refresh").unwrap();
        resume.notify_one();
        loop {
            let dispatcher = control.lock().await;
            if dispatcher.service().snapshot().subscriptions[&id].revision > revision
                && published
                    .read()
                    .await
                    .selectable_nodes()
                    .any(|node| node.config.endpoint.port == 8081)
            {
                assert!(
                    dispatcher
                        .service()
                        .next_queued_subscription_refresh()
                        .is_none()
                );
                break;
            }
            drop(dispatcher);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        shutdown.send(true).unwrap();
    };
    tokio::time::timeout(Duration::from_secs(15), async {
        let wake = tokio::sync::Notify::new();
        let (result, ()) = tokio::join!(worker.run(stopping, Some(&wake)), verify);
        result.unwrap();
    })
    .await
    .expect("bounded retry and recovery");
    drop(db);
    drop(control);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn rejected_refresh_restores_the_previous_verified_adapter() {
    use std::collections::VecDeque;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct SequenceFetcher(std::sync::Mutex<VecDeque<Vec<u8>>>);
    #[async_trait]
    impl pathchord_transit::SubscriptionFetcher for SequenceFetcher {
        async fn fetch(
            &self,
            _: pathchord_transit::SubscriptionFetchRequest,
        ) -> Result<Vec<u8>, pathchord_transit::SubscriptionError> {
            Ok(self.0.lock().unwrap().pop_front().unwrap())
        }
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let proxy = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(stream.read_u8().await.unwrap());
        }
        let text = String::from_utf8(header).unwrap();
        let expected = base64::engine::general_purpose::STANDARD.encode("old:secret");
        assert!(text.contains(&format!("Proxy-Authorization: Basic {expected}\r\n")));
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let mut payload = [0; 4];
        stream.read_exact(&mut payload).await.unwrap();
        stream.write_all(&payload).await.unwrap();
    });
    let document = |user: &str| {
        format!("proxies: [{{name: node, type: http, server: 127.0.0.1, port: {port}, username: {user}, password: secret}}]").into_bytes()
    };
    let subscription = pathchord_policy::SubscriptionConfig {
        id: pathchord_policy::SubscriptionId::new("provider"),
        enabled: true,
        source: pathchord_policy::SubscriptionSource {
            source_type: SubscriptionSourceType::Clash,
            url: "https://example.invalid/subscription".into(),
            credentials_ref: None,
            user_agent: None,
        },
        refresh: Default::default(),
        cache: None,
    };
    let mut manager = SubscriptionManager::new(
        Arc::new(SequenceFetcher(std::sync::Mutex::new(VecDeque::from([
            document("old"),
            document("other"),
            document("new"),
        ])))),
        std::env::temp_dir(),
        BTreeSet::from(["http".into()]),
    );
    assert!(matches!(
        manager.refresh(&subscription).await,
        RefreshOutcome::Published { .. }
    ));
    let registry = AdapterRegistry::for_configs(
        Arc::new(FileTransitCredentialProvider::new(std::env::temp_dir()).unwrap()),
        Duration::from_secs(1),
        manager.snapshot().nodes.values().map(|node| &node.config),
    )
    .unwrap();
    let prepared = manager.snapshot().prepare_adapters(&registry).await;
    manager.commit_prepared_adapters(prepared).unwrap();
    let prior = manager.snapshot().clone();
    let policy = pathchord_policy::ValidatedPolicySnapshot::new(
        Generation::new(1),
        PolicyConfig {
            proxy_rules: vec![pathchord_policy::ProxyRule {
                id: pathchord_policy::RuleId::new("proxy"),
                matches: Default::default(),
                require: Default::default(),
                select: pathchord_policy::ProxySelection::Any,
            }],
            fallback: Some(FallbackAction::Reject),
            ..Default::default()
        },
    )
    .unwrap();
    let plane = IngressDataPlane::new(IngressDataPlaneConfig::new("test", None, policy)).unwrap();
    assert!(
        publish_dynamic_transit(&plane, &mut manager)
            .await
            .is_empty()
    );
    let mut other = subscription.clone();
    other.id = pathchord_policy::SubscriptionId::new("other");
    other.source.url = "https://example.invalid/other".into();
    assert!(matches!(
        manager.refresh(&other).await,
        RefreshOutcome::Published { .. }
    ));
    plane
        .initialize_subscription_visibility("other", false)
        .await;
    let candidate = manager.prepare_refresh(&subscription, 0).await;
    let mut dispatcher = LocalControlDispatcher::with_service(
        SystemProxyPlatform::current(),
        IngressControlService::new(),
    );
    let result = commit_subscription_refresh(
        &mut manager,
        candidate,
        0,
        &mut dispatcher,
        &ControlSubscriptionId::new("provider").unwrap(),
        &plane,
        &registry,
        &EndpointProtection::new(&PolicyConfig::default()),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(prior.selectable_nodes().count(), 0);
    assert_eq!(manager.snapshot().selectable_nodes().count(), 1);
    let other_node = manager
        .snapshot()
        .nodes
        .values()
        .find(|node| node.source_subscription == other.id)
        .expect("the other subscription candidate remains present");
    assert_eq!(other_node.state, DynamicNodeState::Pending);
    let context = pathchord_ingress::ConnectionContext {
        flow_tags: BTreeSet::new(),
        listener_id: pathchord_ingress::ListenerId::new("test"),
        source: "127.0.0.1:1234".parse().unwrap(),
        authentication_identity: None,
        process: None,
        protocol: FlowProtocol::Tcp,
        connection_id: None,
        target: TargetAddress {
            host: TargetHost::Hostname("target.test".into()),
            port: 443,
        },
    };
    let mut stream = plane.open_tcp(&context).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping");
    proxy.await.unwrap();
}

#[tokio::test]
async fn static_node_conflict_revokes_dynamic_admission_and_reports_safe_diagnostic() {
    let (subscription, _) = observation_test_subscription().await;
    let mut manager = SubscriptionManager::new(
        Arc::new(ObservationFetcher),
        std::env::temp_dir(),
        BTreeSet::from(["http".into()]),
    );
    manager.refresh(&subscription).await;
    let registry = AdapterRegistry::for_configs(
        Arc::new(FileTransitCredentialProvider::new(std::env::temp_dir()).unwrap()),
        Duration::from_secs(1),
        manager.snapshot().nodes.values().map(|node| &node.config),
    )
    .unwrap();
    let prepared = manager.snapshot().prepare_adapters(&registry).await;
    manager.commit_prepared_adapters(prepared).unwrap();
    let old = manager.snapshot().clone();
    let node = old.selectable_nodes().next().unwrap();
    let mut static_node = node.config.clone();
    static_node.source = None;
    let policy = pathchord_policy::ValidatedPolicySnapshot::new(
        Generation::new(1),
        PolicyConfig {
            transit_proxies: vec![static_node],
            fallback: Some(FallbackAction::Reject),
            ..Default::default()
        },
    )
    .unwrap();
    let plane = IngressDataPlane::new(IngressDataPlaneConfig::new("test", None, policy)).unwrap();
    let diagnostics = publish_dynamic_transit(&plane, &mut manager).await;
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(manager.snapshot().selectable_nodes().count(), 0);
    assert_eq!(old.selectable_nodes().count(), 0);
    assert!(
        diagnostics
            .values()
            .all(|diagnostic| !diagnostic.message.contains("8080"))
    );
}

#[tokio::test]
async fn stale_probe_cannot_revive_removed_or_replaced_node() {
    let control = observation_test_control();
    let plane = observation_test_plane();
    let dynamic = tokio::sync::RwLock::new(DynamicTransitSnapshot::default());
    let node = NodeId::new("node").unwrap();
    {
        let mut dispatcher = control.lock().await;
        dispatcher.service_mut().add_node(node.clone()).unwrap();
        dispatcher
            .service()
            .observation_handle()
            .set_node_metadata(
                node.clone(),
                Some("default".into()),
                Some("http".into()),
                Some("old:8080".into()),
                Some("old-source".into()),
                BTreeMap::new(),
            )
            .unwrap();
    }
    let stale = probe_observation_fence(&control, &plane, &dynamic).await;
    {
        let mut dispatcher = control.lock().await;
        dispatcher.service_mut().remove_node(&node).unwrap();
    }
    apply_probe_observations(
        &control,
        &plane,
        &dynamic,
        stale,
        BTreeMap::from([(pathchord_policy::TransitProxyId::new("node"), test_probe())]),
    )
    .await
    .unwrap();
    {
        let dispatcher = control.lock().await;
        assert!(!dispatcher.service().snapshot().nodes.contains_key(&node));
        assert!(
            !dispatcher
                .service()
                .observation_snapshot()
                .nodes
                .contains_key(&node)
        );
    }
    {
        let mut dispatcher = control.lock().await;
        dispatcher.service_mut().add_node(node.clone()).unwrap();
    }
    let stale = probe_observation_fence(&control, &plane, &dynamic).await;
    {
        let dispatcher = control.lock().await;
        dispatcher
            .service()
            .observation_handle()
            .set_node_metadata(
                node.clone(),
                Some("default".into()),
                Some("http".into()),
                Some("new:8080".into()),
                Some("new-source".into()),
                BTreeMap::new(),
            )
            .unwrap();
    }
    apply_probe_observations(
        &control,
        &plane,
        &dynamic,
        stale,
        BTreeMap::from([(pathchord_policy::TransitProxyId::new("node"), test_probe())]),
    )
    .await
    .unwrap();
    assert!(
        !control
            .lock()
            .await
            .service()
            .observation_snapshot()
            .nodes
            .contains_key(&node)
    );
    // A refresh may replace credentials while leaving visible metadata the
    // same. Its dynamic generation must also fence the old probe result.
    let stale = probe_observation_fence(&control, &plane, &dynamic).await;
    dynamic.write().await.generation += 1;
    apply_probe_observations(
        &control,
        &plane,
        &dynamic,
        stale,
        BTreeMap::from([(pathchord_policy::TransitProxyId::new("node"), test_probe())]),
    )
    .await
    .unwrap();
    assert!(
        !control
            .lock()
            .await
            .service()
            .observation_snapshot()
            .nodes
            .contains_key(&node)
    );
}

#[tokio::test]
async fn malformed_subscription_metadata_is_isolated_on_refresh_and_cache_restore() {
    struct Mixed;
    #[async_trait]
    impl pathchord_transit::SubscriptionFetcher for Mixed {
        async fn fetch(
            &self,
            _: pathchord_transit::SubscriptionFetchRequest,
        ) -> Result<Vec<u8>, pathchord_transit::SubscriptionError> {
            Ok(format!(
                r#"proxies:
  - {{name: good, type: http, server: localhost, port: 8080}}
  - {{name: badhost, type: http, server: {}, port: 443}}
  - {{name: badtype, type: {}, server: localhost, port: 443}}
  - {{name: badchar, type: http, server: "bad\nhost", port: 443}}
"#,
                "h".repeat(260),
                "p".repeat(257)
            )
            .into_bytes())
        }
    }
    let dir = std::env::temp_dir().join(format!(
        "pathchord-mixed-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let (mut source, _) = observation_test_subscription().await;
    source.cache = Some(pathchord_policy::SubscriptionCache {
        path: "mixed.json".into(),
        max_age_seconds: 3600,
    });
    let manager =
        || SubscriptionManager::new(Arc::new(Mixed), &dir, BTreeSet::from(["http".into()]));
    let mut live = manager();
    assert!(matches!(
        live.refresh(&source).await,
        RefreshOutcome::Published { .. }
    ));
    let path = dir.join("mixed.json");
    let encoded = std::fs::read_to_string(&path).unwrap();
    assert!(!encoded.contains(&"h".repeat(260)));
    assert!(!encoded.contains(&"p".repeat(257)));
    // Older compacted snapshots retained invalid raw endpoints.
    let legacy = encoded.replacen("invalid.invalid", &"h".repeat(260), 1);
    assert_ne!(legacy, encoded);
    std::fs::write(&path, legacy).unwrap();
    let mut restored = manager();
    restored.load_cache(&source).await.unwrap();
    for snapshot in [live.snapshot(), restored.snapshot()] {
        assert_eq!(snapshot.nodes.len(), 4);
        let control = observation_test_control();
        let generation = declare_subscription(&control, &source).await;
        let mut dispatcher = control.lock().await;
        sync_control_nodes_locked(
            &mut dispatcher,
            &PolicyConfig::default(),
            snapshot,
            &BTreeMap::new(),
            std::slice::from_ref(&source),
            generation,
        )
        .unwrap();
        let observed = dispatcher.service().observation_snapshot();
        for (id, node) in &snapshot.nodes {
            let id = NodeId::new(id.as_str()).unwrap();
            let metadata = &observed.node_metadata[&id];
            if node.config.endpoint.port == 8080 {
                assert_eq!(metadata.endpoint.as_deref(), Some("localhost:8080"));
                assert!(observed.nodes[&id].diagnostic.is_none());
            } else {
                assert!(matches!(node.state, DynamicNodeState::Unavailable(_)));
                assert_eq!(observed.nodes[&id].state, NodeHealthState::Down);
                assert_eq!(
                    observed.nodes[&id].diagnostic.as_ref().unwrap().code,
                    pathchord_transit::NodeUnavailableReason::InvalidNode
                );
                assert!(metadata.endpoint.as_ref().unwrap().len() <= 261);
            }
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn malformed_subscription_metadata_does_not_leave_stale_observations() {
    let (source, mut snapshot) = observation_test_subscription().await;
    let control = observation_test_control();
    let generation = declare_subscription(&control, &source).await;
    let mut dispatcher = control.lock().await;
    let sync = |dispatcher: &mut LocalControlDispatcher, snapshot: &DynamicTransitSnapshot| {
        sync_control_nodes_locked(
            dispatcher,
            &PolicyConfig::default(),
            snapshot,
            &BTreeMap::new(),
            std::slice::from_ref(&source),
            generation,
        )
        .unwrap();
    };
    sync(&mut dispatcher, &snapshot);
    let node = snapshot.nodes.values_mut().next().unwrap();
    let id = NodeId::new(node.config.id.as_str()).unwrap();
    assert!(
        dispatcher
            .service()
            .observation_snapshot()
            .node_metadata
            .contains_key(&id)
    );
    node.config.labels.insert("bad".into(), "x".repeat(257));
    sync(&mut dispatcher, &snapshot);
    let observed = dispatcher.service().observation_snapshot();
    assert!(!observed.node_metadata.contains_key(&id));
    assert_eq!(observed.nodes[&id].state, NodeHealthState::Down);
    assert_eq!(
        observed.nodes[&id].diagnostic.as_ref().unwrap().fields,
        ["metadata"]
    );
}

#[tokio::test]
async fn only_explicit_user_declarations_get_legacy_egress_trust() {
    let root = tempfile::tempdir().unwrap();
    let document = include_str!("../../../examples/ingress-egress.yaml")
        .replace("REPLACE_WITH_EGRESS_PUBLIC_KEY", &"A".repeat(43));
    let (egress, others) = document.split_once("---\n").unwrap();
    let manual = root.path().join("managed.yaml");
    std::fs::write(&manual, egress).unwrap();
    std::fs::write(root.path().join("role.yaml"), others).unwrap();
    let source = ConfigurationSource::bind(root.path().to_owned())
        .await
        .unwrap();
    let expected = pathchord_policy::KubeConfig::from_yaml(&document)
        .unwrap()
        .into_policy_config()
        .unwrap()
        .egresses;
    assert!(
        generated_egresses(&source, &expected, &[])
            .await
            .unwrap()
            .is_empty()
    );
    let dir = root.path().join("synced/default/egress");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::rename(&manual, dir.join("exit.yaml")).unwrap();
    assert_eq!(
        generated_egresses(&source, &expected, &[]).await.unwrap(),
        BTreeSet::from(["exit".to_string()])
    );
    let mut wrong = expected;
    wrong[0].public_key = "changed".into();
    assert!(generated_egresses(&source, &wrong, &[]).await.is_err());
}

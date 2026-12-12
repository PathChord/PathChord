use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use pathchord_control::{
    ErrorCode, RequestEnvelope, ResponseEnvelope, SharedManagementDispatcher, WebBearerToken,
    WebGateway, WebGatewayConfig, WebGatewayError,
};
use pathchord_core::{SessionId, StreamId, management::ManagementDispatcher};
use pathchord_ingress::{
    ConnectionObservation, ConnectionState, FakePlatformProxyAdapter, ListenerDescriptor,
    ListenerId, ListenerKind, LocalControlDispatcher, NodeId, ProcessMetadataRequest,
    SystemProxyPlatform,
};
use reqwest::{
    Client, StatusCode,
    header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE},
};
use serde_json::{Value, json};
use tokio::sync::{Mutex, oneshot};

struct RunningGateway {
    address: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<Result<(), WebGatewayError>>,
}

impl RunningGateway {
    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.address, path)
    }

    async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        self.task.await.unwrap().unwrap();
    }
}

fn dispatcher() -> SharedManagementDispatcher<LocalControlDispatcher> {
    let mut dispatcher = LocalControlDispatcher::with_platform_proxy(
        SystemProxyPlatform::Windows,
        Arc::new(FakePlatformProxyAdapter::new()),
    );
    dispatcher
        .service_mut()
        .add_node(NodeId::new("node-1").unwrap())
        .unwrap();
    dispatcher
        .service_mut()
        .register_listener(ListenerDescriptor {
            id: ListenerId::new("local-http"),
            kind: ListenerKind::Http,
            bind: Some("127.0.0.1:8080".parse().unwrap()),
            interface: None,
            address: None,
            mtu: None,
            flow_tags: std::collections::BTreeSet::new(),
            process_metadata: ProcessMetadataRequest::default(),
            allowed_sources: vec!["127.0.0.1/32".into()],
            authentication_required: false,
        });
    dispatcher
        .service_mut()
        .set_connection_observation(ConnectionObservation {
            connection_id: "connection-1".into(),
            session_id: Some(SessionId::new(1)),
            stream_id: Some(StreamId::try_from(1).unwrap()),
            state: ConnectionState::Open,
            bytes_sent: 10,
            bytes_received: 20,
            target_kind: None,
            protocol: None,
            opened_at_ms: None,
            closed_at_ms: None,
            close_reason: None,
            target_display: Some("private.example.test:443".into()),
        })
        .unwrap();
    Arc::new(Mutex::new(dispatcher))
}

async fn start<D>(
    config: WebGatewayConfig,
    dispatcher: SharedManagementDispatcher<D>,
) -> RunningGateway
where
    D: ManagementDispatcher,
{
    let gateway = WebGateway::bind(config, dispatcher).await.unwrap();
    let address = gateway.local_addr().unwrap();
    let (shutdown, signal) = oneshot::channel();
    let task = tokio::spawn(gateway.run_until_shutdown(async move {
        let _ = signal.await;
    }));
    RunningGateway {
        address,
        shutdown: Some(shutdown),
        task,
    }
}

async fn json(response: reqwest::Response) -> Value {
    response.json::<Value>().await.unwrap()
}

#[tokio::test]
async fn serves_assets_resources_and_redacts_connection_targets() {
    let gateway = start(WebGatewayConfig::default(), dispatcher()).await;
    let client = Client::new();
    let index = client.get(gateway.url("/")).send().await.unwrap();
    assert_eq!(index.status(), StatusCode::OK);
    assert!(index.headers().get(CONTENT_SECURITY_POLICY).is_some());
    assert!(index.text().await.unwrap().contains("PathChord Console"));

    for path in [
        "/api/v1/status",
        "/api/v1/nodes",
        "/api/v1/sessions",
        "/api/v1/connections",
        "/api/v1/listeners",
        "/api/v1/subscriptions",
        "/api/v1/metrics/snapshot",
        "/api/v1/system-proxy",
    ] {
        assert_eq!(
            client.get(gateway.url(path)).send().await.unwrap().status(),
            StatusCode::OK,
            "resource {path}"
        );
    }
    let connections = json(
        client
            .get(gateway.url("/api/v1/connections"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(connections["result"]["items"][0]["target"], Value::Null);
    assert_eq!(
        connections["result"]["items"][0]["target_redaction_reason"],
        "capability_required"
    );
    gateway.stop().await;
}

#[tokio::test]
async fn prometheus_export_uses_the_gateway_authentication_and_metric_capability() {
    let gateway = start(
        WebGatewayConfig {
            bearer_token: Some(WebBearerToken::new("scrape-token-secret".to_owned())),
            ..WebGatewayConfig::default()
        },
        dispatcher(),
    )
    .await;
    let client = Client::new();
    assert_eq!(
        client
            .get(gateway.url("/metrics"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let response = client
        .get(gateway.url("/metrics"))
        .bearer_auth("scrape-token-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers()[CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/plain; version=0.0.4")
    );
    let text = response.text().await.unwrap();
    // This fixture has a listener observation and no Session producer.
    assert!(
        text.contains(
            "# TYPE pathchord_target_connections gauge\npathchord_target_connections 1\n"
        )
    );
    assert!(
        !text
            .lines()
            .any(|line| line.starts_with("pathchord_active_sessions "))
    );
    assert!(!text.contains("scrape-token-secret"));
    gateway.stop().await;
    let gateway = start(
        WebGatewayConfig {
            actor_capabilities: BTreeSet::from(["status:read".to_owned()]),
            ..WebGatewayConfig::default()
        },
        dispatcher(),
    )
    .await;
    assert_eq!(
        client
            .get(gateway.url("/metrics"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    gateway.stop().await;
}

#[tokio::test]
async fn mutation_preserves_generation_request_id_and_idempotency() {
    let gateway = start(WebGatewayConfig::default(), dispatcher()).await;
    let client = Client::new();
    let request = || {
        client
            .patch(gateway.url("/api/v1/nodes/node-1/labels"))
            .header("x-request-id", "same-request")
            .header("x-pathchord-generation", "0")
            .json(&json!({"set": {"admin.region": "jp"}, "remove": []}))
    };
    let first = request().send().await.unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let first = json(first).await;
    assert_eq!(first["request_id"], "same-request");
    assert_eq!(first["result"]["applied_generation"]["value"], 1);

    let replay = request().send().await.unwrap();
    assert_eq!(replay.status(), StatusCode::OK);
    let nodes = json(
        client
            .get(gateway.url("/api/v1/nodes"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        nodes["result"]["items"][0]["admin"]["labels"]["admin.region"],
        "jp"
    );
    gateway.stop().await;
}

#[tokio::test]
async fn namespaced_node_ids_round_trip_through_encoded_resource_urls() {
    let shared = dispatcher();
    let ids: Vec<_> = ["tenant-a", "tenant-b"]
        .into_iter()
        .map(|namespace| pathchord_policy::TransitProxyId::in_namespace(namespace, "shared"))
        .collect();
    for id in &ids {
        shared
            .lock()
            .await
            .service_mut()
            .add_node(NodeId::new(id.as_str()).unwrap())
            .unwrap();
    }
    let generation = shared.lock().await.service().snapshot().generation;
    let gateway = start(WebGatewayConfig::default(), shared).await;
    let client = Client::new();
    let node_url = |id: &pathchord_policy::TransitProxyId| {
        let mut url = url::Url::parse(&gateway.url("/api/v1/nodes")).unwrap();
        url.path_segments_mut().unwrap().push(id.as_str());
        url
    };
    let alpha = json(client.get(node_url(&ids[0])).send().await.unwrap()).await;
    assert_eq!(alpha["result"]["id"], ids[0].as_str());
    assert_eq!(alpha["result"]["name"], "shared");
    assert_eq!(alpha["result"]["namespace"], "tenant-a");
    let mut labels = node_url(&ids[0]);
    labels.path_segments_mut().unwrap().push("labels");
    let response = client
        .patch(labels)
        .header("x-request-id", "namespaced-node-patch")
        .header("x-pathchord-generation", generation.to_string())
        .json(&json!({"set": {"admin.region": "jp"}, "remove": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let alpha = json(client.get(node_url(&ids[0])).send().await.unwrap()).await;
    let beta = json(client.get(node_url(&ids[1])).send().await.unwrap()).await;
    assert_eq!(alpha["result"]["admin"]["labels"]["admin.region"], "jp");
    assert_eq!(
        beta["result"]["admin"]["labels"]["admin.region"],
        Value::Null
    );
    assert_eq!(beta["result"]["namespace"], "tenant-b");
    gateway.stop().await;
}

async fn read_sse_until(mut response: reqwest::Response, needle: &str) -> String {
    let mut received = String::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(chunk) = response.chunk().await.unwrap() {
            received.push_str(&String::from_utf8_lossy(&chunk));
            if received.contains(needle) {
                return;
            }
        }
    })
    .await
    .expect("SSE event timeout");
    received
}

#[tokio::test]
async fn sse_rejects_missing_metric_capability_before_opening_a_stream() {
    let gateway = start(
        WebGatewayConfig {
            actor_capabilities: BTreeSet::from(["status:read".to_owned()]),
            max_sse_clients: 1,
            ..WebGatewayConfig::default()
        },
        dispatcher(),
    )
    .await;
    let client = Client::new();
    // Repeated denied subscriptions must release their client permit.
    for _ in 0..2 {
        let response = client
            .get(gateway.url("/api/v1/events"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(json(response).await["error"]["code"], "CAPABILITY_DENIED");
    }
    gateway.stop().await;
}

#[derive(Clone, Copy, Debug)]
enum RecoveryFault {
    None,
    Metrics,
    ResourcePage,
    MissingItems,
    MissingToken,
    InvalidToken,
    RepeatedToken,
    PaginationLimit,
    HiddenAfterPage,
}

#[derive(Default)]
struct RecoveryQueries {
    events: usize,
    metrics: usize,
    nodes: usize,
}

fn recovery_dispatcher(
    fault: RecoveryFault,
) -> (
    SharedManagementDispatcher<impl ManagementDispatcher>,
    Arc<StdMutex<RecoveryQueries>>,
) {
    let mut inner = Arc::try_unwrap(dispatcher())
        .expect("exclusive dispatcher")
        .into_inner();
    let queries = Arc::new(StdMutex::new(RecoveryQueries::default()));
    let recorded = queries.clone();
    let controlled = move |request: RequestEnvelope| {
        // Retain canonical actor checks and redaction while injecting only
        // the response needed to exercise recovery, including pagination.
        let mut authorization = request.clone();
        authorization.body = json!({});
        let authorized = inner.dispatch(authorization);
        if !authorized.ok {
            return authorized;
        }
        let success = |value| {
            ResponseEnvelope::success(
                request.request_id.clone(),
                authorized.observed_generation.clone(),
                value,
            )
        };
        let failure = |code| {
            ResponseEnvelope::failure(
                request.request_id.clone(),
                authorized.observed_generation.clone(),
                pathchord_core::management::ErrorBody {
                    code,
                    message: "injected snapshot query failure".into(),
                    details: None,
                },
            )
        };
        let mut queries = recorded.lock().unwrap();
        match request.operation.as_str() {
            "events.subscribe" => {
                queries.events += 1;
                return match queries.events {
                    1 => {
                        success(json!({"items": [], "reset_required": true, "latest_event_id": 42}))
                    }
                    2 => success(
                        json!({"items": [{"id":43, "type":"node.changed", "resource_id":"delta-after-failed-recovery"}], "reset_required":false, "latest_event_id":43}),
                    ),
                    _ => failure(ErrorCode::PersistenceUnavailable),
                };
            }
            "metrics.snapshot" => {
                queries.metrics += 1;
                if matches!(fault, RecoveryFault::Metrics) && queries.metrics == 1 {
                    return failure(ErrorCode::PersistenceUnavailable);
                }
            }
            "nodes.list" => {
                queries.nodes += 1;
                match fault {
                    RecoveryFault::ResourcePage | RecoveryFault::HiddenAfterPage => {
                        return if queries.nodes == 1 {
                            success(
                                json!({"items":[{"id":"must-not-expose-partial-node"}], "next_page_token":"second-page"}),
                            )
                        } else {
                            failure(if matches!(fault, RecoveryFault::HiddenAfterPage) {
                                ErrorCode::CapabilityDenied
                            } else {
                                ErrorCode::PersistenceUnavailable
                            })
                        };
                    }
                    RecoveryFault::MissingItems => return success(json!({})),
                    RecoveryFault::MissingToken => return success(json!({"items": []})),
                    RecoveryFault::InvalidToken => {
                        return success(json!({"items":[], "next_page_token":17}));
                    }
                    RecoveryFault::RepeatedToken => {
                        return success(json!({"items":[], "next_page_token":"repeated-page"}));
                    }
                    RecoveryFault::PaginationLimit => {
                        return success(
                            json!({"items":[], "next_page_token":format!("page-{}", queries.nodes)}),
                        );
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        inner.dispatch(request)
    };
    (Arc::new(Mutex::new(controlled)), queries)
}

#[tokio::test]
async fn sse_gap_query_failures_end_without_acknowledging_recovery_and_release_client_permits() {
    for fault in [
        RecoveryFault::Metrics,
        RecoveryFault::ResourcePage,
        RecoveryFault::MissingItems,
        RecoveryFault::MissingToken,
        RecoveryFault::InvalidToken,
        RecoveryFault::RepeatedToken,
        RecoveryFault::PaginationLimit,
    ] {
        let (dispatcher, queries) = recovery_dispatcher(fault);
        let gateway = start(
            WebGatewayConfig {
                max_sse_clients: 1,
                event_poll_interval: Duration::from_millis(1),
                ..WebGatewayConfig::default()
            },
            dispatcher,
        )
        .await;
        let client = Client::new();
        let response = client
            .get(gateway.url("/api/v1/events"))
            .header("last-event-id", "9999")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = tokio::time::timeout(Duration::from_secs(3), response.text())
            .await
            .expect("failed recovery must end the stream")
            .unwrap();
        assert!(
            !body.contains("event: metrics.snapshot"),
            "failed recovery must not publish a partial snapshot: {fault:?}"
        );
        assert!(
            !body.contains("\"resources\""),
            "incomplete recovery emitted: {fault:?}"
        );
        assert!(
            !body.contains("id: 42"),
            "recovery cursor acknowledged: {fault:?}"
        );
        assert!(
            !body.contains("delta-after-failed-recovery"),
            "delta followed failed recovery: {fault:?}"
        );
        assert_eq!(
            queries.lock().unwrap().events,
            1,
            "events polled after failed recovery: {fault:?}"
        );

        // The failed stream must release the sole permit before a new
        // subscription starts. The controller closes that second stream.
        let response = client
            .get(gateway.url("/api/v1/events"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "client permit leaked: {fault:?}"
        );
        tokio::time::timeout(Duration::from_secs(3), response.text())
            .await
            .unwrap()
            .unwrap();
        gateway.stop().await;
    }
}

#[tokio::test]
async fn sse_gap_snapshots_hide_unauthorized_resources_and_redact_targets() {
    for (fault, capabilities) in [
        (
            RecoveryFault::None,
            BTreeSet::from(["metrics:read".to_owned()]),
        ),
        (
            RecoveryFault::HiddenAfterPage,
            WebGatewayConfig::default().actor_capabilities,
        ),
    ] {
        let (dispatcher, _) = recovery_dispatcher(fault);
        let gateway = start(
            WebGatewayConfig {
                actor_capabilities: capabilities,
                event_poll_interval: Duration::from_millis(1),
                ..WebGatewayConfig::default()
            },
            dispatcher,
        )
        .await;
        let response = Client::new()
            .get(gateway.url("/api/v1/events"))
            .header("last-event-id", "9999")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = read_sse_until(response, "\"resources\"").await;
        let recovery = body
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|event| event.pointer("/payload/resources").is_some())
            .unwrap();
        assert_eq!(recovery["id"], 42);
        assert!(recovery["payload"]["resources"]["nodes"].is_null());
        assert!(recovery["payload"]["resources"]["connections"][0]["target"].is_null());
        assert!(!body.contains("private.example.test"));
        assert!(!body.contains("must-not-expose-partial-node"));
        gateway.stop().await;
    }
}

#[tokio::test]
async fn sse_replays_events_updates_after_mutation_and_bounds_clients() {
    let config = WebGatewayConfig {
        max_sse_clients: 1,
        event_poll_interval: Duration::from_millis(20),
        heartbeat_interval: Duration::from_millis(50),
        ..WebGatewayConfig::default()
    };
    let gateway = start(config, dispatcher()).await;
    let client = Client::new();
    let first_stream = client
        .get(gateway.url("/api/v1/events"))
        .send()
        .await
        .unwrap();
    assert_eq!(first_stream.status(), StatusCode::OK);
    let second = client
        .get(gateway.url("/api/v1/events"))
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(second.headers().contains_key("retry-after"));
    let rejected = second.json::<ResponseEnvelope>().await.unwrap();
    assert_eq!(rejected.observed_generation.scope, "observation");
    assert_eq!(rejected.error.unwrap().details.unwrap()["retryable"], true);
    drop(first_stream);

    let mutation = client
        .patch(gateway.url("/api/v1/nodes/node-1/tags"))
        .header("x-request-id", "event-request")
        .header("x-pathchord-generation", "0")
        .json(&json!({"add": ["preferred"], "remove": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(mutation.status(), StatusCode::OK);

    let replay = client
        .get(gateway.url("/api/v1/events"))
        .header("last-event-id", "0")
        .send()
        .await
        .unwrap();
    let body = read_sse_until(replay, "node.changed").await;
    let replayed = body
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap();
    assert_eq!(serde_json::from_str::<Value>(replayed).unwrap()["id"], 1);
    assert!(body.contains("id: 1"));
    assert!(body.contains("node.changed"));
    gateway.stop().await;
}

#[tokio::test]
async fn replay_gap_emits_a_resource_snapshot_at_a_new_cursor() {
    let gateway = start(
        WebGatewayConfig {
            event_poll_interval: Duration::from_millis(10),
            ..WebGatewayConfig::default()
        },
        dispatcher(),
    )
    .await;
    let stream = Client::new()
        .get(gateway.url("/api/v1/events"))
        .header("last-event-id", "9999")
        .send()
        .await
        .unwrap();
    let body = read_sse_until(stream, "\"resources\"").await;
    assert!(body.contains("id: 1"));
    assert!(body.contains("node-1"));
    assert!(body.contains("\"metrics\""));
    gateway.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn serves_linux_system_proxy_rejection() {
    use pathchord_control::{
        Actor, GenerationExpectation, LOCAL_API_VERSION, LocalControlServer, read_object,
        write_object,
    };
    use tokio::net::UnixStream;

    let path = std::env::temp_dir().join(format!(
        "pathchord-ingress-system-proxy-{}",
        std::process::id()
    ));
    let mut server = LocalControlServer::bind(
        &path,
        LocalControlDispatcher::new(SystemProxyPlatform::Linux),
    )
    .expect("bind");
    server
        .dispatcher_mut()
        .expect("dispatcher is unique before the server starts")
        .service_mut()
        .register_listener(ListenerDescriptor {
            id: ListenerId::new("local-http"),
            kind: ListenerKind::Http,
            bind: Some("127.0.0.1:8080".parse().expect("address")),
            interface: None,
            address: None,
            mtu: None,
            flow_tags: std::collections::BTreeSet::new(),
            process_metadata: ProcessMetadataRequest::default(),
            allowed_sources: Vec::new(),
            authentication_required: false,
        });
    let mut client = UnixStream::connect(&path).await.expect("connect");
    let request = RequestEnvelope {
        api_version: LOCAL_API_VERSION.to_owned(),
        operation: "system_proxy.enable".to_owned(),
        request_id: "test-system-proxy".to_owned(),
        actor: Actor {
            id: "test-operator".into(),
            capabilities: vec!["system_proxy:write".into()],
        },
        expected_generation: Some(GenerationExpectation {
            scope: "configuration".into(),
            value: 0,
        }),
        body: json!({"listener_id": "local-http"}),
    };
    let (server_result, ()) = tokio::join!(server.serve_once(), async {
        write_object(&mut client, &request)
            .await
            .expect("write request");
        let response: ResponseEnvelope = read_object(&mut client).await.expect("read response");
        assert!(!response.ok);
        assert_eq!(
            response.error.expect("error").code,
            ErrorCode::UnsupportedOperation
        );
    });
    server_result.expect("serve system proxy");
    drop(server);
}

#[cfg(unix)]
#[tokio::test]
async fn lost_local_response_replays_the_committed_mutation_exactly_once() {
    use pathchord_control::{
        Actor, GenerationExpectation, LOCAL_API_VERSION, LocalControlServer, read_object,
        write_object,
    };
    use tokio::net::UnixStream;

    let path = std::env::temp_dir().join(format!("pathchord-lost-response-{}", std::process::id()));
    let mut server = LocalControlServer::bind(
        &path,
        LocalControlDispatcher::new(SystemProxyPlatform::Linux),
    )
    .unwrap();
    server
        .dispatcher_mut()
        .unwrap()
        .service_mut()
        .add_node(NodeId::new("node-1").unwrap())
        .unwrap();
    let request = RequestEnvelope {
        api_version: LOCAL_API_VERSION.into(),
        operation: "nodes.patch_tags".into(),
        request_id: "lost-local-response".into(),
        actor: Actor {
            id: "ignored".into(),
            capabilities: Vec::new(),
        },
        expected_generation: Some(GenerationExpectation {
            scope: "configuration".into(),
            value: 0,
        }),
        body: json!({"node_id":"node-1", "add":["preferred"], "remove":[]}),
    };
    let mut abandoned = UnixStream::connect(&path).await.unwrap();
    write_object(&mut abandoned, &request).await.unwrap();
    drop(abandoned);
    assert!(matches!(
        server.serve_once().await,
        Err(pathchord_control::LocalServerError::ResponseDelivery)
    ));
    let mut retry = UnixStream::connect(&path).await.unwrap();
    write_object(&mut retry, &request).await.unwrap();
    let (served, response) = tokio::join!(
        server.serve_once(),
        read_object::<_, ResponseEnvelope>(&mut retry)
    );
    served.unwrap();
    let response = response.unwrap();
    assert!(response.ok, "{response:?}");
    assert_eq!(response.result.unwrap()["applied_generation"]["value"], 1);
    assert_eq!(
        server
            .dispatcher_mut()
            .unwrap()
            .service_mut()
            .snapshot()
            .generation,
        1
    );
}

#[tokio::test]
async fn egress_sse_snapshot_requests_only_egress_resources() {
    let queries = Arc::new(StdMutex::new(Vec::new()));
    let recorded = Arc::clone(&queries);
    let dispatcher = move |request: RequestEnvelope| {
        recorded.lock().unwrap().push(request.operation.clone());
        let data = match request.operation.as_str() {
            "events.subscribe" => json!({"reset_required":true, "latest_event_id":11, "items":[]}),
            "metrics.snapshot" => json!({"captured_at_ms":42}),
            "authorizations.list" => {
                json!({"items":[{"ingress_id":"operator"}], "next_page_token":null})
            }
            "sessions.list" | "metrics.paths" | "metrics.streams" => {
                json!({"items":[], "next_page_token":null})
            }
            op => panic!("unexpected Egress request {op}"),
        };
        ResponseEnvelope::success(
            request.request_id,
            pathchord_control::GenerationExpectation {
                scope: "authorization".into(),
                value: 7,
            },
            data,
        )
    };
    let gateway = start(
        WebGatewayConfig {
            authorizations_enabled: true,
            ..Default::default()
        },
        Arc::new(Mutex::new(dispatcher)),
    )
    .await;
    let response = Client::new()
        .get(gateway.url("/api/v1/events"))
        .header("last-event-id", "999")
        .send()
        .await
        .unwrap();
    let body = read_sse_until(response, "\"resources\"").await;
    assert!(body.contains("id: 11"));
    assert!(body.contains("\"ingress_id\":\"operator\""));
    assert!(
        !queries
            .lock()
            .unwrap()
            .iter()
            .any(|name| name == "nodes.list")
    );
    gateway.stop().await;
}

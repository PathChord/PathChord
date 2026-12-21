//! The network hook is process-global. Keep the synthetic Android network
//! owner separate from the other process and loopback tests.
#![cfg(unix)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pathchord_core::{
    CAPABILITY_PATH_USAGE, CAPABILITY_SESSION_SUSPEND, CAPABILITY_TCP_STREAM,
    CAPABILITY_UDP_SESSION, PathReady, ProtocolLimits,
};
use pathchord_egress::{
    AuthorizationMutation, AuthorizationMutationRequest, AuthorizationStore, EgressId, EgressNode,
    EgressNodeConfig, IngressId, TcpTargetConnector,
};
use pathchord_ingress::{
    ConnectionContext, IngressDataPlane, IngressDataPlaneConfig, ListenerId, TargetAddress,
    TargetHost,
};
use pathchord_path::{PathTlsCredentials, SessionSnapshot};
use pathchord_policy::{FlowProtocol, Generation, KubeConfig};
use pathchord_transit::outbound::{self, NetworkHost, NetworkId};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

#[derive(Default)]
struct Networks {
    bound: Mutex<Vec<NetworkId>>,
    resolved: Mutex<Vec<NetworkId>>,
}

impl NetworkHost for Networks {
    fn bind(&self, _fd: i32, id: NetworkId) -> bool {
        self.bound.lock().unwrap().push(id);
        true
    }
    fn resolve(&self, host: &str, id: NetworkId) -> std::io::Result<Vec<IpAddr>> {
        assert_eq!(host, "peer.example.test");
        self.resolved.lock().unwrap().push(id);
        Ok(vec![Ipv4Addr::LOCALHOST.into()])
    }
    fn persist(&self, _epoch: u64, _used: u64, _settle: bool) -> bool {
        true
    }
}

fn plan(generation: u64, mode: &str, primary: u64, limit: Option<u64>) -> String {
    json!({"generation":generation,"mode":mode,"primary":primary,"cellular":2,
        "networks":[{"id":1,"kind":"wifi","metered":false,"roaming":false},
                    {"id":2,"kind":"cellular","metered":true,"roaming":false}],
        "consent":true,"allowRoaming":false,"suppressCopies":true,
        "limit":limit,"used":0,"epoch":1})
    .to_string()
}

fn metered_bytes() -> u64 {
    let usage: Value = serde_json::from_str(&outbound::network_usage()).unwrap();
    usage["used"].as_u64().unwrap()
}

fn identity() -> PathTlsCredentials {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
    let cert = rcgen::CertificateParams::new(Vec::new())
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let pem = zeroize::Zeroizing::new(cert.pem() + &key.serialize_pem());
    PathTlsCredentials::from_pem(pem.as_bytes()).unwrap()
}

async fn settled(plane: &IngressDataPlane, expected: &str) -> SessionSnapshot {
    let result = timeout(Duration::from_secs(8), async {
        loop {
            plane.warmup().await;
            sleep(Duration::from_millis(50)).await;
            let usage: Value = serde_json::from_str(&outbound::network_usage()).unwrap();
            let Some(row) = plane.session_snapshots().await.pop() else {
                continue;
            };
            if usage["egresses"]["exit"] == expected
                && row.session.egress_status.as_ref().is_some_and(|s| s.fresh)
            {
                return row.session;
            }
        }
    })
    .await;
    result.unwrap_or_else(|_| panic!("did not reach {expected}: {}", outbound::network_usage()))
}

#[tokio::test]
async fn two_carriers_preserve_the_original_stream_through_promotion_and_failback() {
    let networks = Arc::new(Networks::default());
    let _host = outbound::install_network(networks.clone(), &plan(1, "cold", 1, None)).unwrap();
    let _protector = outbound::install_protector(|_| true, vec![]).unwrap();
    let client = identity();
    let server = Arc::new(identity());
    let key = server.fingerprint().unwrap();
    let store = Arc::new(AuthorizationStore::open(":memory:", EgressId::new("exit"), key).unwrap());
    store
        .mutate(AuthorizationMutationRequest {
            actor_id: "test".into(),
            request_id: "enroll".into(),
            expected_generation: 0,
            ingress_id: IngressId::new("mobile"),
            mutation: AuthorizationMutation::Enroll {
                public_key: client.fingerprint().unwrap(),
                administrator_labels: Default::default(),
            },
        })
        .unwrap();
    let node = Arc::new(
        EgressNode::bind(
            EgressNodeConfig {
                binds: vec!["127.0.0.1:0".parse().unwrap()],
                egress_id: "exit".into(),
                identity: server,
                authorizations: store,
                protocol_limits: ProtocolLimits::default(),
                ready_limits: PathReady {
                    max_frame_payload: 32768,
                    max_control_payload: 4096,
                    max_session_buffering: 4 * 1024 * 1024,
                },
                required_capabilities: CAPABILITY_TCP_STREAM,
                supported_capabilities: CAPABILITY_TCP_STREAM
                    | CAPABILITY_UDP_SESSION
                    | CAPABILITY_PATH_USAGE
                    | CAPABILITY_SESSION_SUSPEND,
                max_concurrent_paths: 8,
                capacity_bps: 1_000_000_000,
                max_inbound_target_connections: 16,
                remote_dns_only: false,
                quota_remaining: None,
                traffic_multiplier_basis_points: 10_000,
            },
            TcpTargetConnector::new(),
        )
        .await
        .unwrap(),
    );
    let (stop, stopped) = oneshot::channel();
    let owner = node.clone();
    let task = tokio::spawn(async move {
        owner
            .run_until_shutdown(async {
                let _ = stopped.await;
            })
            .await
    });
    let yaml = include_str!("../../../examples/ingress-egress.yaml")
        .replace(
            "REPLACE_WITH_EGRESS_PUBLIC_KEY",
            &URL_SAFE_NO_PAD.encode(key),
        )
        .replace("targetUsablePaths: 2", "targetUsablePaths: 1");
    let mut config = KubeConfig::from_documents([yaml.as_str()])
        .unwrap()
        .into_policy_config()
        .unwrap();
    let endpoints = &mut config.egresses[0].endpoints;
    endpoints.truncate(1);
    endpoints[0].host = "peer.example.test".into();
    endpoints[0].port = node.local_addr().port();
    let policy =
        pathchord_policy::ValidatedPolicySnapshot::new(Generation::new(1), config).unwrap();
    let plane =
        IngressDataPlane::new(IngressDataPlaneConfig::new("mobile", client, policy)).unwrap();
    let before = settled(&plane, "active").await;
    assert_eq!(*networks.bound.lock().unwrap(), [1]);
    assert_eq!(*networks.resolved.lock().unwrap(), [1]);

    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    let context = ConnectionContext {
        listener_id: ListenerId::new("local-mixed"),
        source: "127.0.0.1:43210".parse().unwrap(),
        authentication_identity: None,
        process: None,
        flow_tags: Default::default(),
        protocol: FlowProtocol::Tcp,
        connection_id: None,
        target: TargetAddress {
            host: TargetHost::Ip(address.ip()),
            port: address.port(),
        },
    };
    let mut stream = plane.open_tcp(&context).await.unwrap();
    let (mut peer, _) = target.accept().await.unwrap();
    assert!(outbound::network_changed(&plan(2, "hot", 1, None)));
    let hot = settled(&plane, "standby").await;
    assert_eq!(hot.standby_path_ids.len(), 1);
    assert_eq!(hot.usable_paths, 1);
    assert_eq!(hot.ready_paths, 2);
    assert_eq!(*networks.bound.lock().unwrap(), [1, 2]);
    assert_eq!(*networks.resolved.lock().unwrap(), [1, 2]);
    // An upstream and downstream payload must not be assigned to the reserve.
    let exchange = async |byte: u8,
                          stream: &mut pathchord_ingress::BoxedLocalConnection,
                          peer: &mut tokio::net::TcpStream| {
        timeout(Duration::from_secs(5), async {
            stream.write_all(&[byte; 16384]).await.unwrap();
            let mut buf = [0; 16384];
            peer.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, [byte; 16384]);
            peer.write_all(&buf).await.unwrap();
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, [byte; 16384]);
        })
        .await
        .unwrap();
    };
    let idle = metered_bytes();
    exchange(1, &mut stream, &mut peer).await;
    // Allow small control traffic but neither 16 KiB transfer on the reserve.
    assert!(metered_bytes() - idle < 16_384);
    assert!(outbound::network_changed(&plan(3, "hot", 2, None)));
    let promoted = settled(&plane, "cellular_fallback").await;
    assert_eq!(promoted.session_id, before.session_id);
    assert!(promoted.ready_path_ids.contains(&hot.standby_path_ids[0]));
    assert!(promoted.standby_path_ids.is_empty());
    let promoted_bytes = metered_bytes();
    exchange(2, &mut stream, &mut peer).await;
    assert!(metered_bytes() - promoted_bytes >= 32_768);
    assert!(outbound::network_changed(&plan(4, "hot", 1, None)));
    let returned = settled(&plane, "standby").await;
    assert_eq!(returned.session_id, before.session_id);
    assert_ne!(returned.standby_path_ids, hot.standby_path_ids);
    assert!(outbound::network_changed(&plan(5, "aggregate", 1, None)));
    let aggregate = settled(&plane, "aggregating").await;
    assert_eq!(aggregate.usable_paths, 2);
    assert!(aggregate.standby_path_ids.is_empty());
    exchange(3, &mut stream, &mut peer).await;
    // Exhaust metered use while the stream is live. Wi-Fi remains permitted.
    assert!(outbound::network_changed(&plan(6, "aggregate", 1, Some(0))));
    let restricted = settled(&plane, "unavailable").await;
    assert_eq!(restricted.session_id, before.session_id);
    assert_eq!(restricted.usable_paths, 1);
    exchange(4, &mut stream, &mut peer).await;
    // Complete loss while on Wi-Fi. Offline must not spend tickets or
    // schedule even a resolver on the previously prohibited cellular network.
    let calls = networks.bound.lock().unwrap().len();
    let mut offline: Value = serde_json::from_str(&plan(7, "cold", 1, None)).unwrap();
    offline["primary"] = Value::Null;
    offline["cellular"] = Value::Null;
    assert!(outbound::network_changed(&offline.to_string()));
    timeout(Duration::from_secs(2), async {
        loop {
            plane.warmup().await;
            let snapshot = plane.session_snapshots().await;
            if snapshot[0].session.state == pathchord_core::SessionState::Suspended {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(networks.bound.lock().unwrap().len(), calls);
    assert!(outbound::network_changed(&plan(8, "cold", 2, None)));
    let cold = settled(&plane, "cellular_fallback").await;
    assert_eq!(cold.session_id, before.session_id);
    assert_eq!(cold.suspension.recoveries, 1);
    exchange(5, &mut stream, &mut peer).await;
    drop(stream);
    drop(peer);
    plane.shutdown().await.unwrap();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

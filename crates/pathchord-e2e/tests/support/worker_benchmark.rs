//! Loopback measurements with independent runtime pools. Keep the executor
//! flavor and total number of Streams fixed across Session and worker counts.

use super::*;
use pathchord_ingress::BoxedLocalConnection;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::Barrier;
use tokio::task::JoinSet;

const FLOWS: usize = 8;
const BLOCK: usize = 4096;
const WARMUP: usize = 8;
const REQUESTS: usize = 128;

fn pool(workers: usize) -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .unwrap()
}

async fn echo(listener: TcpListener) {
    let mut jobs = JoinSet::new();
    for _ in 0..FLOWS {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.set_nodelay(true).unwrap();
        jobs.spawn(async move {
            let (mut rx, mut tx) = socket.split();
            tokio::io::copy(&mut rx, &mut tx).await.unwrap()
        });
    }
    while let Some(result) = jobs.join_next().await {
        assert_eq!(result.unwrap(), ((WARMUP + REQUESTS) * BLOCK) as u64);
    }
}

struct Samples {
    start: Instant,
    end: Instant,
    latency: Vec<Duration>,
}

async fn exercise(mut stream: BoxedLocalConnection, gate: Arc<Barrier>, id: usize) -> Samples {
    let mut sent = vec![id as u8; BLOCK];
    let mut received = vec![0; BLOCK];
    let mut latency = Vec::with_capacity(REQUESTS);
    let mut start = Instant::now();
    for seq in 0..WARMUP + REQUESTS {
        if seq == WARMUP {
            gate.wait().await;
            start = Instant::now();
        }
        sent[..8].copy_from_slice(&(seq as u64).to_be_bytes());
        let before = Instant::now();
        stream.write_all(&sent).await.unwrap();
        stream.read_exact(&mut received).await.unwrap();
        let elapsed = before.elapsed();
        assert_eq!(
            received, sent,
            "incorrect echo on flow {id}, sequence {seq}"
        );
        if seq >= WARMUP {
            latency.push(elapsed);
        }
    }
    let end = Instant::now();
    stream.shutdown().await.unwrap();
    Samples {
        start,
        end,
        latency,
    }
}

async fn measure(
    egress: SocketAddr,
    pin: [u8; 32],
    peers: Vec<(String, PathTlsCredentials)>,
    target: SocketAddr,
) -> (f64, f64) {
    let mut config = policy("default", egress, &pin).config().clone();
    config.egresses[0].path_pool.target_usable_paths = Some(1);
    let config = ValidatedPolicySnapshot::new(Generation::new(1), config).unwrap();
    let mut planes = Vec::new();
    let mut jobs = JoinSet::new();
    let gate = Arc::new(Barrier::new(FLOWS));
    let streams_per_session = FLOWS / peers.len();
    for (name, key) in peers {
        let plane =
            IngressDataPlane::new(IngressDataPlaneConfig::new(name, key, config.clone())).unwrap();
        plane.warmup().await;
        while !plane.session_snapshots().await.iter().any(|s| {
            s.session
                .egress_status
                .as_ref()
                .is_some_and(|r| r.fresh && r.report.admission_allowed)
        }) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        for _ in 0..streams_per_session {
            let id = jobs.len();
            let stream = plane
                .open_tcp(&ConnectionContext {
                    listener_id: ListenerId::new("worker-benchmark"),
                    flow_tags: BTreeSet::new(),
                    source: SocketAddr::from(([127, 0, 0, 1], 10000 + id as u16)),
                    authentication_identity: None,
                    process: None,
                    protocol: FlowProtocol::Tcp,
                    connection_id: None,
                    target: TargetAddress {
                        host: TargetHost::Ip(target.ip()),
                        port: target.port(),
                    },
                })
                .await
                .unwrap();
            jobs.spawn(exercise(stream, gate.clone(), id));
        }
        planes.push(plane);
    }
    let mut results = jobs.join_all().await;
    let first = results.iter().map(|s| s.start).min().unwrap();
    let last = results.iter().map(|s| s.end).max().unwrap();
    let mut latency: Vec<_> = results.drain(..).flat_map(|s| s.latency).collect();
    assert_eq!(latency.len(), REQUESTS * FLOWS);
    latency.sort_unstable();
    let p99 = latency[(latency.len() * 99).div_ceil(100) - 1];
    // Count the verified response payload once. Neither protocol overhead
    // nor the request copy belongs in application goodput.
    let mbps = (latency.len() * BLOCK * 8) as f64 / (last - first).as_secs_f64() / 1e6;
    for plane in planes {
        assert_eq!(plane.snapshot().await.ready_paths, 1);
        plane.shutdown().await.unwrap();
    }
    (mbps, p99.as_secs_f64() * 1e3)
}

fn trial(sessions: usize, ingress_workers: usize, egress_workers: usize) -> (f64, f64) {
    assert!(FLOWS.is_multiple_of(sessions));
    let ingress = pool(ingress_workers);
    let egress = pool(egress_workers);
    let target = pool(1);
    let identity_key = Arc::new(identity());
    let pin = identity_key.fingerprint().unwrap();
    let store = Arc::new(
        AuthorizationStore::open(":memory:", StoreEgressId::new("egress-a"), pin).unwrap(),
    );
    let mut peers = Vec::new();
    for i in 0..sessions {
        let name = format!("ingress-{i}");
        let key = identity();
        store
            .mutate(AuthorizationMutationRequest {
                actor_id: "benchmark".into(),
                request_id: format!("enroll-{i}"),
                expected_generation: i as u64,
                ingress_id: StoreIngressId::new(&name),
                mutation: AuthorizationMutation::Enroll {
                    public_key: key.fingerprint().unwrap(),
                    administrator_labels: BTreeMap::new(),
                },
            })
            .unwrap();
        peers.push((name, key));
    }
    let node = egress
        .block_on(EgressNode::bind(
            EgressNodeConfig {
                binds: vec!["127.0.0.1:0".parse().unwrap()],
                egress_id: "egress-a".into(),
                identity: identity_key,
                authorizations: store,
                protocol_limits: ProtocolLimits::default(),
                ready_limits: PathReady {
                    max_frame_payload: 32 * 1024,
                    max_control_payload: 4 * 1024,
                    max_session_buffering: 4 * 1024 * 1024,
                },
                required_capabilities: 1,
                supported_capabilities: 1,
                max_concurrent_paths: 64,
                capacity_bps: 1_000_000_000,
                max_inbound_target_connections: 128,
                remote_dns_only: false,
                quota_remaining: None,
                traffic_multiplier_basis_points: 10_000,
            },
            TcpTargetConnector::new(),
        ))
        .unwrap();
    let address = node.local_addr();
    let (stop, stopped) = oneshot::channel();
    let owner = egress.spawn(async move {
        node.run_until_shutdown(async {
            let _ = stopped.await;
        })
        .await
        .unwrap()
    });
    let listener = target.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let echoed = target.spawn(echo(listener));
    ingress.block_on(async {
        tokio::time::timeout(Duration::from_secs(30), async {
            let sample = measure(address, pin, peers, endpoint).await;
            echoed.await.unwrap();
            stop.send(()).unwrap();
            let summary = owner.await.unwrap();
            assert_eq!(summary.admitted_paths, sessions as u64);
            assert_eq!(summary.target_open_successes, FLOWS as u64);
            sample
        })
        .await
        .expect("bounded worker trial")
    })
}

#[test]
#[ignore = "manual loopback timing comparison, run with --ignored --nocapture"]
fn loopback_worker_matrix() {
    println!("round,sessions,ingress_workers,egress_workers,goodput_mbps,echo_p99_ms");
    let mut cases = [1, 2, 4]
        .into_iter()
        .flat_map(|i| [1, 2, 4].map(|e| (i, e)))
        .collect::<Vec<_>>();
    for round in 1..=3 {
        for &(ingress, egress) in &cases {
            for sessions in [1, 4] {
                let (goodput, p99) = trial(sessions, ingress, egress);
                println!("{round},{sessions},{ingress},{egress},{goodput:.3},{p99:.3}");
            }
        }
        cases.rotate_left(4);
    }
}

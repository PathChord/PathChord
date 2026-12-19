// Run the privileged cases only inside scripts/test-qemu-kernel-routing.sh.
use super::*;

#[test]
#[ignore = "requires a disposable Linux network namespace with nftables TPROXY"]
fn managed_nft_real_namespace() {
    let root = data_dir();
    let mut delivery = crate::linux_nft::Delivery::new(&root);
    let mut tproxy = listener("managed", PolicyListenerKind::Tproxy);
    tproxy.interface = Some("lan0".into());
    tproxy.allowed_sources = vec!["192.0.2.0/24".into(), "2001:db8::/32".into()];
    let mut body = String::new();
    for (index, bind) in ["0.0.0.0:15001", "[::]:15001"].iter().enumerate() {
        body.push_str(
            &crate::linux_nft::capture(
                &tproxy,
                bind.parse().unwrap(),
                index,
                &crate::linux_nft::Snapshot {
                    cookie: 1000,
                    ..Default::default()
                },
            )
            .unwrap(),
        );
    }
    delivery.install(&body).unwrap();
    let list = || {
        let out = std::process::Command::new("nft")
            .args(["list", "ruleset"])
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    };
    let active = list();
    assert!(
        active.contains("tproxy ip6") && !active.contains("dormant"),
        "{active}"
    );
    std::mem::forget(delivery);
    let mut delivery = crate::linux_nft::Delivery::new(&root);
    delivery.restore().unwrap();
    assert!(!list().contains("counter intercept0"));
    delivery.install(&body).unwrap();
    let name = list()
        .lines()
        .find_map(|line| {
            line.strip_prefix("table inet pc_")
                .and_then(|line| line.split_whitespace().next())
                .map(str::to_string)
        })
        .unwrap();
    let table = format!("pc_{name}");
    assert!(
        std::process::Command::new("nft")
            .args(["add", "chain", "inet", &table, "foreign"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        delivery
            .restore()
            .unwrap_err()
            .contains("ownership conflict")
    );
    assert!(list().contains("chain foreign"));
    assert!(
        std::process::Command::new("nft")
            .args(["delete", "chain", "inet", &table, "foreign"])
            .status()
            .unwrap()
            .success()
    );
    delivery.restore().unwrap();
    delivery.restore().unwrap();
}

#[tokio::test]
async fn managed_missing_interface_fails_preflight_before_host_changes() {
    let mut tproxy = listener("missing", PolicyListenerKind::Tproxy);
    tproxy.interface = Some("pc_missing_0001".into());
    tproxy.kernel_routing = true;
    tproxy.platform = "linux".into();
    tproxy.bind.as_mut().unwrap().port = 15001;
    tproxy.allowed_sources = vec!["192.0.2.1/32".into()];
    let root = data_dir();
    let err = IngressPlatformRuntime::bind_with_factories(
        IngressPlatformConfig::new(&root),
        &[tproxy],
        tcp_opener(),
        Arc::new(RejectUdpOpener),
        ProtectedEndpointSet::default(),
        IngressPlatformFactories::default(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, IngressPlatformError::KernelRouting(_)),
        "{err}"
    );
    assert!(!root.exists());
}

#[tokio::test]
#[ignore = "requires an isolated guest with a dual-stack client namespace"]
async fn managed_nft_real_ipv6() {
    let root = data_dir();
    let mut listener = listener("v6", PolicyListenerKind::Tproxy);
    listener.platform = "linux".into();
    listener.kernel_routing = true;
    if std::env::var_os("PATHCHORD_TEST_TC").is_some() {
        listener.backend = TransparentBackend::Ebpf;
    }
    listener.interface = Some("lan0".into());
    listener.allowed_sources = vec!["2001:db8:1::2/128".into()];
    listener.bind = Some(Endpoint {
        host: "::".into(),
        port: 15002,
    });
    let mut config = IngressPlatformConfig::new(&root);
    config.kernel_policy = Some(
        crate::ConfigReloadHandle::from_yaml(
            include_str!("../../../../../examples/ingress-tproxy.yaml"),
            1,
        )
        .unwrap(),
    );
    let protected = ProtectedEndpointSet::default();
    protected.replace(["[2001:db8:2::1]:444".parse().unwrap()]);
    let runtime = IngressPlatformRuntime::bind_with_factories(
        config,
        &[listener],
        tcp_opener(),
        Arc::new(RejectUdpOpener),
        protected.clone(),
        IngressPlatformFactories::default(),
    )
    .await
    .unwrap();
    let send = |host: &str, port: u16| {
        let cmd = format!("echo hi >/dev/udp/{host}/{port}");
        assert!(
            std::process::Command::new("ip")
                .args(["netns", "exec", "client", "bash", "-ec", &cmd])
                .status()
                .unwrap()
                .success()
        );
    };
    send("2001:db8:1::1", 443);
    send("2001:db8:2::1", 444);
    send("2001:db8:2::1", 123);
    send("2001:db8:2::1", 53);
    let counts = protected.kernel_counters();
    assert_eq!(counts[&pathchord_policy::ListenerId::new("v6")], [1, 1]);
    runtime.run_until_shutdown(async {}).await.unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated guest with a lan0 client network namespace"]
async fn managed_nft_real_delivery() {
    let root = data_dir();
    let mut tproxy = listener("gateway", PolicyListenerKind::Tproxy);
    tproxy.kernel_routing = true;
    if std::env::var_os("PATHCHORD_TEST_TC").is_some() {
        tproxy.backend = TransparentBackend::Ebpf;
    }
    tproxy.platform = "linux".into();
    tproxy.interface = Some("lan0".into());
    tproxy.allowed_sources = vec!["192.0.2.0/24".into()];
    tproxy.bind = Some(Endpoint {
        host: "0.0.0.0".into(),
        port: 15001,
    });
    let mixed = listener("mixed", PolicyListenerKind::Mixed);
    let mut config = IngressPlatformConfig::new(&root);
    let yaml = "apiVersion: pathchord.io/v1
kind: DNSPolicy
metadata: {name: dns}
spec:
  defaultRoute: local
  local: {servers: [9.9.9.9:53]}
---
apiVersion: pathchord.io/v1
kind: FallbackPolicy
metadata: {name: fallback}
spec: {action: reject}
---
apiVersion: pathchord.io/v1
kind: ProxyRule
metadata: {name: local}
spec:
  order: 1
  match: {targetNetworks: [198.51.100.1], targetPorts: [123]}
  proxy: direct
";
    // A single GeoIP set named "lan", with one host prefix.
    let database = |octet: u8| {
        std::fs::write(
            root.join("geo.dat"),
            [
                10, 15, 10, 3, b'l', b'a', b'n', 18, 8, 10, 4, 198, 51, 100, octet, 16, 32,
            ],
        )
        .unwrap();
    };
    std::fs::create_dir_all(&root).unwrap();
    database(1);
    let yaml=format!("{yaml}---\napiVersion: pathchord.io/v1\nkind: GeoIpDatabase\nmetadata: {{name: ips}}\nspec: {{path: {}/geo.dat}}\n",root.display()).replace("targetNetworks: [198.51.100.1]", "targetNetworks: [198.51.100.0/24], targetGeoIps: [lan]");
    let yaml = yaml.as_str();
    let handle = crate::ConfigReloadHandle::from_yaml(yaml, 1).unwrap();
    handle.enable_runtime_commit().unwrap();
    config.udp_idle_timeout = Duration::from_secs(6);
    config.kernel_policy = Some(handle.clone());
    let runtime = IngressPlatformRuntime::bind_with_factories(
        config,
        &[tproxy, mixed],
        tcp_opener(),
        Arc::new(RejectUdpOpener),
        ProtectedEndpointSet::default(),
        IngressPlatformFactories::default(),
    )
    .await
    .unwrap();
    let status = std::process::Command::new("ip")
            .args([
                "netns",
                "exec",
                "client",
                "timeout",
                "3",
                "bash",
                "-ec",
                "echo ntp >/dev/udp/198.51.100.1/123; echo hello >/dev/udp/198.51.100.1/443; echo hello >/dev/tcp/198.51.100.1/443",
            ])
            .status()
            .unwrap();
    assert!(status.success());
    let counts = || {
        runtime.delivery.lock().unwrap().counters().unwrap()
            [&pathchord_policy::ListenerId::new("gateway")]
    };
    let [direct, intercept] = counts();
    println!("direct={direct} intercepted={intercept}");
    assert_eq!(direct, 1);
    assert!(intercept >= 2);
    let mut client = std::process::Command::new("ip").args(["netns","exec","client","bash","-ec",
            "exec 3<>/dev/tcp/198.51.100.1/443; exec 4>/dev/udp/198.51.100.1/123; echo one >&4; echo ready; read line; echo two >&4; echo data >&3; read line; echo three >&4"])
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
    use std::io::{BufRead, Write};
    let mut ready = String::new();
    std::io::BufReader::new(client.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready, "ready\n");
    let next = yaml.replace("[123]", "[443, 124]");
    let crate::ReloadOutcome::Pending { generation } = handle.reload_text(&next) else {
        panic!("reload not pending")
    };
    assert!(
        handle
            .commit_runtime_candidate(generation, |_| Err::<(), _>(
                crate::ReloadError::ControlCommit
            ))
            .is_err()
    );
    assert_eq!(handle.snapshot().unwrap().generation, 1);
    handle
        .commit_runtime_candidate(generation, |_| Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(handle.snapshot().unwrap().generation, generation);
    assert!(
        std::process::Command::new("ip")
            .args([
                "netns",
                "exec",
                "client",
                "bash",
                "-ec",
                "echo ntp >/dev/udp/198.51.100.1/124"
            ])
            .status()
            .unwrap()
            .success()
    );
    writeln!(client.stdin.as_mut().unwrap(), "next").unwrap();
    std::thread::sleep(Duration::from_millis(150));
    let [pinned, live] = counts();
    println!("after reload direct={pinned} intercepted={live}");
    assert_eq!(pinned, 2);
    assert!(live >= 1);
    std::thread::sleep(Duration::from_secs(7));
    writeln!(client.stdin.as_mut().unwrap(), "expire").unwrap();
    assert!(client.wait().unwrap().success());
    assert!(counts()[1] > live);
    // A second successful publication must never recover its own live table.
    let crate::ReloadOutcome::Pending { generation } = handle.reload_text(yaml) else {
        panic!("missing second generation")
    };
    handle
        .commit_runtime_candidate(generation, |_| Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(counts(), [0, 0]);
    let probes = r#"nft 'add table inet pc_probe'
nft 'add chain inet pc_probe early { type filter hook prerouting priority -150; }'
nft 'add rule inet pc_probe early ip daddr 198.51.100.11 meta mark set 77'
nft 'add chain inet pc_probe translate { type nat hook prerouting priority dstnat; }'
nft 'add rule inet pc_probe translate ip daddr 198.51.100.12 udp dport 123 dnat ip to 198.51.100.1'
ip netns exec client bash -ec 'echo mark >/dev/udp/198.51.100.11/123; echo dnat >/dev/udp/198.51.100.12/123; printf "%04096d" 0 >/dev/udp/198.51.100.1/444'
nft delete table inet pc_probe"#;
    assert!(
        std::process::Command::new("bash")
            .args(["-ec", probes])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(counts(), [0, 2]);
    database(2);
    let crate::ReloadOutcome::Pending { generation } = handle.reload_text(yaml) else {
        panic!("GeoIP replacement missed")
    };
    handle
        .commit_runtime_candidate(generation, |_| Ok(()))
        .unwrap()
        .unwrap();
    let hint = runtime.delivery.lock().unwrap().hint();
    let probes = format!(
        r#"nft 'add table inet pc_old'
nft 'add chain inet pc_old early {{ type filter hook prerouting priority -150; }}'
nft 'add rule inet pc_old early ip daddr 198.51.100.1 meta mark set {hint}'
ip netns exec client bash -ec 'echo old >/dev/udp/198.51.100.1/123; echo new >/dev/udp/198.51.100.2/123'
nft delete table inet pc_old"#
    );
    // Only the TC backend owns the transient mark.
    let probes = if std::env::var_os("PATHCHORD_TEST_TC").is_some() {
        probes
    } else {
        probes.replace(&format!("meta mark set {hint}"), "meta mark set 0")
    };
    assert!(
        std::process::Command::new("bash")
            .args(["-ec", &probes])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(counts(), [1, 1]);
    runtime.run_until_shutdown(async {}).await.unwrap();
    assert!(!root.join("managed-nft.json").exists());
}

const BENCH_ENDPOINT: &str = "198.18.0.2:18080";
const BENCH_BYTES: usize = 8 * 1024 * 1024;
const BENCH_ROUNDS: usize = 3;

#[test]
#[ignore = "runs inside the QEMU destination namespace"]
fn gateway_sink() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind(BENCH_ENDPOINT).unwrap();
    std::fs::write("/tmp/sink-ready", []).unwrap();
    for _ in 0..BENCH_ROUNDS * 3 {
        let (mut socket, _) = listener.accept().unwrap();
        let mut buf = [0u8; 65536];
        for _ in 0..BENCH_BYTES / buf.len() {
            socket.read_exact(&mut buf).unwrap();
            assert!(buf.iter().all(|b| *b == 42));
        }
        socket.write_all(b"ok").unwrap();
    }
}

#[test]
#[ignore = "runs inside the QEMU client namespace"]
fn gateway_source() {
    use std::io::{Read, Write};
    let mut socket = std::net::TcpStream::connect(BENCH_ENDPOINT).unwrap();
    let buf = [42u8; 65536];
    let mut ack = [0; 2];
    for _ in 0..BENCH_BYTES / buf.len() {
        socket.write_all(&buf).unwrap();
    }
    socket.read_exact(&mut ack).unwrap();
    assert_eq!(&ack, b"ok");
}

fn guest_busy_ticks() -> u64 {
    std::fs::read_to_string("/proc/stat")
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .skip(1)
        .take(8)
        .enumerate()
        .filter(|(i, _)| !matches!(i, 3 | 4))
        .map(|(_, v)| v.parse::<u64>().unwrap())
        .sum()
}

#[tokio::test]
#[ignore = "run in the dedicated QEMU lab with bpftool and two network namespaces"]
async fn gateway_comparison() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut sink = std::process::Command::new("ip")
        .args([
            "netns",
            "exec",
            "sink",
            "/test",
            "gateway_sink",
            "--ignored",
        ])
        .spawn()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !std::path::Path::new("/tmp/sink-ready").exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    for mode in ["userspace", "nftables", "ebpf"] {
        let mut lan = listener("bench", PolicyListenerKind::Tproxy);
        lan.kernel_routing = true;
        lan.platform = "linux".into();
        lan.interface = Some("lan0".into());
        lan.allowed_sources = vec!["192.0.2.2/32".into()];
        lan.protocols = BTreeSet::from([FlowProtocol::Tcp]);
        lan.bind = Some(Endpoint {
            host: "0.0.0.0".into(),
            port: 15001,
        });
        if mode == "ebpf" {
            lan.backend = TransparentBackend::Ebpf;
        }
        let mut config = IngressPlatformConfig::new(data_dir());
        let policy = crate::ConfigReloadHandle::from_yaml(
            include_str!("../../../../../examples/ingress-tproxy.yaml"),
            1,
        )
        .unwrap();
        let compiled = policy.snapshot().unwrap().compiled;
        if mode != "userspace" {
            config.kernel_policy = Some(policy);
        }
        let hits = Arc::new(AtomicUsize::new(0));
        let observed = hits.clone();
        let opener = crate::FixedTargetDialer::new(move |ctx: crate::ConnectionContext| {
            observed.fetch_add(1, Ordering::Relaxed);
            assert!(matches!(
                compiled.evaluate(&ctx.policy_context(), &Default::default()),
                pathchord_policy::Evaluation::Direct { .. }
            ));
            let crate::TargetHost::Ip(ip) = ctx.target.host else {
                panic!("expected IP")
            };
            let target = SocketAddr::new(ip, ctx.target.port);
            assert_eq!(target, BENCH_ENDPOINT.parse().unwrap());
            let socket = std::net::TcpStream::connect(target).unwrap();
            socket.set_nonblocking(true).unwrap();
            Ok(tokio::net::TcpStream::from_std(socket).unwrap())
        });
        let protected = ProtectedEndpointSet::default();
        let runtime = IngressPlatformRuntime::bind_with_factories(
            config,
            &[lan],
            Arc::new(opener),
            Arc::new(RejectUdpOpener),
            protected.clone(),
            IngressPlatformFactories::default(),
        )
        .await
        .unwrap();
        let (stop, done) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(runtime.run_until_shutdown(async {
            let _ = done.await;
        }));
        for round in 1..=BENCH_ROUNDS {
            let cpu = guest_busy_ticks();
            let start = std::time::Instant::now();
            let status = tokio::task::spawn_blocking(|| {
                std::process::Command::new("ip")
                    .args([
                        "netns",
                        "exec",
                        "client",
                        "/test",
                        "gateway_source",
                        "--ignored",
                    ])
                    .status()
                    .unwrap()
            })
            .await
            .unwrap();
            let elapsed = start.elapsed().as_secs_f64();
            let busy = guest_busy_ticks() - cpu;
            assert!(status.success());
            println!(
                "BENCH mode={mode} round={round} mbps={:.2} busy_ticks={busy}",
                BENCH_BYTES as f64 * 8e-6 / elapsed
            );
        }
        let [direct, intercept] =
            protected.kernel_counters()[&pathchord_policy::ListenerId::new("bench")];
        let opens = hits.load(Ordering::Relaxed);
        println!("HITS mode={mode} opens={opens} direct={direct} intercepted={intercept}");
        assert_eq!(opens, if mode == "userspace" { BENCH_ROUNDS } else { 0 });
        assert_eq!(direct > 0, mode != "userspace");
        assert_eq!(intercept > 0, mode == "userspace");
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    }
    assert!(sink.wait().unwrap().success());
}

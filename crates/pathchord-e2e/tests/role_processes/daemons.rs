#[path = "../support/relay.rs"]
mod relay;

use super::{Directory, Process, binaries};

use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

struct Task<T>(tokio::task::JoinHandle<T>);
impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn command_json(arguments: &[&str]) -> Value {
    let output = Command::new(&binaries()["pathchordctl"])
        .args(["-o", "json"])
        .args(arguments)
        .output()
        .expect("run CLI");
    assert!(
        output.status.success(),
        "CLI command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("CLI JSON response")
}

fn assert_owner_and_mode(path: &Path, mode: u32) {
    let metadata = std::fs::metadata(path).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, mode);
    assert_eq!(metadata.uid(), nix::unistd::Uid::effective().as_raw());
}

fn spawn(daemon: &str, arguments: &[&str], directory: &Path) -> Process {
    let mut command = Command::new(&binaries()[daemon]);
    command
        .args(arguments)
        .current_dir(directory)
        .env("PATHCHORD_LOG_LEVEL", "info")
        .env_remove("PATHCHORD_CONFIG")
        .env_remove("PATHCHORD_CONFIG_DIR");
    if daemon == "pathchord-ingressd" {
        command
            .env(
                "PATHCHORD_CONFIG",
                directory.join("ignored-environment.yaml"),
            )
            .env(
                "PATHCHORD_CONFIG_DIR",
                directory.join("ignored-environment.d"),
            );
    }
    Process(
        command
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start service"),
    )
}

fn unused_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn wait_for_socket(path: &Path, process: &mut Process) {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(status) = process.0.try_wait().unwrap() {
            let mut error = String::new();
            if let Some(mut output) = process.0.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut output, &mut error);
            }
            panic!("service exited during startup ({status}): {error}");
        }
        if tokio::net::UnixStream::connect(path).await.is_ok() {
            return;
        }
        assert!(Instant::now() < deadline, "service startup timed out");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// Use the real client socket. Observing target_failure in a snapshot alone
// cannot distinguish a truncated response from a clean EOF at the client.
async fn check_server_first_and_terminal_result(proxy: u16, socks: bool, reset: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut client = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    if socks {
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
        request.extend_from_slice(&address.port().to_be_bytes());
        client.write_all(&request).await.unwrap();
    } else {
        let request = format!("CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
    }
    let (mut target, _) = listener.accept().await.unwrap();
    target.write_all(b"greeting").await.unwrap();
    if socks {
        let mut response = [0; 10];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response[..4], &[5, 0, 0, 1]);
    } else {
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            assert!(response.len() < 8192);
            response.push(client.read_u8().await.unwrap());
        }
        assert!(response.starts_with(b"HTTP/1.1 200 "));
    }
    let mut bytes = [0; 8];
    client.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"greeting");
    client.write_all(b"K").await.unwrap();
    assert_eq!(target.read_u8().await.unwrap(), b'K');
    if reset {
        target.set_zero_linger().unwrap();
        drop(target);
        let error = client.read(&mut bytes).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    } else {
        target.shutdown().await.unwrap();
        assert_eq!(client.read(&mut bytes).await.unwrap(), 0);
        client.write_all(b"final").await.unwrap();
        client.shutdown().await.unwrap();
        let mut tail = Vec::new();
        target.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"final");
    }
}

#[tokio::test]
async fn both_roles_reject_obsolete_identities_without_replacing_them() {
    use std::io::{Read, Write};

    let directory = Directory(std::env::temp_dir().join(format!(
        "pc-legacy-{}-{}",
        std::process::id(),
        unused_port()
    )));
    let config_dir = directory.0.join("conf");
    std::fs::create_dir_all(&config_dir).unwrap();
    let identity = directory.0.join("identity.key");
    let legacy = b"PATHCHORD-IDENTITY-V1\nBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc\n";
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&identity)
        .unwrap()
        .write_all(legacy)
        .unwrap();
    for (daemon, config) in [
        (
            "pathchord-ingressd",
            concat!(
                "apiVersion: pathchord.io/v1\nkind: IngressService\nmetadata: {name: entry}\nspec: {dataDir: ../data, credentialsDir: ../credentials, controlSocket: ../ingress.sock}\n---\n",
                include_str!("../../../../examples/ingress-direct.yaml"),
            ),
        ),
        (
            "pathchord-egressd",
            "apiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {name: exit}\nspec: {bind: '127.0.0.1:7443', authorizationDb: ../auth.db, controlSocket: ../egress.sock}\n",
        ),
    ] {
        let source = config_dir.join(format!("{daemon}.yaml"));
        std::fs::write(&source, config).unwrap();
        let mut process = spawn(
            daemon,
            &[
                "-c",
                source.to_str().unwrap(),
                "--identity",
                identity.to_str().unwrap(),
            ],
            &directory.0,
        );
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(status) = process.0.try_wait().unwrap() {
                assert_eq!(status.code(), Some(1));
                break;
            }
            assert!(
                Instant::now() < deadline,
                "{daemon} accepted an obsolete identity"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut output = String::new();
        process
            .0
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut output)
            .unwrap();
        let event: Value = serde_json::from_str(output.lines().next_back().unwrap()).unwrap();
        assert_eq!(event["fields"]["reason"], "invalid_identity");
        assert_eq!(std::fs::read(&identity).unwrap(), legacy);
        assert!(!directory.0.join("auth.db").exists());
    }
}

// The only configured Transit is withdrawn while the original end-to-end
// stream is in use. A successful new connection would not satisfy this check.
async fn interrupt_transit(
    transit: relay::HttpRelay,
    egress: std::net::SocketAddr,
    proxy: u16,
    socket: &Path,
    datagrams: (&UdpSocket, std::net::SocketAddr, &[u8]),
) -> relay::HttpRelay {
    let query = |resource| {
        command_json(&["--socket", socket.to_str().unwrap(), "get", resource])["result"]["items"]
            .clone()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut client = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    client
        .write_all(format!("CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let (mut target, _) = listener.accept().await.unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(client.read_u8().await.unwrap());
    }
    assert!(header.starts_with(b"HTTP/1.1 200"));
    target.write_all(b"hello").await.unwrap();
    let mut hello = [0; 5];
    client.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello, b"hello");
    let before = query("sessions")[0]["session_id"].clone();
    assert!(before.is_string());
    let paths = query("paths");
    let port = transit.port;
    drop(transit);
    let start = Instant::now();
    loop {
        let sessions = query("sessions");
        if sessions[0]["state"] == "suspended" {
            assert_eq!(sessions[0]["session_id"], before);
            assert_eq!(sessions[0]["ready_paths"], 0);
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "suspension not observed: {sessions}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (udp, relay, packet) = datagrams;
    let mut outage = packet[..10].to_vec();
    outage.extend_from_slice(b"never replay");
    udp.send_to(&outage, relay).await.unwrap();
    let payload = (0..=255u8).cycle().take(65536).collect::<Vec<_>>();
    client.write_all(&payload).await.unwrap();
    client.shutdown().await.unwrap();
    target.write_all(b"buffered").await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let resumed = relay::HttpRelay::bind_at(egress, port).await;
    let mut received = Vec::new();
    target.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, payload);
    target.write_all(b"reply").await.unwrap();
    target.shutdown().await.unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"bufferedreply");
    udp.send_to(packet, relay).await.unwrap();
    let mut data = [0; 128];
    let (count, _) = udp.recv_from(&mut data).await.unwrap();
    assert_eq!(&data[..count], packet);
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let sessions = query("sessions");
        assert_eq!(sessions[0]["session_id"], before);
        if sessions[0]["suspension_recoveries"] == 1 {
            let new_paths = query("paths");
            if new_paths.as_array().unwrap().iter().any(|p| {
                p["session_id"] == before
                    && p["state"] == "active"
                    && paths
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|old| old["path_id"] != p["path_id"])
            }) {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "recovery not observed: {sessions}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    resumed
}

#[tokio::test]
async fn separate_cli_processes_enroll_and_forward_http_and_udp_through_a_transit() {
    binaries();
    tokio::time::timeout(Duration::from_secs(30), async {
        let directory = std::env::temp_dir().join(format!("pc-cli-{}-{}", std::process::id(), unused_port()));
        std::fs::create_dir(&directory).unwrap();
        let directory = Directory(directory);
        let ingress_key = directory.0.join("ingress.json");
        let egress_key = directory.0.join("egress.json");
        let ingress_public = command_json(&["keygen", "--identity-file", ingress_key.to_str().unwrap()]);
        let egress_public = command_json(&["keygen", "--identity-file", egress_key.to_str().unwrap()]);
        assert_owner_and_mode(&ingress_key, 0o600);
        assert_owner_and_mode(&egress_key, 0o600);
        let egress_port = unused_port();
        let proxy_port = unused_port();
        let egress_socket = directory.0.join("e.sock");
        let ingress_socket = directory.0.join("i.sock");
        let egress_address = format!("127.0.0.1:{egress_port}");
        let egress_config_dir = directory.0.join("egress-conf");
        std::fs::create_dir(&egress_config_dir).unwrap();
        let egress_config = egress_config_dir.join("egress.yaml");
        std::fs::write(&egress_config, format!(
            "apiVersion: pathchord.io/v1\nkind: EgressService\nmetadata: {{name: exit}}\nspec: {{bind: '{egress_address}', identity: ../egress.key, authorizationDb: ../auth.db, controlSocket: ../e.sock}}\n"
        )).unwrap();
        let mut egress = spawn("pathchord-egressd", &["-c", egress_config.to_str().unwrap(), "--identity", egress_key.to_str().unwrap()], &directory.0);
        wait_for_socket(&egress_socket, &mut egress).await;
        assert_owner_and_mode(&egress_socket, 0o660);
        let enrolled = command_json(&["--config", egress_config.to_str().unwrap(), "enroll", "add",
            "--ingress-id", "entry", "--public-key", ingress_public["public_key"].as_str().unwrap()]);
        assert_eq!(enrolled["ok"], true);

        for (options, expected) in [
            (vec!["--expected-generation", "0", "--yes"], "GenerationConflict"),
            (vec![], "confirmation declined"),
        ] {
            let output = Command::new(&binaries()["pathchordctl"])
                .args(["--socket", egress_socket.to_str().unwrap(), "enroll", "revoke", "--ingress-id", "entry"])
                .args(options)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains(expected), "{output:?}");
        }

        let transit = relay::HttpRelay::bind(egress_address.parse().unwrap()).await;
        let transit_port = transit.port;
        let yaml = format!(r#"apiVersion: pathchord.io/v1
kind: Egress
metadata: {{name: exit}}
spec:
  host: 127.0.0.1
  port: {egress_port}
  publicKey: {public}
  capabilities: {{tcp: true, udp: true}}
  transit: {{}}
  trafficPolicyRef: default
---
apiVersion: pathchord.io/v1
kind: TransitProxy
metadata: {{name: relay}}
spec: {{protocol: http, host: 127.0.0.1, port: {transit_port}}}
---
apiVersion: pathchord.io/v1
kind: TrafficPolicy
metadata: {{name: default}}
spec: {{scheduler: effectiveCapacityWeighted}}
---
apiVersion: pathchord.io/v1
kind: EgressRule
metadata: {{name: egress-route}}
spec: {{order: 10, catchAll: true, egressRef: exit}}
---
apiVersion: pathchord.io/v1
kind: Listener
metadata: {{name: mixed}}
spec: {{type: mixed, bind: '127.0.0.1:{proxy_port}', protocols: [tcp, udp]}}
---
apiVersion: pathchord.io/v1
kind: DNSPolicy
metadata: {{name: default}}
spec: {{defaultRoute: local, local: {{servers: ['127.0.0.1:53']}}}}
---
apiVersion: pathchord.io/v1
kind: FallbackPolicy
metadata: {{name: default}}
spec: {{action: reject}}
"#, public = egress_public["public_key"].as_str().unwrap());
        let config_path = directory.0.join("conf.d");
        std::fs::create_dir(&config_path).unwrap();
        for (index, document) in yaml.split("\n---\n").enumerate() {
            std::fs::write(config_path.join(format!("{index:02}.yaml")), document).unwrap();
        }
        std::fs::write(config_path.join("service.yaml"),
            "apiVersion: pathchord.io/v1\nkind: IngressService\nmetadata: {name: local}\nspec: {ingressId: entry, dataDir: ../data, credentialsDir: ../credentials, controlSocket: ../i.sock}\n"
        ).unwrap();
        let mut ingress = spawn("pathchord-ingressd", &["-C", config_path.to_str().unwrap(), "--identity", ingress_key.to_str().unwrap()], &directory.0);
        wait_for_socket(&ingress_socket, &mut ingress).await;
        assert_owner_and_mode(&ingress_socket, 0o660);
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            let status = command_json(&["--config-dir", config_path.to_str().unwrap(), "get", "status"]);
            assert_eq!(status["ok"], true);
            if status["result"]["ready_paths"].as_u64().unwrap() > 0 {
                break;
            }
            assert!(Instant::now() < deadline, "Ingress did not admit a Path: {status}");
            tokio::time::sleep(Duration::from_millis(30)).await;
        }

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_address = origin.local_addr().unwrap();
        let origin_task = Task(tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") { header.push(stream.read_u8().await.unwrap()); }
            assert!(header.starts_with(b"GET /smoke HTTP/1.1"));
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nready").await.unwrap();
        }));
        let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        client.write_all(format!("GET http://{origin_address}/smoke HTTP/1.1\r\nHost: {origin_address}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200"), "unexpected proxy response: {}", String::from_utf8_lossy(&response));
        assert!(response.ends_with(b"ready"));

        for socks in [false, true] {
            for reset in [false, true] {
                tokio::time::timeout(Duration::from_secs(4),
                    check_server_first_and_terminal_result(proxy_port, socks, reset))
                    .await.unwrap_or_else(|_| panic!("server-first timeout (socks={socks}, reset={reset})"));
            }
        }

        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_address = target.local_addr().unwrap();
        let udp_task = Task(tokio::spawn(async move {
            let mut data = [0; 128];
            let mut original = None;
            for _ in 0..2 {
                let (count, peer) = target.recv_from(&mut data).await.unwrap();
                assert_eq!(&data[..count], b"datagram");
                assert_eq!(*original.get_or_insert(peer), peer);
                target.send_to(&data[..count], peer).await.unwrap();
            }
        }));
        let mut control = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        control.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0; 2]; control.read_exact(&mut method).await.unwrap(); assert_eq!(method, [5, 0]);
        control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut relay = [0; 10]; control.read_exact(&mut relay).await.unwrap(); assert_eq!(&relay[..4], &[5, 0, 0, 1]);
        let relay = std::net::SocketAddr::from(([relay[4], relay[5], relay[6], relay[7]], u16::from_be_bytes([relay[8], relay[9]])));
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1]; packet.extend_from_slice(&target_address.port().to_be_bytes()); packet.extend_from_slice(b"datagram");
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap(); udp.send_to(&packet, relay).await.unwrap();
        let mut data = [0; 128]; let (count, _) = udp.recv_from(&mut data).await.unwrap(); assert_eq!(&data[..count], packet);
        let transit = interrupt_transit(transit,egress_address.parse().unwrap(),proxy_port,&ingress_socket,(&udp,relay,&packet)).await;
        drop(control);
        let replacement = std::fs::read_to_string(&egress_config).unwrap()
            .replace(&format!("127.0.0.1:{egress_port}"), "127.0.0.1:7444");
        std::fs::write(&egress_config, replacement).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let status = command_json(&["--socket", egress_socket.to_str().unwrap(), "get", "status"]);
            assert_eq!(status["result"]["runtime"]["running"], true);
            if status["result"]["runtime"]["configuration"]["state"] == "restart_required" {
                break;
            }
            assert!(Instant::now() < deadline, "Egress did not report a restart requirement: {status}");
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        for process in [&mut ingress, &mut egress] {
            assert!(Command::new("kill").args(["-TERM", &process.0.id().to_string()]).status().unwrap().success());
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(status) = process.0.try_wait().unwrap() {
                    assert!(status.success(), "service must complete graceful SIGTERM shutdown: {status}");
                    break;
                }
                assert!(Instant::now() < deadline, "service shutdown timed out");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        assert!(!ingress_socket.exists());
        assert!(!egress_socket.exists());
        drop(transit); drop(origin_task); drop(udp_task);
    }).await.expect("bounded two-process CLI smoke test");
}

#![cfg(not(target_os = "freebsd"))]

#[cfg(feature = "standalone")]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use pathchord_ingress::{
    FakePacketDevice, IngressPlatformFactories, PacketDevice, TunDeviceConfig,
    TunPacketDeviceFactory,
};
#[cfg(feature = "standalone")]
use pathchord_ingress_service::{ServiceError, preflight_embedded, run_embedded};
use tokio::sync::oneshot;
use tokio::time::timeout;

const PROFILE: &str = include_str!("../../../examples/ingress-tun.yaml");

#[derive(Debug)]
struct TestTun(Arc<FakePacketDevice>);

impl TunPacketDeviceFactory for TestTun {
    fn create(&self, plan: &TunDeviceConfig) -> Result<Arc<dyn PacketDevice>, String> {
        assert_eq!(usize::from(plan.mtu), self.0.mtu());
        Ok(self.0.clone())
    }
}

#[cfg(feature = "standalone")]
fn example() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/ingress-tun.yaml")
}

#[cfg(feature = "standalone")]
#[tokio::test]
async fn preflight_rejects_host_overrides_and_invalid_capture_before_device_acquisition() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("profile.yaml");
    let (listener, policies) = PROFILE.split_once("---").unwrap();
    let (_, fallback) = policies.split_once("---").unwrap();
    // A missing DNSPolicy is rejected by graph validation before host checks.
    std::fs::write(&file, format!("{listener}---{fallback}")).unwrap();
    assert!(matches!(
        preflight_embedded(file.clone()).await,
        Err(ServiceError::Reload(
            pathchord_ingress::ReloadError::InvalidInitialConfiguration
        ))
    ));
    for profile in [
        include_str!("../../../examples/ingress-direct.yaml").to_owned(),
        PROFILE.replace("[tcp, udp]", "[udp]"),
        PROFILE.replace("[tcp, udp]", "[tcp]"),
        format!(
            "{}---\n{PROFILE}",
            listener
                .replace("pathchord-tun", "extra")
                .replace("interface: PathChord", "interface: More")
                .replace("198.18.0.1", "198.18.1.1")
        ),
        format!(
            "{PROFILE}---\napiVersion: pathchord.io/v1\nkind: IngressService\nmetadata:\n  name: host\nspec:\n  controlSocket: /tmp/forbidden.sock\n"
        ),
    ] {
        std::fs::write(&file, &profile).unwrap();
        let result = preflight_embedded(file.clone()).await;
        assert!(
            matches!(result, Err(ServiceError::InvalidEmbeddedProfile)),
            "unexpected preflight result {result:?} for fixture {profile}"
        );
    }
}

#[cfg(feature = "standalone")]
#[tokio::test]
async fn stopping_before_start_does_not_claim_the_device_or_signal_readiness() {
    let temp = tempfile::tempdir().unwrap();
    let (ready, started) = oneshot::channel();
    let (stop, stopped) = oneshot::channel();
    stop.send(()).unwrap();
    run_embedded(
        example(),
        temp.path().to_owned(),
        IngressPlatformFactories::default(),
        ready,
        stopped,
    )
    .await
    .unwrap();
    assert!(started.await.is_err());
    assert!(temp.path().read_dir().unwrap().next().is_none());
}

#[cfg(feature = "standalone")]
#[tokio::test]
async fn embedded_service_releases_the_tun_on_stop_and_host_disconnect() {
    let temp = tempfile::tempdir().unwrap();
    let plan = preflight_embedded(example()).await.unwrap();
    for disconnect in [false, true] {
        let device = FakePacketDevice::new(plan.mtu.into(), 1);
        let factories = IngressPlatformFactories {
            tun: Arc::new(TestTun(Arc::clone(&device))),
            ..IngressPlatformFactories::default()
        };
        let (ready, started) = oneshot::channel();
        let (stop, stopped) = oneshot::channel();
        let service = run_embedded(example(), temp.path().to_owned(), factories, ready, stopped);
        let lifecycle = async {
            started.await.unwrap();
            assert!(Arc::strong_count(&device) > 1);
            assert!(temp.path().join("state/ingress-control.db").is_file());
            if disconnect {
                drop(stop);
            } else {
                stop.send(()).unwrap();
            }
        };
        let (result, ()) = timeout(Duration::from_secs(10), async {
            tokio::join!(service, lifecycle)
        })
        .await
        .unwrap();
        result.unwrap();
        assert_eq!(Arc::strong_count(&device), 1);
    }
}

#[cfg(feature = "standalone")]
#[tokio::test]
async fn revoke_during_tun_handoff_suppresses_readiness_and_joins_workers() {
    #[derive(Debug)]
    struct RevokingTun {
        device: Arc<FakePacketDevice>,
        stop: std::sync::Mutex<Option<oneshot::Sender<()>>>,
    }

    impl TunPacketDeviceFactory for RevokingTun {
        fn create(&self, _: &TunDeviceConfig) -> Result<Arc<dyn PacketDevice>, String> {
            self.stop.lock().unwrap().take().unwrap().send(()).unwrap();
            Ok(self.device.clone())
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let device = FakePacketDevice::new(1500, 1);
    let (ready, started) = oneshot::channel();
    let (stop, stopped) = oneshot::channel();
    let factories = IngressPlatformFactories {
        tun: Arc::new(RevokingTun {
            device: Arc::clone(&device),
            stop: std::sync::Mutex::new(Some(stop)),
        }),
        ..IngressPlatformFactories::default()
    };
    timeout(
        Duration::from_secs(5),
        run_embedded(example(), temp.path().to_owned(), factories, ready, stopped),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(started.await.is_err());
    assert_eq!(Arc::strong_count(&device), 1);
}

async fn command(
    manager: &pathchord_ingress_service::EmbeddedManagement,
    request: serde_json::Value,
) -> serde_json::Value {
    let manager = manager.clone();
    let result = tokio::task::spawn_blocking(move || manager.request(&request.to_string()))
        .await
        .unwrap();
    assert!(!result.contains("private-token") && !result.contains("secret-value"));
    serde_json::from_str(&result).unwrap()
}

#[tokio::test]
async fn managed_profile_selects_only_current_nodes_and_redacts_provider_data() {
    use pathchord_ingress_service::{AndroidProfile, embedded_management, run_embedded_managed};
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let temp = tempfile::tempdir().unwrap();
    let provider = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = provider.local_addr().unwrap();
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    let profile = format!(
        "{PROFILE}---
apiVersion: pathchord.io/v1
kind: Subscription
metadata: {{name: source}}
spec:
  source: {{type: clash, url: 'http://{addr}/private-token'}}
  refresh: {{intervalSeconds: 3600, timeoutSeconds: 3, maxAttempts: 1, backoffSeconds: 1}}
---
apiVersion: pathchord.io/v1
kind: TransitProxy
metadata: {{name: local}}
spec: {{protocol: direct}}
---
apiVersion: pathchord.io/v1
kind: NodeProbePolicy
metadata: {{name: check}}
spec:
  target: {{host: 127.0.0.1, port: {port}}}
  intervalSeconds: 3600
  timeoutSeconds: 1
"
    );
    let source = tokio::spawn(async move {
        for name in ["first", "replacement"] {
            let (mut stream, _) = provider.accept().await.unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                header.push(stream.read_u8().await.unwrap());
            }
            let body = format!(
                "proxies: [{{name: {name}, type: http, server: 127.0.0.1, port: 1, username: user, password: secret-value}}]"
            );
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        }
    });
    let (ready, started) = oneshot::channel();
    let (stop, stopped) = oneshot::channel();
    let (manager, receiver) = embedded_management();
    let factories = IngressPlatformFactories {
        tun: Arc::new(TestTun(FakePacketDevice::new(1500, 8))),
        ..Default::default()
    };
    let service = run_embedded_managed(
        temp.path().join("config/ingress.yaml"),
        temp.path().join("private"),
        factories,
        ready,
        stopped,
        receiver,
        AndroidProfile {
            yaml: zeroize::Zeroizing::new(profile.into_bytes()),
            identity: None,
        },
    );
    let host = async {
        started.await.unwrap();
        assert!(
            !temp
                .path()
                .join("private/state/ingress-control.db")
                .exists()
        );
        assert!(!temp.path().join("config/ingress.yaml").exists());
        assert_eq!(
            command(&manager, json!({"op":"snapshot","actor":"admin"})).await["error"],
            "MALFORMED_REQUEST"
        );
        let snapshot = || command(&manager, json!({"op":"snapshot"}));
        let before = loop {
            let before = snapshot().await;
            if before["nodes"].as_array().unwrap().len() >= 2 {
                break before;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(before["sessions"], 0);
        let imported = before["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["protocol"] == "http")
            .unwrap();
        assert_eq!(imported["eligible"], true);
        let select = json!({"op":"select","generation":before["generation"],"requestId":"select","id":imported["id"]});
        let selected = command(&manager, select.clone()).await;
        assert_eq!(selected["ok"], true, "{selected:?}");
        assert_eq!(command(&manager, select).await, selected);
        let after = snapshot().await;
        assert!(
            after["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n["selected"] == true)
        );
        assert_eq!(
            command(
                &manager,
                json!({"op":"probe","generation":after["generation"],"requestId":"select"})
            )
            .await["error"],
            "IDEMPOTENCY_CONFLICT"
        );
        let probe = command(
            &manager,
            json!({"op":"probe","generation":after["generation"],"requestId":"probe"}),
        )
        .await;
        assert_eq!(probe["ok"], true);
        let refresh = json!({"op":"refresh","generation":after["generation"],"id":after["subscriptions"][0]["id"],"requestId":"refresh"});
        let receipt = command(&manager, refresh.clone()).await;
        assert_eq!(receipt["ok"], true, "{receipt:?}");
        assert_eq!(command(&manager, refresh).await, receipt);
        source.await.unwrap();
        loop {
            let updated = snapshot().await;
            if !updated["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n["id"] == imported["id"])
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(command(&manager,json!({"op":"select","generation":after["generation"],"requestId":"stale","id":imported["id"]})).await["error"],"GENERATION_CONFLICT");
        stop.send(()).unwrap();
    };
    let (result, ()) = timeout(Duration::from_secs(15), async {
        tokio::join!(Box::pin(service), Box::pin(host))
    })
    .await
    .unwrap();
    result.unwrap();
    assert_eq!(
        command(&manager, json!({"op":"snapshot"})).await["error"],
        "UNAVAILABLE"
    );
}

#![cfg(not(target_os = "freebsd"))]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use pathchord_ingress::{
    FakePacketDevice, IngressPlatformFactories, PacketDevice, TunDeviceConfig,
    TunPacketDeviceFactory,
};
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

fn example() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/ingress-tun.yaml")
}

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

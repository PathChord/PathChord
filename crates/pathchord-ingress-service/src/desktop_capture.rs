//! Temporary, interface-scoped desktop capture. No existing route is replaced.
//! A non-persistent TUN owns its routes, including during partial setup.
use pathchord_ingress::{PacketDevice, TunDeviceConfig, TunPacketDeviceFactory, TunRsPacketDevice};
use std::{
    io,
    sync::{Arc, Mutex},
};

#[cfg(windows)]
pub mod windows;

struct Factory(Mutex<Option<Arc<dyn PacketDevice>>>);
impl std::fmt::Debug for Factory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DesktopTun")
    }
}
impl TunPacketDeviceFactory for Factory {
    fn create(&self, config: &TunDeviceConfig) -> Result<Arc<dyn PacketDevice>, String> {
        if *config
            != TunDeviceConfig::parse("PathChord", "198.18.0.1/30", 1500)
                .map_err(|e| e.to_string())?
        {
            return Err("unexpected desktop adapter shape".into());
        }
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or_else(|| "duplicate desktop adapter".into())
    }
}

pub(super) async fn prepare(
    config: &pathchord_policy::PolicyConfig,
) -> io::Result<Option<Arc<dyn TunPacketDeviceFactory>>> {
    let Ok(mode) = std::env::var("PATHCHORD_DESKTOP_TUN") else {
        return Ok(None);
    };
    let capture = match mode.as_str() {
        "adapter" => false,
        "capture" => true,
        _ => return Err(io::Error::other("invalid desktop capture mode")),
    };
    let mut listeners = config
        .listeners
        .iter()
        .filter(|l| l.kind == pathchord_policy::ListenerKind::Tun);
    let tun = listeners
        .next()
        .ok_or_else(|| io::Error::other("missing desktop adapter"))?;
    if listeners.next().is_some()
        || tun.interface.as_deref() != Some("PathChord")
        || tun.address.as_deref() != Some("198.18.0.1/30")
        || tun.mtu.unwrap_or(1500) != 1500
        || capture
            && (config.dns_policy.is_none()
                || tun.protocols.len() != 2
                || !tun.allowed_sources.is_empty()
                || !pathchord_transit::outbound::network_plan()
                    .is_some_and(|p| p.primary.is_some()))
    {
        return Err(io::Error::other("invalid desktop capture prerequisites"));
    }
    #[cfg(windows)]
    let device = windows::launch(capture).await?;
    #[cfg(target_os = "linux")]
    let device: Arc<dyn PacketDevice> = Arc::new(create(capture)?);
    Ok(Some(Arc::new(Factory(Mutex::new(Some(device))))))
}

fn create(capture: bool) -> io::Result<TunRsPacketDevice> {
    for nic in getifaddrs::getifaddrs()? {
        #[cfg(windows)]
        if nic.description.eq_ignore_ascii_case("PathChord") {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        if nic.name.eq_ignore_ascii_case("PathChord")
            || nic
                .address
                .ip_addr()
                .is_some_and(|ip| matches!(ip.to_string().as_str(), "198.18.0.1" | "fd42:7063::1"))
        {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
    }
    #[cfg(target_os = "linux")]
    if std::path::Path::new("/sys/class/net/PathChord").try_exists()? {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists));
    }
    #[cfg(windows)]
    windows::preflight(capture)?;
    let device = TunRsPacketDevice::create_desktop(capture).map_err(io::Error::other)?;
    if capture {
        #[cfg(windows)]
        windows::routes()?;
        #[cfg(target_os = "linux")]
        linux_routes()?;
    }
    Ok(device)
}

#[cfg(target_os = "linux")]
fn linux_routes() -> io::Result<()> {
    use std::process::Command;
    let ip = if std::path::Path::new("/usr/sbin/ip").is_file() {
        "/usr/sbin/ip"
    } else {
        "/usr/bin/ip"
    };
    for (family, prefix) in [
        ("-4", "0.0.0.0/1"),
        ("-4", "128.0.0.0/1"),
        ("-6", "::/1"),
        ("-6", "8000::/1"),
    ] {
        let current = Command::new(ip)
            .args([family, "route", "show", "table", "main", "exact", prefix])
            .output()?;
        if !current.status.success() || !current.stdout.is_empty() {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        if !Command::new(ip)
            .args([
                family,
                "route",
                "add",
                prefix,
                "dev",
                "PathChord",
                "proto",
                "static",
                "metric",
                "42",
            ])
            .status()?
            .success()
        {
            return Err(io::Error::other("desktop route installation failed"));
        }
    }
    Ok(())
}

#[cfg(all(target_os = "linux", test))]
mod tests {
    use super::*;
    use std::process::Command;

    fn ip(args: &[&str]) -> String {
        let out = Command::new("ip").args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    #[tokio::test]
    #[ignore = "disposable QEMU guest only"]
    async fn capture_owns_only_fresh_adapter_routes() {
        assert_eq!(
            std::env::var("PATHCHORD_CAPTURE_LAB").as_deref(),
            Ok("guest")
        );
        let before = ip(&["route", "show"]);
        let v6 = ip(&["-6", "route", "show"]);
        let dev = create(true).unwrap();
        assert!(ip(&["route", "get", "8.8.8.8"]).contains("dev PathChord"));
        assert!(ip(&["-6", "route", "get", "2001:db8:4::1"]).contains("dev PathChord"));
        assert!(create(true).is_err());
        drop(dev);
        assert_eq!(ip(&["route", "show"]), before);
        assert_eq!(ip(&["-6", "route", "show"]), v6);
        ip(&["route", "add", "128.0.0.0/1", "dev", "lo"]);
        assert!(create(true).is_err());
        assert!(!ip(&["route", "show"]).contains("PathChord"));
        assert!(ip(&["route", "show"]).contains("128.0.0.0/1 dev lo"));
        ip(&["route", "del", "128.0.0.0/1", "dev", "lo"]);
    }
    #[test]
    #[ignore = "echo endpoint inside isolated QEMU namespace"]
    fn desktop_capture_sink() {
        use std::io::{Read, Write};
        assert_eq!(
            std::env::var("PATHCHORD_CAPTURE_LAB").as_deref(),
            Ok("guest")
        );
        let tcp = std::net::TcpListener::bind("203.0.113.1:9000").unwrap();
        let udp = std::net::UdpSocket::bind("203.0.113.1:9000").unwrap();
        std::fs::write("/tmp/sink-ready", "ok").unwrap();
        for expected in ["192.0.2.1", "192.0.3.1", "192.0.2.1"] {
            let (mut conn, addr) = tcp.accept().unwrap();
            assert_eq!(addr.ip().to_string(), expected);
            let mut buf = [0; 4];
            conn.read_exact(&mut buf).unwrap();
            conn.write_all(&buf).unwrap();
            let (n, peer) = udp.recv_from(&mut buf).unwrap();
            assert_eq!(peer.ip().to_string(), expected);
            udp.send_to(&buf[..n], peer).unwrap();
        }
    }
    #[tokio::test]
    #[ignore = "isolated QEMU two-interface test"]
    async fn desktop_capture_switches_live_flows() {
        use pathchord_ingress::{
            IngressDataPlane, IngressDataPlaneConfig, TunFlowRuntime, TunFlowRuntimeConfig,
        };
        use pathchord_policy::{FallbackAction, Generation, PolicyConfig, ValidatedPolicySnapshot};
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        assert_eq!(
            std::env::var("PATHCHORD_CAPTURE_LAB").as_deref(),
            Ok("guest")
        );
        let links = Arc::new(crate::desktop_network::Links::start().unwrap().unwrap());
        let watcher = tokio::spawn(async move {
            links.watch().await;
        });
        let config = TunDeviceConfig::parse("PathChord", "198.18.0.1/30", 1500).unwrap();
        let device = Arc::new(create(true).unwrap());
        let mut cfg =
            TunFlowRuntimeConfig::from_tun(pathchord_ingress::ListenerId::new("capture"), &config);
        cfg.addresses.extend(device.additional_address());
        let policy = ValidatedPolicySnapshot::new(
            Generation::new(1),
            PolicyConfig {
                fallback: Some(FallbackAction::Direct),
                ..Default::default()
            },
        )
        .unwrap();
        let plane = Arc::new(
            IngressDataPlane::new(IngressDataPlaneConfig::new("test", None, policy)).unwrap(),
        );
        let runtime =
            TunFlowRuntime::new(cfg, plane.clone(), plane.clone(), Default::default()).unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(runtime.run(device, async move {
            let _ = rx.await;
        }));
        for (action, want) in [("up", 1), ("down", 2), ("up", 1)] {
            ip(&["link", "set", "lan0", action]);
            if action == "up" {
                ip(&[
                    "route",
                    "replace",
                    "default",
                    "via",
                    "192.0.2.2",
                    "dev",
                    "lan0",
                    "metric",
                    "100",
                ]);
            }
            tokio::time::timeout(Duration::from_secs(10), async {
                while pathchord_transit::outbound::network_plan().unwrap().primary != Some(want) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .unwrap();
            assert!(ip(&["route", "get", "203.0.113.1"]).contains("dev PathChord"));
            tokio::time::timeout(Duration::from_secs(8), async {
                let mut tcp = tokio::net::TcpStream::connect("203.0.113.1:9000")
                    .await
                    .unwrap();
                tcp.write_all(b"ping").await.unwrap();
                let mut buf = [0; 4];
                tcp.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping");
                let udp = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
                udp.connect("203.0.113.1:9000").await.unwrap();
                udp.send(b"pong").await.unwrap();
                udp.recv(&mut buf).await.unwrap();
                assert_eq!(&buf, b"pong");
            })
            .await
            .unwrap();
            println!("verified TCP and UDP on physical link {want}");
        }
        tx.send(()).unwrap();
        task.await.unwrap().unwrap();
        watcher.abort();
        assert!(!ip(&["route", "show"]).contains("PathChord"));
    }
}

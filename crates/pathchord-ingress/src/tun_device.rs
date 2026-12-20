//! TUN packet-device lifecycle and packet-to-flow seam.

use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use thiserror::Error;
use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunDeviceConfig {
    pub name: String,
    pub address: IpAddr,
    pub prefix: u8,
    pub mtu: u16,
}

impl TunDeviceConfig {
    pub fn parse(
        name: impl Into<String>,
        address: &str,
        mtu: u16,
    ) -> Result<Self, PacketDeviceError> {
        let (address, prefix) = address
            .split_once('/')
            .ok_or(PacketDeviceError::InvalidAddress)?;
        let address = address
            .parse::<IpAddr>()
            .map_err(|_| PacketDeviceError::InvalidAddress)?;
        let prefix = prefix
            .parse::<u8>()
            .map_err(|_| PacketDeviceError::InvalidAddress)?;
        if (address.is_ipv4() && prefix > 32)
            || (address.is_ipv6() && prefix > 128)
            || !(576..=u16::MAX).contains(&mtu)
        {
            return Err(PacketDeviceError::InvalidAddress);
        }
        let name = name.into();
        if name.is_empty() {
            return Err(PacketDeviceError::InvalidName);
        }
        Ok(Self {
            name,
            address,
            prefix,
            mtu,
        })
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PacketDeviceError {
    #[error("TUN interface name is invalid")]
    InvalidName,
    #[error("TUN address, prefix, or MTU is invalid")]
    InvalidAddress,
    #[error("TUN device I/O failed: {0}")]
    Io(String),
    #[error("packet flow engine failed: {0}")]
    Flow(String),
    #[error("fake packet device is closed")]
    Closed,
}

#[async_trait]
pub trait PacketDevice: std::fmt::Debug + Send + Sync {
    fn mtu(&self) -> usize;

    /// Additional interface address installed by a dual-stack platform host.
    fn additional_address(&self) -> Option<(IpAddr, u8)> {
        None
    }

    async fn receive_packet(&self) -> Result<Vec<u8>, PacketDeviceError>;

    async fn send_packet(&self, packet: &[u8]) -> Result<(), PacketDeviceError>;
}

/// Mature TCP/IP engines implement this seam; PathChord does not reconstruct
/// TCP or UDP directly from IP packets in the platform adapter.
#[async_trait]
pub trait PacketFlowEngine: std::fmt::Debug + Send + Sync {
    async fn ingest_packet(&self, packet: Vec<u8>) -> Result<Vec<Vec<u8>>, PacketDeviceError>;
}

#[cfg(not(any(target_os = "freebsd", target_os = "android")))]
pub struct TunRsPacketDevice {
    device: tun_rs::AsyncDevice,
    additional: Option<(IpAddr, u8)>,
    mtu: usize,
}

#[cfg(not(any(target_os = "freebsd", target_os = "android")))]
impl std::fmt::Debug for TunRsPacketDevice {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TunRsPacketDevice")
            .field("mtu", &self.mtu)
            .finish_non_exhaustive()
    }
}

#[cfg(not(any(target_os = "freebsd", target_os = "android")))]
impl TunRsPacketDevice {
    pub fn create(config: &TunDeviceConfig) -> Result<Self, PacketDeviceError> {
        Self::create_inner(config, false)
    }
    /// Use a fresh adapter so all device-scoped routes disappear with its last handle.
    pub fn create_desktop(dual_stack: bool) -> Result<Self, PacketDeviceError> {
        let config = TunDeviceConfig::parse("PathChord", "198.18.0.1/30", 1500)?;
        Self::create_inner(&config, dual_stack)
    }
    fn create_inner(config: &TunDeviceConfig, dual_stack: bool) -> Result<Self, PacketDeviceError> {
        let mut builder = tun_rs::DeviceBuilder::new()
            .name(config.name.clone())
            .mtu(config.mtu);
        #[cfg(windows)]
        let _driver_lock;
        #[cfg(windows)]
        {
            let driver = std::env::current_exe()
                .map_err(|e| PacketDeviceError::Io(e.to_string()))?
                .with_file_name("wintun.dll");
            // Do not load an unverified DLL from a user-writable installation.
            // Hold a read-only shared handle across LoadLibrary.
            use std::{io::Read, os::windows::fs::OpenOptionsExt};
            let mut file = std::fs::File::options()
                .read(true)
                .share_mode(1)
                .open(&driver)
                .map_err(|err| PacketDeviceError::Io(err.to_string()))?;
            let mut bytes = Vec::new();
            (&mut file)
                .take(1024 * 1024)
                .read_to_end(&mut bytes)
                .map_err(|err| PacketDeviceError::Io(err.to_string()))?;
            let expected = match std::env::consts::ARCH {
                "x86_64" => "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
                "aarch64" => "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
                _ => {
                    return Err(PacketDeviceError::Io(
                        "unsupported Wintun architecture".into(),
                    ));
                }
            };
            let digest = orion::hazardous::hash::sha2::sha256::Sha256::digest(&bytes)
                .map_err(|_| PacketDeviceError::Io("driver verification failed".into()))?;
            if digest
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
                != expected
            {
                return Err(PacketDeviceError::Io("wrong Wintun driver".into()));
            }
            _driver_lock = file;
            builder = builder.wintun_file(
                driver
                    .to_str()
                    .ok_or(PacketDeviceError::InvalidName)?
                    .to_owned(),
            );
        }
        builder = match config.address {
            IpAddr::V4(address) => builder.ipv4(address, config.prefix, None),
            IpAddr::V6(address) => builder.ipv6(address, config.prefix),
        };
        let additional = if dual_stack {
            let address = std::net::Ipv6Addr::new(0xfd42, 0x7063, 0, 0, 0, 0, 0, 1);
            builder = builder.ipv6(address, 64);
            Some((IpAddr::V6(address), 64))
        } else {
            None
        };
        let device = builder
            .build_async()
            .map_err(|error| PacketDeviceError::Io(error.to_string()))?;
        Ok(Self {
            device,
            additional,
            mtu: usize::from(config.mtu),
        })
    }
}

#[cfg(not(any(target_os = "freebsd", target_os = "android")))]
#[async_trait]
impl PacketDevice for TunRsPacketDevice {
    fn additional_address(&self) -> Option<(IpAddr, u8)> {
        self.additional
    }
    fn mtu(&self) -> usize {
        self.mtu
    }

    async fn receive_packet(&self) -> Result<Vec<u8>, PacketDeviceError> {
        let mut packet = vec![0_u8; self.mtu];
        let length = self
            .device
            .recv(&mut packet)
            .await
            .map_err(|error| PacketDeviceError::Io(error.to_string()))?;
        packet.truncate(length);
        Ok(packet)
    }

    async fn send_packet(&self, packet: &[u8]) -> Result<(), PacketDeviceError> {
        if packet.len() > self.mtu {
            return Err(PacketDeviceError::Io(
                "packet exceeds configured MTU".to_owned(),
            ));
        }
        let written = self
            .device
            .send(packet)
            .await
            .map_err(|error| PacketDeviceError::Io(error.to_string()))?;
        if written != packet.len() {
            return Err(PacketDeviceError::Io("partial TUN packet write".to_owned()));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct FakePacketDevice {
    mtu: usize,
    inbound: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    injector: mpsc::Sender<Vec<u8>>,
    outbound: Mutex<Vec<Vec<u8>>>,
}

impl FakePacketDevice {
    #[must_use]
    pub fn new(mtu: usize, capacity: usize) -> Arc<Self> {
        let (injector, inbound) = mpsc::channel(capacity.max(1));
        Arc::new(Self {
            mtu,
            inbound: tokio::sync::Mutex::new(inbound),
            injector,
            outbound: Mutex::new(Vec::new()),
        })
    }

    pub async fn inject(&self, packet: Vec<u8>) -> Result<(), PacketDeviceError> {
        self.injector
            .send(packet)
            .await
            .map_err(|_| PacketDeviceError::Closed)
    }

    #[must_use]
    pub fn outbound(&self) -> Vec<Vec<u8>> {
        self.outbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn take_outbound(&self) -> Vec<Vec<u8>> {
        std::mem::take(
            &mut *self
                .outbound
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

#[async_trait]
impl PacketDevice for FakePacketDevice {
    fn mtu(&self) -> usize {
        self.mtu
    }

    async fn receive_packet(&self) -> Result<Vec<u8>, PacketDeviceError> {
        self.inbound
            .lock()
            .await
            .recv()
            .await
            .ok_or(PacketDeviceError::Closed)
    }

    async fn send_packet(&self, packet: &[u8]) -> Result<(), PacketDeviceError> {
        if packet.len() > self.mtu {
            return Err(PacketDeviceError::Io(
                "packet exceeds configured MTU".to_owned(),
            ));
        }
        self.outbound
            .lock()
            .map_err(|_| PacketDeviceError::Closed)?
            .push(packet.to_vec());
        Ok(())
    }
}

pub async fn run_packet_device<D, E, F>(
    device: Arc<D>,
    engine: Arc<E>,
    shutdown: F,
) -> Result<(), PacketDeviceError>
where
    D: PacketDevice + 'static,
    E: PacketFlowEngine + 'static,
    F: Future<Output = ()> + Send,
{
    let mut shutdown = Box::pin(shutdown);
    loop {
        let packet = tokio::select! {
            () = shutdown.as_mut() => return Ok(()),
            packet = device.receive_packet() => packet?,
        };
        let responses = tokio::select! {
            () = shutdown.as_mut() => return Ok(()),
            responses = engine.ingest_packet(packet) => responses?,
        };
        for response in responses {
            tokio::select! {
                () = shutdown.as_mut() => return Ok(()),
                result = device.send_packet(&response) => result?,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    #[derive(Debug)]
    struct EchoEngine;

    #[async_trait]
    impl PacketFlowEngine for EchoEngine {
        async fn ingest_packet(
            &self,
            mut packet: Vec<u8>,
        ) -> Result<Vec<Vec<u8>>, PacketDeviceError> {
            packet.reverse();
            Ok(vec![packet])
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires a disposable QEMU network namespace with /dev/net/tun"]
    async fn desktop_tun_create_and_release() {
        let config = TunDeviceConfig::parse("PathChord", "198.18.0.1/30", 1500).unwrap();
        let link = std::path::Path::new("/sys/class/net/PathChord");
        assert!(!link.exists());
        let device = TunRsPacketDevice::create(&config).unwrap();
        assert!(link.exists());
        assert_eq!(device.mtu(), 1500);
        drop(device);
        for _ in 0..50 {
            if !link.exists() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("TUN remained after owner exit");
    }

    #[test]
    fn validates_tun_configuration() {
        let config = TunDeviceConfig::parse("PathChord", "198.18.0.1/30", 1500).unwrap();
        assert_eq!(config.address, "198.18.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(config.prefix, 30);
        assert_eq!(config.mtu, 1500);
        assert!(TunDeviceConfig::parse("", "198.18.0.1/30", 1500).is_err());
        assert!(TunDeviceConfig::parse("PathChord", "198.18.0.1/33", 1500).is_err());
    }

    #[tokio::test]
    async fn fake_device_exercises_packet_flow_and_shutdown() {
        let device = FakePacketDevice::new(1500, 4);
        let (shutdown, signal) = oneshot::channel();
        let runner = tokio::spawn(run_packet_device(
            Arc::clone(&device),
            Arc::new(EchoEngine),
            async move {
                let _ = signal.await;
            },
        ));
        device.inject(vec![1, 2, 3, 4]).await.unwrap();
        for _ in 0..100 {
            if !device.outbound().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(device.outbound(), vec![vec![4, 3, 2, 1]]);
        shutdown.send(()).unwrap();
        runner.await.unwrap().unwrap();
    }
}

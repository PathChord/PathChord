//! One VPN establishment supplies exactly one nonblocking descriptor.
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use pathchord_ingress::{PacketDevice, PacketDeviceError, TunDeviceConfig, TunPacketDeviceFactory};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

// The debug host installs this exact plan. Reject incompatible profiles before
// VPN establishment and recheck at the point where the descriptor is consumed.
const MTU: usize = 1500;
pub fn compatible(config: &TunDeviceConfig) -> bool {
    config.address == Ipv4Addr::new(198, 18, 0, 1)
        && config.prefix == 30
        && usize::from(config.mtu) == MTU
}

#[derive(Debug)]
pub struct AndroidFactory(pub Mutex<Option<OwnedFd>>);

impl TunPacketDeviceFactory for AndroidFactory {
    fn create(&self, config: &TunDeviceConfig) -> Result<Arc<dyn PacketDevice>, String> {
        if !compatible(config) {
            return Err("profile does not match VPN interface plan".into());
        }
        let fd = self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or("VPN descriptor already consumed")?;
        let flags = fcntl(&fd, FcntlArg::F_GETFL).map_err(|e| e.to_string())?;
        if !OFlag::from_bits_retain(flags).contains(OFlag::O_NONBLOCK) {
            return Err("blocking VPN descriptor".into());
        }
        // SAFETY: File owns this duplicate exclusively. Its descriptor is stable
        // until deregistration and is never exposed for replacement or closing.
        #[allow(unsafe_code)]
        let registered = unsafe { AsyncFd::register(File::from(fd)) };
        registered
            .map(|io| Arc::new(AndroidPacketDevice(io)) as Arc<dyn PacketDevice>)
            .map_err(|e| e.to_string())
    }
}

#[derive(Debug)]
struct AndroidPacketDevice(AsyncFd<File>);

fn io_error(e: io::Error) -> PacketDeviceError {
    PacketDeviceError::Io(e.to_string())
}

#[async_trait]
impl PacketDevice for AndroidPacketDevice {
    fn mtu(&self) -> usize {
        MTU
    }

    fn additional_address(&self) -> Option<(IpAddr, u8)> {
        Some((Ipv6Addr::new(0xfd00, 0x7063, 0, 0, 0, 0, 0, 1).into(), 126))
    }

    async fn receive_packet(&self) -> Result<Vec<u8>, PacketDeviceError> {
        let mut buf = vec![0; MTU + 1];
        let n = self
            .0
            .async_io(Interest::READABLE, |mut fd| fd.read(&mut buf))
            .await
            .map_err(io_error)?;
        if n == 0 {
            return Err(PacketDeviceError::Closed);
        }
        if n > MTU {
            return Err(PacketDeviceError::Io("oversized VPN packet".into()));
        }
        buf.truncate(n);
        Ok(buf)
    }

    async fn send_packet(&self, packet: &[u8]) -> Result<(), PacketDeviceError> {
        if packet.is_empty() || packet.len() > MTU {
            return Err(PacketDeviceError::Io("invalid VPN packet length".into()));
        }
        let n = self
            .0
            .async_io(Interest::WRITABLE, |mut fd| fd.write(packet))
            .await
            .map_err(io_error)?;
        if n != packet.len() {
            return Err(PacketDeviceError::Io("partial VPN packet write".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    fn plan() -> TunDeviceConfig {
        TunDeviceConfig::parse("PathChord", "198.18.0.1/30", 1500).unwrap()
    }

    // Count just this socket, so unrelated tests opening files cannot skew the result.
    fn copies(socket: &UnixDatagram) -> usize {
        let name = std::fs::read_link(format!("/proc/self/fd/{}", socket.as_raw_fd())).unwrap();
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .flatten()
            .filter(|f| std::fs::read_link(f.path()).is_ok_and(|p| p == name))
            .count()
    }

    fn factory(socket: &UnixDatagram) -> AndroidFactory {
        AndroidFactory(Mutex::new(Some(
            crate::duplicate(socket.as_raw_fd()).unwrap(),
        )))
    }

    #[tokio::test]
    async fn invalid_plan_and_failed_handoff_release_only_the_copy() {
        assert!(crate::duplicate(-1).is_err());
        let (socket, _peer) = UnixDatagram::pair().unwrap();
        assert!(factory(&socket).create(&plan()).is_err()); // blocking
        socket.set_nonblocking(true).unwrap();
        for (address, mtu) in [
            ("198.18.0.1/24", 1500),
            ("fd00::1/64", 1500),
            ("198.18.0.1/30", 1024),
        ] {
            let config = TunDeviceConfig::parse("PathChord", address, mtu).unwrap();
            assert!(factory(&socket).create(&config).is_err());
            assert_eq!(copies(&socket), 1);
        }
    }

    #[tokio::test]
    async fn one_owner_preserves_datagrams_and_cancels_a_pending_read() {
        let (socket, peer) = UnixDatagram::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let factory = factory(&socket);
        let device = factory.create(&plan()).unwrap();
        assert!(factory.create(&plan()).is_err());
        assert_eq!(copies(&socket), 2);
        assert_eq!(
            device.additional_address(),
            Some(("fd00:7063::1".parse().unwrap(), 126))
        );
        peer.send(b"one").unwrap();
        peer.send(b"two").unwrap();
        assert_eq!(device.receive_packet().await.unwrap(), b"one");
        assert_eq!(device.receive_packet().await.unwrap(), b"two");
        device.send_packet(b"three").await.unwrap();
        let mut buf = [0; 5];
        assert_eq!(peer.recv(&mut buf).unwrap(), 5);
        assert_eq!(&buf, b"three");
        assert!(device.send_packet(&[0; MTU + 1]).await.is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(10), device.receive_packet())
                .await
                .is_err()
        );
        drop(device);
        assert_eq!(copies(&socket), 1);
    }
}

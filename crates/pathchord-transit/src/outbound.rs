//! Protect and bind each outer socket before network use. Hosted resolution
//! uses the same physical Network as the dial and rejects stale results.
mod network;
mod socket;
use network::Lease;
pub(crate) use network::current_network;
pub use network::{
    NetworkGuard, NetworkHost, NetworkId, NetworkMode, NetworkPlan, install_network, lookup_host,
    network_changed, network_changes, network_plan, network_usage, report_network_state,
    with_network,
};
pub use socket::{TcpStream, UdpSocket};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpSocket;

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::sync::RwLock;

    struct Protector {
        protect: Box<dyn Fn(i32) -> bool + Send + Sync>,
        roots: rustls::RootCertStore,
    }

    static ACTIVE: RwLock<Option<Arc<Protector>>> = RwLock::new(None);

    #[must_use = "retain until the service has stopped"]
    pub struct ProtectorGuard(());

    impl Drop for ProtectorGuard {
        fn drop(&mut self) {
            let old = ACTIVE.write().unwrap_or_else(|e| e.into_inner()).take();
            drop(old);
        }
    }

    /// Install a synchronous callback for borrowed socket descriptors. It must
    /// neither close nor retain them. Roots come from the OS trust manager.
    pub fn install_protector(
        protect: impl Fn(i32) -> bool + Send + Sync + 'static,
        certificates: Vec<Vec<u8>>,
    ) -> io::Result<ProtectorGuard> {
        let mut roots = rustls::RootCertStore::empty();
        for der in certificates {
            roots.add(der.into()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid platform trust anchor")
            })?;
        }
        let mut active = ACTIVE.write().unwrap_or_else(|e| e.into_inner());
        if active.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "VPN owner already active",
            ));
        }
        *active = Some(Arc::new(Protector {
            protect: Box::new(protect),
            roots,
        }));
        Ok(ProtectorGuard(()))
    }

    fn active() -> Option<Arc<Protector>> {
        ACTIVE.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(super) fn required() -> bool {
        cfg!(target_os = "android") || active().is_some()
    }

    pub(crate) fn system_roots() -> Option<rustls::RootCertStore> {
        active().map(|owner| owner.roots.clone())
    }

    pub(super) fn prepare(socket: &impl AsRawFd) -> io::Result<()> {
        // Release the lock before entering the platform callback.
        let protected = match active() {
            Some(owner) => (owner.protect)(socket.as_raw_fd()),
            None => !cfg!(target_os = "android"),
        };
        if !protected {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VPN socket protection failed",
            ));
        }
        Ok(())
    }
}

#[cfg(unix)]
pub(crate) use unix::system_roots;
#[cfg(unix)]
pub use unix::{ProtectorGuard, install_protector};

pub(crate) fn required() -> bool {
    #[cfg(unix)]
    return unix::required();
    #[cfg(not(unix))]
    false
}

pub async fn connect_tcp(address: SocketAddr) -> io::Result<TcpStream> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    #[cfg(unix)]
    unix::prepare(&socket)?;
    if let Some(ip) = network::source(address.is_ipv4())? {
        socket.bind(SocketAddr::new(ip, 0))?;
    }
    let lease = Lease::bind(&socket)?;
    Ok(TcpStream(socket.connect(address).await?, lease))
}

pub async fn bind_udp(bind: impl tokio::net::ToSocketAddrs) -> io::Result<UdpSocket> {
    let socket = if network_plan().is_some() {
        let mut addr = tokio::net::lookup_host(bind)
            .await?
            .next()
            .ok_or_else(|| io::Error::other("no bind address"))?;
        if addr.ip().is_unspecified()
            && let Some(ip) = network::source(addr.is_ipv4())?
        {
            addr.set_ip(ip);
        }
        tokio::net::UdpSocket::bind(addr).await?
    } else {
        tokio::net::UdpSocket::bind(bind).await?
    };
    #[cfg(unix)]
    unix::prepare(&socket)?;
    let lease = Lease::bind(&socket)?;
    Ok(UdpSocket(socket, lease))
}

pub(crate) async fn connect_udp(host: &str, port: u16) -> io::Result<UdpSocket> {
    for address in lookup_host((host, port)).await? {
        let bind = if address.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = bind_udp(bind).await?;
        if socket.connect(address).await.is_ok() {
            return Ok(socket);
        }
    }
    Err(io::Error::other("UDP destination unavailable"))
}

pub(crate) fn bind_quic(bind: SocketAddr) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
    let mut bind = bind;
    if bind.ip().is_unspecified()
        && let Some(ip) = network::source(bind.is_ipv4())?
    {
        bind.set_ip(ip);
    }
    let socket = std::net::UdpSocket::bind(bind)?;
    #[cfg(unix)]
    unix::prepare(&socket)?;
    let lease = Lease::bind(&socket)?;
    let socket = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, socket)?;
    Ok(Arc::new(socket::QuicSocket(socket, lease)))
}

pub(crate) fn quic_endpoint(bind: SocketAddr) -> io::Result<quinn::Endpoint> {
    if !required() {
        return quinn::Endpoint::client(bind);
    }
    quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        bind_quic(bind)?,
        Arc::new(quinn::TokioRuntime),
    )
}

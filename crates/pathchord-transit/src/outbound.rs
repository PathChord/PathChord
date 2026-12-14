//! Application-owned sockets must be prepared before connect or first send.
//! Android has one active VPN owner per process. Keep the guard until all its
//! workers have joined. Platform DNS lookups use Android's resolver under the
//! host application's VPN exclusion, independently of these socket callbacks.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::{TcpSocket, TcpStream, UdpSocket};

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
    socket.connect(address).await
}

pub async fn bind_udp(bind: impl tokio::net::ToSocketAddrs) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(bind).await?;
    #[cfg(unix)]
    unix::prepare(&socket)?;
    Ok(socket)
}

pub(crate) async fn connect_udp(host: &str, port: u16) -> io::Result<UdpSocket> {
    for address in tokio::net::lookup_host((host, port)).await? {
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

pub(crate) fn bind_quic(bind: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind(bind)?;
    #[cfg(unix)]
    unix::prepare(&socket)?;
    Ok(socket)
}

pub(crate) fn quic_endpoint(bind: SocketAddr) -> io::Result<quinn::Endpoint> {
    if !required() {
        return quinn::Endpoint::client(bind);
    }
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        bind_quic(bind)?,
        Arc::new(quinn::TokioRuntime),
    )
}

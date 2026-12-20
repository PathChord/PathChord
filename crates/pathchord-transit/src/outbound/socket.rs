//! Charge the outermost I/O only. Protocol and TLS wrappers sit above these sockets.
use super::network::Lease;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use shadowsocks::relay::udprelay::{DatagramReceive, DatagramSend, DatagramSocket};
use std::{
    io,
    io::IoSliceMut,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Debug)]
pub struct TcpStream(pub(super) tokio::net::TcpStream, pub(super) Lease);

fn written(r: &Poll<io::Result<usize>>) -> usize {
    if let Poll::Ready(Ok(n)) = r { *n } else { 0 }
}

impl TcpStream {
    pub fn nodelay(&self) -> io::Result<bool> {
        self.0.nodelay()
    }
    pub fn set_nodelay(&self, v: bool) -> io::Result<()> {
        self.0.set_nodelay(v)
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.0.peer_addr()
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Self(socket, lease) = self.get_mut();
        let before = buf.filled().len();
        lease.io(None, || {
            let r = Pin::new(socket).poll_read(cx, buf);
            (r, buf.filled().len() - before)
        })?
    }
}
impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self(socket, lease) = self.get_mut();
        lease.io(Some(buf.len()), || {
            let r = Pin::new(socket).poll_write(cx, buf);
            let n = written(&r);
            (r, n)
        })?
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[derive(Debug)]
pub struct UdpSocket(pub(super) tokio::net::UdpSocket, pub(super) Lease);
impl UdpSocket {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
    pub async fn connect(&self, address: SocketAddr) -> io::Result<()> {
        self.0.connect(address).await
    }
    pub async fn send(&self, bytes: &[u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_send(cx, bytes)).await
    }
    pub async fn recv(&self, bytes: &mut [u8]) -> io::Result<usize> {
        let mut buf = ReadBuf::new(bytes);
        std::future::poll_fn(|cx| self.poll_recv(cx, &mut buf)).await?;
        Ok(buf.filled().len())
    }
}
impl DatagramSocket for UdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}
impl DatagramReceive for UdpSocket {
    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        self.1.io(None, || {
            let result = self.0.poll_recv(cx, buf);
            (result, buf.filled().len() - before)
        })?
    }
    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let before = buf.filled().len();
        self.1.io(None, || {
            let result = self.0.poll_recv_from(cx, buf);
            (result, buf.filled().len() - before)
        })?
    }
    fn poll_recv_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_recv_ready(cx)
    }
}
impl DatagramSend for UdpSocket {
    fn poll_send(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.1.io(Some(buf.len()), || {
            let r = self.0.poll_send(cx, buf);
            let n = written(&r);
            (r, n)
        })?
    }
    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        addr: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        self.1.io(Some(buf.len()), || {
            let r = self.0.poll_send_to(cx, buf, addr);
            let n = written(&r);
            (r, n)
        })?
    }
    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_send_ready(cx)
    }
}

#[derive(Debug)]
pub(super) struct QuicSocket(pub(super) Arc<dyn AsyncUdpSocket>, pub(super) Lease);
impl AsyncUdpSocket for QuicSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.0.clone().create_io_poller()
    }
    fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
        self.1.io(Some(t.contents.len()), || {
            let result = self.0.try_send(t);
            let bytes = if result.is_ok() { t.contents.len() } else { 0 };
            (result, bytes)
        })?
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.1.io(None, || {
            let r = self.0.poll_recv(cx, bufs, meta);
            let n = meta.iter().take(written(&r)).map(|m| m.len).sum();
            (r, n)
        })?
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.0.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.0.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
}

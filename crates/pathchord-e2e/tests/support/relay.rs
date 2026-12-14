//! A loopback-only Transit Proxy shared by the in-process and daemon tests.

use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

pub(super) struct HttpRelay {
    pub(super) port: u16,
    task: JoinHandle<()>,
}

impl HttpRelay {
    pub(super) async fn bind(egress: SocketAddr) -> Self {
        Self::bind_at(egress, 0).await
    }

    pub(super) async fn bind_at(egress: SocketAddr, port: u16) -> Self {
        assert!(egress.ip().is_loopback());
        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    next = listener.accept() => {
                        let (client, _) = next.unwrap();
                        connections.spawn(serve(client, egress));
                    }
                    Some(result) = connections.join_next(), if !connections.is_empty() => {
                        result.unwrap();
                    }
                }
            }
        });
        Self { port, task }
    }
}

impl Drop for HttpRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(mut client: TcpStream, egress: SocketAddr) {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        assert!(header.len() < 8192);
        match client.read_u8().await {
            Ok(byte) => header.push(byte),
            Err(error)
                if error.kind() == std::io::ErrorKind::UnexpectedEof && header.is_empty() =>
            {
                return;
            }
            Err(error) => panic!("incomplete Transit CONNECT: {error}"),
        }
    }
    assert!(header.starts_with(format!("CONNECT {egress} HTTP/1.1\r\n").as_bytes()));
    let mut target = TcpStream::connect(egress).await.unwrap();
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .unwrap();
    let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
}

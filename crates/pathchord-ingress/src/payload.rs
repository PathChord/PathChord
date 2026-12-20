//! Successful application payload I/O only. Keep live route evidence bounded.
use crate::{BoxedLocalConnection, BoxedUdpFlowHandle, UdpFlowError, UdpFlowHandle};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Debug, Default)]
struct Bytes {
    up: AtomicU64,
    down: AtomicU64,
}
#[derive(Debug)]
struct Live {
    listener: String,
    protocol: &'static str,
    route: String,
    bytes: Bytes,
}
#[derive(Debug, Default)]
pub(crate) struct Payload {
    total: Bytes,
    sequence: AtomicU64,
    live: Mutex<BTreeMap<u64, Arc<Live>>>,
    hits: Mutex<BTreeMap<String, u64>>,
}
#[derive(Debug)]
struct Meter<T> {
    inner: T,
    owner: Arc<Payload>,
    id: u64,
    flow: Arc<Live>,
}
impl Payload {
    pub fn hit(&self, rule: String) {
        let mut hits = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        if hits.len() < 4096 || hits.contains_key(&rule) {
            *hits.entry(rule).or_default() += 1;
        }
    }
    pub fn snapshot(&self, details: bool) -> Value {
        let mut result =
            json!({"up":self.total.up.load(Relaxed),"down":self.total.down.load(Relaxed)});
        if details {
            let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
            result["items"]=Value::Array(live.iter().take(100).map(|(id,v)|json!({"id":id,"listener":v.listener,"protocol":v.protocol,"route":v.route,"up":v.bytes.up.load(Relaxed),"down":v.bytes.down.load(Relaxed)})).collect());
            result["more"] = json!(live.len() > 100);
            result["hits"] = json!(*self.hits.lock().unwrap_or_else(|e| e.into_inner()));
        }
        result
    }
    fn meter<T>(
        self: &Arc<Self>,
        inner: T,
        listener: &str,
        protocol: &'static str,
        route: String,
    ) -> Meter<T> {
        let id = self.sequence.fetch_add(1, Relaxed);
        let flow = Arc::new(Live {
            listener: listener.into(),
            protocol,
            route,
            bytes: Bytes::default(),
        });
        let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        if live.len() < 1024 {
            live.insert(id, flow.clone());
        }
        Meter {
            inner,
            owner: self.clone(),
            id,
            flow,
        }
    }
    pub fn tcp(
        self: &Arc<Self>,
        inner: BoxedLocalConnection,
        listener: &str,
        route: String,
    ) -> BoxedLocalConnection {
        Box::new(self.meter(inner, listener, "tcp", route))
    }
    pub fn udp(
        self: &Arc<Self>,
        inner: BoxedUdpFlowHandle,
        listener: &str,
        route: String,
    ) -> BoxedUdpFlowHandle {
        Box::new(self.meter(Some(inner), listener, "udp", route))
    }
}
impl<T> Meter<T> {
    fn up(&self, n: usize) {
        self.owner.total.up.fetch_add(n as u64, Relaxed);
        self.flow.bytes.up.fetch_add(n as u64, Relaxed);
    }
    fn down(&self, n: usize) {
        self.owner.total.down.fetch_add(n as u64, Relaxed);
        self.flow.bytes.down.fetch_add(n as u64, Relaxed);
    }
}
impl<T> Drop for Meter<T> {
    fn drop(&mut self) {
        self.owner
            .live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}
impl AsyncRead for Meter<BoxedLocalConnection> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            self.down(buf.filled().len() - before);
        }
        result
    }
}
impl AsyncWrite for Meter<BoxedLocalConnection> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            self.up(n);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
#[async_trait::async_trait]
impl UdpFlowHandle for Meter<Option<BoxedUdpFlowHandle>> {
    fn can_send(&self) -> bool {
        self.inner.as_ref().unwrap().can_send()
    }
    async fn send(&mut self, payload: Vec<u8>) -> Result<(), UdpFlowError> {
        let n = payload.len();
        self.inner.as_mut().unwrap().send(payload).await?;
        self.up(n);
        Ok(())
    }
    async fn receive(&mut self) -> Option<Vec<u8>> {
        let payload = self.inner.as_mut().unwrap().receive().await?;
        self.down(payload.len());
        Some(payload)
    }
    async fn close(mut self: Box<Self>) -> Result<(), UdpFlowError> {
        self.inner.take().unwrap().close().await
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn counts_live_payload_and_keeps_totals_after_close() {
        let monitor = Arc::new(Payload::default());
        let (a, mut b) = tokio::io::duplex(64);
        let mut stream = monitor.tcp(Box::new(a), "test", "direct".into());
        stream.write_all(b"out").await.unwrap();
        b.write_all(b"in").await.unwrap();
        stream.read_exact(&mut [0; 2]).await.unwrap();
        assert_eq!(monitor.snapshot(true)["items"][0]["up"], 3);
        drop(stream);
        assert_eq!(monitor.snapshot(true)["items"], json!([]));
        assert_eq!(monitor.snapshot(false), json!({"up":3,"down":2}));
    }
}

//! Stream end-of-life accounting shared by both Session directions.

use std::io::{ErrorKind, Result as IoResult};
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

/// A duplex pipe alone reports EOF whenever the actor closes its end. Publish
/// the reset before aborting the worker, whose drop wakes the blocked reader.
pub(super) struct IngressStream {
    pub(super) io: DuplexStream,
    pub(super) reset: Arc<AtomicBool>,
}

impl IngressStream {
    fn check_reset(&self) -> IoResult<()> {
        if self.reset.load(Ordering::Acquire) {
            return Err(ErrorKind::ConnectionReset.into());
        }
        Ok(())
    }
}

impl AsyncRead for IngressStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<IoResult<()>> {
        let before = buf.filled().len();
        std::task::ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        if buf.filled().len() == before {
            self.check_reset()?;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for IngressStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<IoResult<usize>> {
        self.check_reset()?;
        let result = Pin::new(&mut self.io).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Err(_))) {
            self.check_reset()?;
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        self.check_reset()?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        self.check_reset()?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

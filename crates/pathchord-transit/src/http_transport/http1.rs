//! HTTP/1 carrier handshake. A peer can require the first payload before responding.

use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader, ReadBuf};

use super::{MAX_HEADER, MAX_WRITE};
use crate::BoxedTransitConnection;

pub(super) struct Http1Io {
    io: BufReader<BoxedTransitConnection>,
    request: Option<Vec<u8>>,
    reader_waiting_for_write: Option<std::task::Waker>,
    content_length: bool,
    outgoing: Bytes,
    response: Option<Vec<u8>>,
    timeout: Duration,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    failed: bool,
}

impl Http1Io {
    pub(super) fn new(
        io: BoxedTransitConnection,
        request: Vec<u8>,
        content_length: bool,
        timeout: Duration,
    ) -> Self {
        Self {
            io: BufReader::new(io),
            request: Some(request),
            reader_waiting_for_write: None,
            content_length,
            outgoing: Bytes::new(),
            response: Some(Vec::new()),
            timeout,
            deadline: None,
            failed: false,
        }
    }

    fn start(&mut self, payload: &[u8]) {
        if let Some(mut request) = self.request.take() {
            if self.content_length && !payload.is_empty() {
                request
                    .extend_from_slice(format!("Content-Length: {}\r\n", payload.len()).as_bytes());
            }
            request.extend_from_slice(b"\r\n");
            request.extend_from_slice(payload);
            self.outgoing = request.into();
            if let Some(waker) = self.reader_waiting_for_write.take() {
                waker.wake();
            }
        }
    }

    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.outgoing.is_empty() {
            let count = ready!(Pin::new(self.io.get_mut()).poll_write(cx, &self.outgoing))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.outgoing.advance(count);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let timeout = self.timeout;
        let deadline = self
            .deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
        if deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        if self.content_length && self.request.is_some() {
            // A concurrent read must not commit the length of an empty request.
            self.reader_waiting_for_write = Some(cx.waker().clone());
        } else {
            self.start(&[]);
        }
        ready!(self.poll_send(cx))?;
        ready!(Pin::new(self.io.get_mut()).poll_flush(cx))?;

        let response = self.response.as_mut().expect("waiting for response");
        loop {
            let buf = ready!(Pin::new(&mut self.io).poll_fill_buf(cx))?;
            if buf.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            let saved = response.len();
            let count = buf.len().min(MAX_HEADER - saved);
            response.extend_from_slice(&buf[..count]);
            let scan = saved.saturating_sub(3);
            if let Some(end) = response[scan..]
                .windows(4)
                .position(|bytes| bytes == b"\r\n\r\n")
            {
                let end = scan + end + 4;
                validate_response(&response[..end])?;
                Pin::new(&mut self.io).consume(end - saved);
                self.response = None;
                self.deadline = None;
                return Poll::Ready(Ok(()));
            }
            if response.len() == MAX_HEADER {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP transport header too large",
                )));
            }
            Pin::new(&mut self.io).consume(count);
        }
    }
}

fn validate_response(response: &[u8]) -> io::Result<()> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HTTP transport response",
        )
    };
    let text = std::str::from_utf8(response).map_err(|_| invalid())?;
    let mut lines = text.split("\r\n");
    let mut status = lines.next().ok_or_else(invalid)?.split_whitespace();
    if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) || status.next() != Some("200") {
        return Err(invalid());
    }
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').ok_or_else(invalid)?;
        http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid())?;
        http::HeaderValue::from_str(value.trim()).map_err(|_| invalid())?;
    }
    Ok(())
}

impl AsyncRead for Http1Io {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if self.response.is_some()
            && let Err(error) = ready!(self.poll_response(cx))
        {
            self.failed = true;
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Http1Io {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.request.is_some() {
            let count = data.len().min(MAX_WRITE);
            self.start(&data[..count]);
            // The first payload is now owned by this buffered writer. A flush,
            // read or later write drains any remainder after backpressure.
            if let Poll::Ready(Err(error)) = self.poll_send(cx) {
                self.failed = true;
                return Poll::Ready(Err(error));
            }
            return Poll::Ready(Ok(count));
        }
        ready!(self.poll_send(cx))?;
        Pin::new(self.io.get_mut()).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        Pin::new(self.io.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        Pin::new(self.io.get_mut()).poll_shutdown(cx)
    }
}

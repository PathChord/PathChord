use async_trait::async_trait;
use pathchord_core::{FrameCodecError, PathFrame, ProtocolLimits, WIRE_PROFILE_V2_VERSION};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::CompleteFrameTransport;

const PREFIX_LEN: usize = 2;
// Two id128 fields, five varints, and no padding.
const MAX_HEADER_LEN: usize = 2 * 16 + 5 * 8;
const MIN_HEADER_LEN: usize = 2 * 16 + 5;

#[derive(Debug, Error)]
pub enum TlsRecordStreamError {
    #[error("Path TLS stream I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("Path frame failed: {0}")]
    Frame(#[from] FrameCodecError),
    #[error("Path frame length {0} is outside the profile limits")]
    InvalidFrameLength(usize),
}

/// PathChord frames carried as plaintext by an authenticated TLS byte stream.
pub struct TlsRecordStream<S> {
    io: S,
    limits: ProtocolLimits,
}

impl<S> TlsRecordStream<S> {
    pub const fn new(io: S, limits: ProtocolLimits) -> Self {
        Self { io, limits }
    }

    pub(crate) fn set_limits(&mut self, limits: ProtocolLimits) {
        self.limits = limits;
    }

    pub fn into_inner(self) -> S {
        self.io
    }
}

impl<S: AsyncWrite + Unpin> TlsRecordStream<S> {
    pub(crate) async fn write_flight(&mut self, encoded: &[u8]) -> Result<(), std::io::Error> {
        self.io.write_all(encoded).await?;
        self.io.flush().await
    }
}

#[async_trait]
impl<S: AsyncRead + AsyncWrite + Send + Unpin> CompleteFrameTransport for TlsRecordStream<S> {
    type Error = TlsRecordStreamError;

    async fn send_frame(&mut self, frame: PathFrame) -> Result<(), Self::Error> {
        let encoded = encode_frame(&frame, self.limits)?;
        self.io.write_all(&encoded).await?;
        self.io.flush().await?;
        Ok(())
    }

    async fn receive_frame(&mut self) -> Result<Option<PathFrame>, Self::Error> {
        read_frame(&mut self.io, self.limits).await
    }
}

pub(crate) fn encode_frame(
    frame: &PathFrame,
    limits: ProtocolLimits,
) -> Result<Vec<u8>, TlsRecordStreamError> {
    let mut encoded = Vec::with_capacity(PREFIX_LEN + MAX_HEADER_LEN + frame.payload().len());
    encoded.extend_from_slice(&[0; PREFIX_LEN]);
    frame.encode_into(WIRE_PROFILE_V2_VERSION, limits, &mut encoded)?;
    let length = encoded.len() - PREFIX_LEN;
    let length =
        u16::try_from(length).map_err(|_| TlsRecordStreamError::InvalidFrameLength(length))?;
    encoded[..PREFIX_LEN].copy_from_slice(&length.to_be_bytes());
    Ok(encoded)
}

pub(crate) async fn read_frame(
    io: &mut (impl AsyncRead + Unpin),
    limits: ProtocolLimits,
) -> Result<Option<PathFrame>, TlsRecordStreamError> {
    let mut prefix = [0; PREFIX_LEN];
    if io.read(&mut prefix[..1]).await? == 0 {
        return Ok(None);
    }
    io.read_exact(&mut prefix[1..]).await?;
    let length = usize::from(u16::from_be_bytes(prefix));
    if !(MIN_HEADER_LEN..=MAX_HEADER_LEN + limits.max_frame_payload()).contains(&length) {
        return Err(TlsRecordStreamError::InvalidFrameLength(length));
    }
    let mut encoded = vec![0; length];
    io.read_exact(&mut encoded).await?;
    let frame = PathFrame::decode_version(&encoded, limits, WIRE_PROFILE_V2_VERSION)?;
    Ok(Some(frame))
}

const ISSUE_INITIAL_TICKETS: u8 = 1;
const REPLACE_MISSING_TICKETS: u8 = 2;

#[derive(Default)]
pub(crate) struct TicketRefill {
    pending: std::sync::atomic::AtomicU8,
    pub(crate) ready: tokio::sync::Notify,
}

impl TicketRefill {
    pub(crate) fn request(&self) {
        self.pending.store(
            REPLACE_MISSING_TICKETS,
            std::sync::atomic::Ordering::Release,
        );
        self.ready.notify_one();
    }
}

pub(crate) struct TicketIssuer<S> {
    stream: tokio_rustls::server::TlsStream<S>,
    refill: std::sync::Arc<TicketRefill>,
    session_id: pathchord_core::SessionId,
    store: std::sync::Arc<crate::SessionTicketStore>,
}

impl<S> TicketIssuer<S> {
    pub(crate) fn new(
        mut stream: tokio_rustls::server::TlsStream<S>,
        session_id: pathchord_core::SessionId,
        refill: std::sync::Arc<TicketRefill>,
        store: std::sync::Arc<crate::SessionTicketStore>,
    ) -> Self {
        stream
            .get_mut()
            .1
            .set_resumption_data(&session_id.to_be_bytes());
        refill
            .pending
            .store(ISSUE_INITIAL_TICKETS, std::sync::atomic::Ordering::Release);
        refill.ready.notify_one();
        Self {
            stream,
            refill,
            session_id,
            store,
        }
    }

    fn issue_pending(&mut self) -> std::io::Result<()> {
        let request = self
            .refill
            .pending
            .swap(0, std::sync::atomic::Ordering::AcqRel);
        if request != 0 {
            if request == REPLACE_MISSING_TICKETS {
                self.store.recover_full_inventory(self.session_id);
            }
            let tls = self.stream.get_mut().1;
            for _ in 0..8 {
                if !tls.issue_tls13_ticket().map_err(std::io::Error::other)? {
                    break;
                }
            }
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TicketIssuer<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TicketIssuer<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.issue_pending()?;
        std::pin::Pin::new(&mut self.stream).poll_write(context, buffer)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.issue_pending()?;
        std::pin::Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

//! Ordered TLS frames and bounded writer ownership for one authenticated Path.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::Poll;

use pathchord_core::{AckRange, FrameType, PathFrame, PathId, ProtocolLimits, StreamId};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, split};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{
    COMMAND_QUEUE_CAPACITY, OpenUdpError, PATH_WRITE_TIMEOUT, SessionDiagnostics,
    SessionRuntimeError,
};
use crate::diagnostics::{DiagnosticHistory, DiagnosticLevel, PathTerminationReason};
use crate::tls_records::TicketRefill;

pub(super) enum PathEvent {
    LocalCloseWritten {
        path_id: PathId,
    },
    WriteFailed {
        path_id: PathId,
        error: SessionRuntimeError,
    },
    Frame {
        path_id: PathId,
        frame: PathFrame,
    },
    Closed {
        path_id: PathId,
    },
    Failed {
        path_id: PathId,
        error: SessionRuntimeError,
    },
}

pub(super) struct PathWrite {
    pub(super) frame: PathFrame,
    pub(super) data_bytes: u64,
    pub(super) emission: Option<RecordEmission>,
    pub(super) udp: Option<UdpWrite>,
    pub(super) drain: Option<oneshot::Sender<Result<(), SessionRuntimeError>>>,
    pub(super) credits: WriteCredits,
}

pub(super) struct WriteCredits {
    pub(super) session: Option<OwnedSemaphorePermit>,
    pub(super) path: Option<OwnedSemaphorePermit>,
    pub(super) available: Arc<tokio::sync::Notify>,
}

impl Drop for WriteCredits {
    fn drop(&mut self) {
        self.session.take();
        self.path.take();
        self.available.notify_one();
    }
}

pub(super) struct StreamEmission {
    pub(super) stream_id: StreamId,
    pub(super) completed_bytes: Arc<Mutex<BTreeMap<StreamId, u64>>>,
    pub(super) intervals: Arc<Mutex<Vec<AckRange>>>,
    pub(super) range: AckRange,
}

pub(super) enum RecordEmission {
    Stream(StreamEmission),
    Control(Arc<Mutex<bool>>),
}

impl RecordEmission {
    async fn write_record<W: AsyncWrite + Unpin>(
        &self,
        io: &mut W,
        record: &[u8],
    ) -> Result<(), SessionRuntimeError> {
        match self {
            Self::Stream(stream) => {
                write_tracked_record(io, record, &stream.intervals, |intervals| {
                    stream.record(intervals)
                })
                .await
            }
            Self::Control(emitted) => {
                write_tracked_record(io, record, emitted, |sent| {
                    *sent = true;
                    Ok(())
                })
                .await
            }
        }
    }
}

async fn write_tracked_record<W, T>(
    io: &mut W,
    mut record: &[u8],
    state: &Mutex<T>,
    commit: impl Fn(&mut T) -> Result<(), SessionRuntimeError>,
) -> Result<(), SessionRuntimeError>
where
    W: AsyncWrite + Unpin,
{
    // The peer can respond on another thread as soon as the final poll_write
    // accepts the record. Release the lock on each partial write or Pending.
    while !record.is_empty() {
        let count = std::future::poll_fn(|cx| {
            let mut state = state
                .lock()
                .map_err(|_| SessionRuntimeError::InvalidRuntimeLimit)?;
            let count = std::task::ready!(Pin::new(&mut *io).poll_write(cx, record))?;
            if count == 0 {
                return Poll::Ready(Err(
                    std::io::Error::from(std::io::ErrorKind::WriteZero).into()
                ));
            }
            if count == record.len() {
                commit(&mut state)?;
            }
            Poll::Ready(Ok::<_, SessionRuntimeError>(count))
        })
        .await?;
        record = &record[count..];
    }
    Ok(())
}

impl StreamEmission {
    fn record(&self, intervals: &mut Vec<AckRange>) -> Result<(), SessionRuntimeError> {
        let new_bytes = super::stream_lifetime::insert_range(intervals, self.range);
        if new_bytes != 0 {
            let mut completed = self
                .completed_bytes
                .lock()
                .map_err(|_| SessionRuntimeError::InvalidRuntimeLimit)?;
            *completed.entry(self.stream_id).or_default() += new_bytes;
        }
        Ok(())
    }
}

pub(super) struct UdpWrite {
    pub(super) reply: Option<oneshot::Sender<Result<(), OpenUdpError>>>,
    // The original negotiated datagram budget and the Association outlive this write.
    pub(super) _permit: OwnedSemaphorePermit,
    pub(super) association: Option<Arc<()>>,
    pub(super) drained: Arc<tokio::sync::Notify>,
}

impl Drop for UdpWrite {
    fn drop(&mut self) {
        self.association.take();
        self.drained.notify_one();
    }
}

pub(super) struct PathWriteProgress {
    pub(super) written_bytes: AtomicU64,
    pub(super) frames_written: AtomicU64,
    pub(super) next_written_seq: AtomicU64,
    pub(super) failure: OnceLock<(PathTerminationReason, Option<u64>)>,
}

pub(super) struct PathRecords<S> {
    pub(super) io: S,
    pub(super) limits: ProtocolLimits,
    pub(super) next_frame_seq: u64,
    pub(super) preface: Vec<u8>,
    pub(super) ticket_refill: Option<Arc<TicketRefill>>,
}

impl<S> PathRecords<S> {
    pub(super) fn negotiate_limits(
        &mut self,
        ready: &pathchord_core::PathReady,
    ) -> Result<(), SessionRuntimeError> {
        self.limits = crate::admission::negotiated_limits(ready, self.limits)
            .map_err(|_| SessionRuntimeError::InvalidRuntimeLimit)?;
        Ok(())
    }
}

pub(super) struct PathIo {
    pub(super) queue_budget: Arc<Semaphore>,
    pub(super) progress: Arc<PathWriteProgress>,
    pub(super) next_frame_seq: u64,
    pub(super) sender: mpsc::Sender<PathWrite>,
    pub(super) ticket_refill: Option<Arc<TicketRefill>>,
    writer_task: JoinHandle<()>,
    reader_task: JoinHandle<()>,
}

impl PathIo {
    pub(super) fn start<S>(
        path_id: PathId,
        records: PathRecords<S>,
        queue_limit: usize,
        diagnostics: Option<&SessionDiagnostics>,
        events: &mpsc::Sender<PathEvent>,
    ) -> Result<Self, SessionRuntimeError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let PathRecords {
            io,
            limits,
            next_frame_seq,
            preface,
            ticket_refill,
        } = records;
        let (read, write) = split(io);
        let writer = RecordWriter {
            diagnostics: diagnostics.map(|context| Arc::clone(&context.history)),
            io: write,
            limits,
        };
        let reader = RecordReader { io: read, limits };
        let (sender, writes) = mpsc::channel(COMMAND_QUEUE_CAPACITY);
        let progress = Arc::new(PathWriteProgress {
            written_bytes: AtomicU64::default(),
            frames_written: AtomicU64::default(),
            next_written_seq: AtomicU64::new(next_frame_seq),
            failure: OnceLock::new(),
        });
        Ok(Self {
            queue_budget: Arc::new(Semaphore::new(queue_limit)),
            next_frame_seq,
            sender,
            reader_task: tokio::spawn(record_reader_loop(path_id, reader, events.clone())),
            writer_task: tokio::spawn(path_writer_loop(
                path_id,
                writer,
                writes,
                preface,
                ticket_refill.clone(),
                events.clone(),
                Arc::clone(&progress),
            )),
            progress,
            ticket_refill,
        })
    }

    pub(super) async fn stop(mut self) {
        self.writer_task.abort();
        self.reader_task.abort();
        let _ = (&mut self.writer_task).await;
        let _ = (&mut self.reader_task).await;
    }
}

impl Drop for PathIo {
    fn drop(&mut self) {
        self.writer_task.abort();
        self.reader_task.abort();
    }
}

struct RecordWriter<W> {
    diagnostics: Option<Arc<DiagnosticHistory>>,
    io: W,
    limits: ProtocolLimits,
}

impl<W> RecordWriter<W>
where
    W: AsyncWrite + Unpin,
{
    async fn send(
        &mut self,
        frame: PathFrame,
        emission: Option<RecordEmission>,
    ) -> Result<(), SessionRuntimeError> {
        let encoded = crate::tls_records::encode_frame(&frame, self.limits)?;
        let started = Instant::now();
        let result = tokio::time::timeout(PATH_WRITE_TIMEOUT, async {
            if let Some(emission) = emission {
                emission.write_record(&mut self.io, &encoded).await?;
            } else {
                self.io.write_all(&encoded).await?;
            }
            self.io.flush().await?;
            Ok::<_, SessionRuntimeError>(())
        })
        .await;
        if let Some(history) = &self.diagnostics {
            history.log(DiagnosticLevel::Trace, "carrier_write", || {
                let header = frame.header();
                let (outcome, io_kind) = match &result {
                    Ok(Ok(())) => ("success", None),
                    Ok(Err(SessionRuntimeError::Io(error))) => ("error", Some(format!("{:?}", error.kind()))),
                    Ok(Err(_)) => ("error", None),
                    Err(_) => ("timeout", None),
                };
                serde_json::json!({
                    "session_id":header.session_id().to_string(),"path_id":header.path_id().to_string(),
                    "frame_sequence":header.frame_seq(),"frame_type":header.frame_type() as u64,
                    "wire_bytes":encoded.len(),"elapsed_ms":started.elapsed().as_millis() as u64,
                    "deadline_ms":PATH_WRITE_TIMEOUT.as_millis() as u64,"outcome":outcome,"io_kind":io_kind,
                })
            });
        }
        result.map_err(|_| SessionRuntimeError::PathWriteTimeout {
            elapsed_ms: started.elapsed().as_millis() as u64,
        })??;
        Ok(())
    }
}

pub(super) struct RecordReader<R> {
    pub(super) io: R,
    pub(super) limits: ProtocolLimits,
}

pub(super) async fn record_reader_loop<R>(
    path_id: PathId,
    mut reader: RecordReader<R>,
    events: mpsc::Sender<PathEvent>,
) where
    R: AsyncRead + Send + Unpin + 'static,
{
    loop {
        let event = match crate::tls_records::read_frame(&mut reader.io, reader.limits).await {
            Ok(Some(frame)) => PathEvent::Frame { path_id, frame },
            Ok(None) => PathEvent::Closed { path_id },
            Err(error) => PathEvent::Failed {
                path_id,
                error: error.into(),
            },
        };
        let terminal = !matches!(event, PathEvent::Frame { .. });
        if events.send(event).await.is_err() || terminal {
            return;
        }
    }
}

async fn path_writer_loop<W>(
    path_id: PathId,
    mut writer: RecordWriter<W>,
    mut writes: mpsc::Receiver<PathWrite>,
    preface: Vec<u8>,
    ticket_refill: Option<Arc<TicketRefill>>,
    events: mpsc::Sender<PathEvent>,
    progress: Arc<PathWriteProgress>,
) where
    W: AsyncWrite + Send + Unpin + 'static,
{
    if !preface.is_empty() {
        let result = tokio::time::timeout(PATH_WRITE_TIMEOUT, async {
            writer.io.write_all(&preface).await?;
            writer.io.flush().await
        })
        .await;
        let failure = match result {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(SessionRuntimeError::Io(error)),
            Err(_) => Some(SessionRuntimeError::PathWriteTimeout {
                elapsed_ms: PATH_WRITE_TIMEOUT.as_millis() as u64,
            }),
        };
        if let Some(error) = failure {
            let _ = events.send(PathEvent::WriteFailed { path_id, error }).await;
            return;
        }
    }
    loop {
        let write = tokio::select! {
            write = writes.recv() => match write {
                Some(write) => write,
                None => return,
            },
            _ = async {
                if let Some(refill) = &ticket_refill {
                    refill.ready.notified().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                let result = tokio::time::timeout(PATH_WRITE_TIMEOUT, writer.io.flush()).await;
                let failure = match result {
                    Ok(Ok(())) => continue,
                    Ok(Err(error)) => SessionRuntimeError::Io(error),
                    Err(_) => SessionRuntimeError::PathWriteTimeout {
                        elapsed_ms: PATH_WRITE_TIMEOUT.as_millis() as u64,
                    },
                };
                let _ = events.send(PathEvent::WriteFailed { path_id, error: failure }).await;
                return;
            }
        };
        let seq = write.frame.header().frame_seq();
        let closing = write.frame.header().frame_type() == FrameType::PathClose;
        let result = writer.send(write.frame, write.emission).await;
        if let Err(error) = &result {
            let _ = progress
                .failure
                .set((error.write_termination_reason(), error.write_elapsed_ms()));
        } else {
            progress
                .frames_written
                .fetch_add(1, AtomicOrdering::Relaxed);
            progress
                .next_written_seq
                .store(seq + 1, AtomicOrdering::Release);
        }
        drop(write.credits);
        if let Some(mut udp) = write.udp
            && let Some(reply) = udp.reply.take()
        {
            let _ = reply.send(
                result
                    .as_ref()
                    .map(|_| ())
                    .map_err(|_| OpenUdpError::SessionClosed),
            );
        }
        if let Some(reply) = write.drain {
            let _ = reply.send(
                result
                    .as_ref()
                    .map(|_| ())
                    .map_err(|_| SessionRuntimeError::PathClosed),
            );
        }
        match result {
            Ok(()) if closing => {
                let _ = events.send(PathEvent::LocalCloseWritten { path_id }).await;
                return;
            }
            Ok(()) => {
                progress
                    .written_bytes
                    .fetch_add(write.data_bytes, AtomicOrdering::Relaxed);
            }
            Err(error) => {
                let _ = events.send(PathEvent::WriteFailed { path_id, error }).await;
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_emissions_merge_after_the_slow_path_catches_up() {
        let count = ProtocolLimits::HARD_MAX_ACK_RANGES as u64 + 1;
        let mut emission = StreamEmission {
            stream_id: StreamId::new(1).unwrap(),
            completed_bytes: Arc::default(),
            intervals: Arc::default(),
            range: AckRange { start: 0, end: 0 },
        };
        let mut intervals = emission.intervals.lock().unwrap();
        for parity in [1, 0, 1] {
            for n in 0..count {
                let start = 2 * n + parity;
                emission.range = AckRange { start, end: start };
                emission.record(&mut intervals).unwrap();
            }
        }
        assert_eq!(
            *intervals,
            [AckRange {
                start: 0,
                end: 2 * count - 1
            }]
        );
        assert_eq!(
            emission.completed_bytes.lock().unwrap()[&emission.stream_id],
            2 * count
        );
    }
}

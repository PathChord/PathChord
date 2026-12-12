//! Stream end-of-life accounting shared by both Session directions.

use std::collections::{BTreeMap, VecDeque};
use std::io::{ErrorKind, Result as IoResult};
use std::pin::Pin;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll};

use pathchord_core::{AckRange, StreamAck, StreamId};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

use super::{MAX_SESSION_CONTROL_MESSAGES, SessionRuntimeError};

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

// Local histories span many frames. The wire range count limits only a
// single ACK. Keep a contiguous prefix plus holes in the dispatch window.
pub(super) fn insert_range(intervals: &mut Vec<AckRange>, incoming: AckRange) -> u64 {
    let first = intervals.partition_point(|range| range.end.saturating_add(1) < incoming.start);
    let stop = first
        + intervals[first..].partition_point(|range| range.start <= incoming.end.saturating_add(1));
    let merged = AckRange {
        start: intervals
            .get(first)
            .filter(|_| first != stop)
            .map_or(incoming.start, |range| range.start.min(incoming.start)),
        end: if first == stop {
            incoming.end
        } else {
            incoming.end.max(intervals[stop - 1].end)
        },
    };
    let prior: u64 = intervals[first..stop]
        .iter()
        .map(|r| r.end - r.start + 1)
        .sum();
    let new_bytes = merged.end - merged.start + 1 - prior;
    intervals.splice(first..stop, [merged]);

    new_bytes
}

pub(super) fn merge_acks(received: &mut Vec<AckRange>, ranges: &[AckRange]) -> u64 {
    for &range in ranges {
        insert_range(received, range);
    }
    acked_bytes(received)
}

fn acked_bytes(ranges: &[AckRange]) -> u64 {
    ranges.iter().map(|range| range.end - range.start + 1).sum()
}

/// Bytes sent before a reset may never have reached the peer. Only received
/// bytes can earn WINDOW updates there, including discarded reorder buffers.
struct ResetCredit {
    charged: u64,
    acknowledged: Vec<AckRange>,
    refunded: bool,
}

struct RetiredStream {
    emitted: Arc<Mutex<Vec<AckRange>>>,
    credit: Option<ResetCredit>,
}

#[derive(Default)]
pub(super) struct RetiredStreams {
    streams: BTreeMap<StreamId, RetiredStream>,
    /// Each entry is backed by a pending ordered FIN or RST.
    waiting: BTreeMap<u64, StreamId>,
    /// At most one incoming control window of new Opens, plus Streams
    /// already active or awaiting a control receipt at the start of that window.
    /// Ordered by the peer's next control sequence at confirmation time.
    expiry: VecDeque<(u64, StreamId)>,
}

impl RetiredStreams {
    pub(super) fn emitted(&self, id: StreamId) -> Option<&Arc<Mutex<Vec<AckRange>>>> {
        self.streams.get(&id).map(|entry| &entry.emitted)
    }

    pub(super) fn retire(
        &mut self,
        id: StreamId,
        emitted: Arc<Mutex<Vec<AckRange>>>,
        reset: Option<(u64, Vec<AckRange>)>,
        wait_for: Option<u64>,
        next_incoming: u64,
        session_sent: &mut u64,
    ) -> Result<(), SessionRuntimeError> {
        let credit = reset.map(|(charged, acknowledged)| ResetCredit {
            charged,
            acknowledged,
            refunded: false,
        });
        self.streams.insert(id, RetiredStream { emitted, credit });
        if let Some(sequence) = wait_for {
            self.waiting.insert(sequence, id);
            return Ok(());
        }
        self.confirm(id, next_incoming, session_sent)
    }

    fn confirm(
        &mut self,
        id: StreamId,
        next_incoming: u64,
        session_sent: &mut u64,
    ) -> Result<(), SessionRuntimeError> {
        let entry = self.streams.get_mut(&id).expect("retired Stream");
        if let Some(credit) = entry.credit.as_mut() {
            let missing = credit
                .charged
                .checked_sub(acked_bytes(&credit.acknowledged))
                .ok_or(SessionRuntimeError::InvalidRuntimeLimit)?;
            *session_sent = session_sent
                .checked_sub(missing)
                .ok_or(SessionRuntimeError::InvalidRuntimeLimit)?;
            credit.refunded = true;
        }
        // Our cumulative acknowledgements bound the peer's outstanding controls
        // to one window. Once it applied our FIN/RST (or sent its own RST), no
        // fresh ACK can be generated for this direction. All older controls
        // must have been applied after this many incoming sequence advances.
        self.expiry
            .push_back((next_incoming + MAX_SESSION_CONTROL_MESSAGES as u64, id));
        Ok(())
    }

    pub(super) fn confirm_controls(
        &mut self,
        highest_contiguous: u64,
        next_incoming: u64,
        session_sent: &mut u64,
    ) -> Result<(), SessionRuntimeError> {
        while let Some((&seq, &id)) = self.waiting.first_key_value()
            && seq <= highest_contiguous
        {
            self.waiting.remove(&seq);
            self.confirm(id, next_incoming, session_sent)?;
        }
        Ok(())
    }

    pub(super) fn expire(&mut self, next_incoming: u64) {
        while let Some(&(deadline, id)) = self.expiry.front()
            && next_incoming >= deadline
        {
            self.expiry.pop_front();
            self.streams.remove(&id);
        }
    }

    /// The control ACK for our RST may overtake a final STREAM_ACK. Restore the
    /// charge for newly confirmed bytes before the peer's corresponding WINDOW
    /// can take effect. Repeated ACK ranges never create or consume credit.
    pub(super) fn apply_late_ack(
        &mut self,
        ack: &StreamAck,
        session_sent: &mut u64,
    ) -> Result<(), SessionRuntimeError> {
        let Some(credit) = self
            .streams
            .get_mut(&ack.stream_id)
            .and_then(|entry| entry.credit.as_mut())
        else {
            return Ok(());
        };
        let prior = acked_bytes(&credit.acknowledged);
        let total = merge_acks(&mut credit.acknowledged, &ack.ranges);
        if credit.refunded {
            *session_sent += total - prior;
        }
        Ok(())
    }
}

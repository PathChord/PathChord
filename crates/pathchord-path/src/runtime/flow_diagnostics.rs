//! Bounded per-Stream DEBUG telemetry. Never inspect application data.
use super::*;
use std::sync::atomic::AtomicU64;

#[derive(Default)]
pub(super) struct ReaderWait {
    pub(super) read_us: AtomicU64,
    pub(super) window_us: AtomicU64,
    pub(super) budget_us: AtomicU64,
}

impl ReaderWait {
    pub(super) fn record(counter: &AtomicU64, start: Instant) {
        counter.fetch_add(start.elapsed().as_micros() as u64, AtomicOrdering::Relaxed);
    }
}

pub(super) struct FlowDiagnostics {
    pub(super) waits: Arc<ReaderWait>,
    last: Instant,
    pub(super) peak_reorder: usize,
    pub(super) out_of_order: u64,
    pub(super) data_frames: u64,
}

impl FlowDiagnostics {
    pub(super) fn new() -> Self {
        Self {
            waits: Arc::default(),
            last: Instant::now(),
            peak_reorder: 0,
            out_of_order: 0,
            data_frames: 0,
        }
    }

    fn take_peak(&mut self, now: Instant, current: usize) -> Option<usize> {
        if now.duration_since(self.last) < Duration::from_secs(1) {
            return None;
        }
        self.last = now;
        Some(std::mem::replace(&mut self.peak_reorder, current))
    }
}

impl SessionActor {
    pub(super) fn log_flow_progress(&mut self, now: Instant) {
        let Some(diag) = &self.diagnostics else {
            return;
        };
        for (id, stream) in &mut self.streams {
            let ack_prefix = stream.ack_prefix();
            let dispatch_limit = stream.dispatch_limit(self.limits);
            let Some(flow) = &mut stream.flow else {
                continue;
            };
            let buffered = stream.receive.buffered_bytes();
            let Some(peak) = flow.take_peak(now, buffered) else {
                continue;
            };
            let Some(snapshot) = self.stream_observations.get(id) else {
                continue;
            };

            diag.history.log(DiagnosticLevel::Debug, "stream_progress", || {
                serde_json::json!({
                    "session_id":self.session_id.to_string(), "stream_id":id.to_string(),
                    "sent_bytes":stream.next_send_offset, "delivered_bytes":stream.receive.next_offset(),
                    "ack_delay_floor_ms":stream.ack_delay.floor_ms(now),
                    "ack_prefix":ack_prefix, "ack_ranges":stream.acknowledged.len(),
                    "window_limit":stream.remote_receive_limit, "dispatch_limit":dispatch_limit,
                    "reorder_bytes":buffered, "peak_reorder_bytes":peak,
                    "data_frames":flow.data_frames,"out_of_order_frames":flow.out_of_order,
                    "retransmissions":snapshot.retransmissions,
                    "read_us":flow.waits.read_us.load(AtomicOrdering::Relaxed),
                    "window_wait_us":flow.waits.window_us.load(AtomicOrdering::Relaxed),
                    "budget_wait_us":flow.waits.budget_us.load(AtomicOrdering::Relaxed),
                })
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolls_over_peak_only_after_report_interval() {
        let mut sample = FlowDiagnostics::new();
        let t = sample.last;
        sample.peak_reorder = 900;
        assert_eq!(sample.take_peak(t + Duration::from_millis(999), 8), None);
        assert_eq!(sample.take_peak(t + Duration::from_secs(1), 40), Some(900));
        assert_eq!(sample.take_peak(t + Duration::from_secs(2), 0), Some(40));
    }
}

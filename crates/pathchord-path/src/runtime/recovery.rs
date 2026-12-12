use super::{Duration, Instant, MAX_RETRANSMISSION_TIMEOUT, MIN_RETRANSMISSION_TIMEOUT};

/// Heartbeats measure a single Path. An ordered data ACK can take a different
/// return Path and wait for earlier controls. Keep two one-second buckets of
/// actual completion times, excluding ambiguous retransmitted samples.
#[derive(Default)]
pub(super) struct AckDelay {
    since: Option<Instant>,
    current: Duration,
    previous: Duration,
}

impl AckDelay {
    const BUCKET: Duration = Duration::from_secs(1);

    pub(super) fn observe(&mut self, now: Instant, sample: Duration) {
        let since = self.since.get_or_insert(now);
        let elapsed = now.duration_since(*since);
        if elapsed >= Self::BUCKET {
            self.previous = if elapsed < Self::BUCKET * 2 {
                self.current
            } else {
                Duration::ZERO
            };
            self.current = Duration::ZERO;
            *since = now;
        }
        self.current = self.current.max(sample.min(MAX_RETRANSMISSION_TIMEOUT));
    }

    pub(super) fn floor_ms(&self, now: Instant) -> u64 {
        let Some(since) = self.since else { return 0 };
        let elapsed = now.duration_since(since);
        let peak = if elapsed < Self::BUCKET {
            self.current.max(self.previous)
        } else if elapsed < Self::BUCKET * 2 {
            self.current
        } else {
            return 0;
        };
        // Allow one timer tick for ACK delivery and actor scheduling.
        (peak + MIN_RETRANSMISSION_TIMEOUT)
            .min(MAX_RETRANSMISSION_TIMEOUT)
            .as_millis() as u64
    }
}

// Keep the initial delay intact. Spread repeated retries across
// offsets, with the same deadline on every tick for a given attempt.
pub(super) fn data_retry_delay(base_ms: u64, attempts: u32, offset: u64) -> Duration {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let base = Duration::from_millis(base_ms);
    if attempts == 0 {
        return base;
    }
    let delay = base.saturating_mul(1 << attempts.min(6));
    if delay >= MAX_RETRANSMISSION_TIMEOUT {
        return MAX_RETRANSMISSION_TIMEOUT;
    }
    let mut hash = DefaultHasher::new();
    (offset, attempts).hash(&mut hash);
    let jitter = delay * (hash.finish() % 251) as u32 / 1000;
    (delay + jitter).min(MAX_RETRANSMISSION_TIMEOUT)
}

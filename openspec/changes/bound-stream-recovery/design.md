# Stream recovery design

## Context

An Egress reset a Stream with all ten Paths ready after a 148 ms final retransmission timeout. The Ingress had buffered 4,138,696 bytes past a gap. A single retry count does not measure useful progress.

## Goals / Non-Goals

Keep an active flow alive through transient skew and bound resource ownership during a stall. Leave control order, admission, scheduling weights, the four MiB reorder ceiling and UDP unchanged.

## Decisions

- Track each sending direction from its first retained chunk. Advance the clock only when the applied contiguous ACK prefix advances. An empty retained set disarms the clock. Use a 30 second limit matching the existing target write stall interval.
- Measure the delay until an ordered ACK covers a complete chunk. Exclude retried chunks because the matching transmission is ambiguous. Two one-second buckets retain the recent peak. The sender uses that peak plus one timer tick as a floor for the Path estimate, capped at five seconds. The floor expires when samples stop arriving.
- Apply exponential backoff with bounded jitter to timer retries up to five seconds. Keep immediate failover for a lost Path. A TLS Join may carry one opportunistic copy using the minimum RTO as its backoff base because the new transport has no RTT sample. This does not advance the original retry timer. A local queue refusal consumes no retry.
- Allow a validated queued ACK to suppress retransmission of fully covered data. Keep retention and credit until ordered application. Queued controls cannot extend the deadline.

## Risks / Trade-offs

A genuine loss can take longer to recover. A missing control can defer a covered retry, bounded by the same deadline. Both endpoints can roll back independently because existing frames and limits are unchanged.

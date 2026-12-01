# Runtime data-flow hardening proposal

## Why

A slow UDP target can delay heartbeats and unrelated TCP Streams in the same
Session. Subscription churn and observation publication can also interrupt
otherwise healthy Ingress traffic.

## What changes

- Give each UDP Association independent, bounded target I/O and release its
  socket when its handle disappears or a target operation fails.
- Retain idempotency records for live TCP Streams, bound target waits, and
  release the reader and writer when a Path becomes unavailable.
- Preserve management and carrier bypasses across configuration and
  subscription changes. Keep valid sources available when another source
  exceeds the aggregate node limit.
- Rescan the full configuration after a watcher overflow.
- Publish Session, Path, Stream, and Egress observations in one generation,
  preserve typed lifecycle events, and bound observation delivery.

## Capabilities

The existing protocol, configuration, platform and observability contracts
cover ordering, isolation, resource limits and atomic publication.
The state-machine delta specifies the externally visible effect of stalled
target writes and the treatment of a target that continues to make progress.

## Impact

The changes affect both daemons and their shared Session runtime.
The existing wire frames and configuration resources support the change.

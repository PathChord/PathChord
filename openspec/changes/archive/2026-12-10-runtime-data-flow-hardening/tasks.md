# Tasks

## 1. Session and UDP runtime

- [x] 1.1 Bound Egress UDP target opening and datagram I/O, isolate QueueFull and target failures to the Association, and verify with runtime tests that another TCP Stream and heartbeat remain usable.
- [x] 1.2 Centralize UDP Association cleanup for open failure, target failure, receive-queue overflow, local close, remote close, and handle drop, and verify all per-Association maps are empty after each path.
- [x] 1.3 Protect active Egress Stream idempotency entries, enforce the Egress active plus pending Stream limit, retain late-open tombstones, and verify duplicate RequestID opens never create a second target connection.
- [x] 1.4 Route hard-unavailable Path economics through normal Path retirement, bound Session shutdown and target-open waits, and verify failed Paths can be replaced without exhausting the Path limit.
- [x] 1.5 Add target-write cancellation coverage and document the bounded timeout behavior in the implementation status.

## 2. Configuration, subscriptions, and protected endpoints

- [x] 2.1 Publish a generation-safe protected endpoint set that retains the Web Gateway and blocks new transparent captures until unresolved destinations can be protected.
- [x] 2.2 Preflight aggregate dynamic node limits before control publication and preserve the last valid subscription generation when the bound is exceeded.
- [x] 2.3 Recover from filesystem watcher queue overflow by marking the source dirty and forcing a complete debounced rescan.
- [x] 2.4 Add regression tests for protected-endpoint reloads, oversized subscription snapshots, and watcher overflow.

## 3. Observations

- [x] 3.1 Publish data-plane counts and resources in one observation generation and verify typed resource deltas, Path times and unchanged node publication.
- [x] 3.2 Bound listener observation delivery and event replay. Verify completion, reset and replay recovery retain their ordering.

## 4. Verification and status

- [x] 4.1 Run targeted package tests for Path, Ingress, Egress, and CLI runtime paths and inspect the failure-boundary assertions.
- [x] 4.2 Run cargo fmt, locked Clippy, locked workspace tests, strict OpenSpec validation, documentation checks, and git diff --check.
- [x] 4.3 Update openspec/implementation-status.md with current validation evidence and any remaining unverified native or production boundaries.

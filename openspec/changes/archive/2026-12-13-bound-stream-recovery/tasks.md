# Stream recovery tasks

## 1. Runtime and regression tests

- [x] 1.1 Reproduce premature reset and verify retry backoff, late ACK recovery and bounded failure with paused time.
- [x] 1.2 Verify ordered control, queued ACK hints, retention and credit safety.
- [x] 1.3 Validate both role builds, workspace tests, lint and OpenSpec.
- [x] 1.4 Verify a slow data ACK protects the next chunk and the delay estimate expires.

## 2. Deployment evidence

- [x] 2.1 Compare full downloads on the subscription-backed pair, verify hashes and restore the baseline.

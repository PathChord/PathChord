# REALITY and Transit selection tasks

## 1. REALITY authentication

- [x] 1.1 Reproduce the difference between standalone and repeated handshakes on the same node.
- [x] 1.2 Test the bounded alternate handshake, untrusted peers, cancellation and suppression of application data to decoys.
- [x] 1.3 Verify an authenticated Ingress Path through the affected subscription.

## 2. Path selection

- [x] 2.1 Test bootstrap and refill across subscriptions, including batch reservations, tied choices and unavailable candidates.
- [x] 2.2 Verify relationship priority, single-source behavior and the existing Path pool limits.

## 3. Validation

- [x] 3.1 Run workspace quality gates, documentation checks and strict OpenSpec validation.
- [x] 3.2 Redeploy and record actual Transit sources, Egress connectivity and end-to-end transfer evidence.

## 4. Long transfers and quality preference

- [x] 4.1 Reproduce the Vision buffering and socket-option issues, verify the fixes with regression tests and exercise a sustained transfer with an independent peer.
- [x] 4.2 Exercise quality before diversity, unknown candidates, failure recovery and safe scale-in.
- [x] 4.3 Validate the updated workspace and contracts.
- [x] 4.4 Redeploy Ingress and compare verified downloads, Path turnover and source selection.
- [x] 4.5 Check that fresh and duplicate heartbeats during drain receive acknowledgments without reversing the transition or extending its deadline.
- [x] 4.6 Verify that a planned drain prevents immediate optional reprobes without blocking baseline recovery.

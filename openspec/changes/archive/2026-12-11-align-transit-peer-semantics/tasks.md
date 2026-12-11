# Implementation tasks

## 1. Align supported imports and transports

- [x] 1.1 Verify source-specific UDP, auth, TLS, heartbeat and rate options at admission.
- [x] 1.2 Verify HTTP, h2, WSS and gRPC source defaults, first-payload ordering and cache invalidation.

## 2. Align native protocol behavior

- [x] 2.1 Verify VMess masking, textual user IDs and REALITY version bytes.
- [x] 2.2 Verify SS2022 packet numbering and replay windows.
- [x] 2.3 Verify AnyTLS padding writes and Hysteria2 handshake padding.
- [x] 2.4 Verify QUIC reuse and isolation across TCP and UDP, idle expiry and failure.

## 3. Validate and document

- [x] 3.1 Synchronize the English and Chinese contracts and record measured evidence.
- [x] 3.2 Run workspace quality gates, documentation checks and pinned loopback peer tests.

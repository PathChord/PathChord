# MCP implementation tasks

## 1. Shared management

- [x] 1.1 Extract typed handlers and test GUI, CLI and MCP parity for ownership, validation and stale generations.
- [ ] 1.2 Implement the operation registry and test every scope against discovery, direct calls, assisted review and autonomous grants.
- [ ] 1.3 Cover each tool family with success, denial and secret-redaction fixtures including malicious upstream errors.

## 2. Transports and identity

- [x] 2.1 Package stdio and verify OS identity, disabled defaults and clean protocol output with a real MCP client.
- [ ] 2.2 Implement HTTPS Streamable HTTP and OAuth discovery with PKCE. Test invalid TLS, anonymous LAN and loopback requests, bad audience, invalid Origin and session substitution.
- [x] 2.3 Test automation token issuance, expiry, rotation, live revocation, overload limits and audit failures.

## 3. Recovery and desktop integration

- [ ] 3.1 Test draft isolation, atomic publication, approval binding, idempotent retries and snapshot restore.
- [ ] 3.2 Fault-inject disconnects, daemon stops, watchdog restart, conflicting writes and deadline races. Verify recovery at 120 seconds and durable confirmation.
- [ ] 3.3 Ship bilingual desktop settings and verify client administration, secret-free setup export and rollback on Quit, tray continuity and OS-installed service survival.
- [ ] 3.4 Run workspace quality gates and record native Windows and Linux lifecycle tests separately from loopback and deployed remote interoperability evidence.

## 4. Documentation and integration

- [ ] 4.1 Document setup, authorization, revocation and recovery in paired guides and update implementation evidence.
- [ ] 4.2 Merge both deltas, reconcile detailed contracts and paired Chinese specs and design documents. Verify links, anchors, headings, examples, Markdown lint, strict OpenSpec validation and whitespace before archive.

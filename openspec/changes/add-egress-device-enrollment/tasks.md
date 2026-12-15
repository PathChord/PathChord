# Enrollment implementation and validation

## 1. Device records and rotation

- [ ] 1.1 Add scoped fingerprint activity and freshness to Egress reads. Test primary-only, staged-only, mixed, idle and unavailable observations.
- [ ] 1.2 Return safe reason codes for duplicate, conflicting and revoked IDs. Check human guidance, structured compatibility and redaction.
- [ ] 1.3 Implement generation-bound cancellation, promotion review and offline acknowledgment. Test live Session cleanup, pending joins, tickets, replay, audit failure and concurrent revocation.
- [ ] 1.4 Expose Egress-only rotation routes and CLI cancellation. Check read-only denial, missing Ingress routes and retained manual automation.

## 2. Offline pairing and terminal QR

- [ ] 2.1 Implement the bounded public document codec with shared request and connection vectors. Reject duplicate fields, invalid IDs, oversized data, invalid endpoints, private fields and conflicting pins.
- [ ] 2.2 Add local identity request, reviewed request-file enrollment and active Egress card export. Test both exchange orders with Web Gateway disabled and retain legacy manual syntax.
- [ ] 2.3 Render compact, ASCII and inverted terminal QR symbols for both directions. Decode rasterized stdout with an independent reader and compare bytes with file exports.
- [ ] 2.4 Exercise pseudo-terminals and pipes. Assert printable character sets, quiet zones, row widths, no escape sequences, stderr isolation, narrow-window failure, capacity overflow and incompatible flag rejection.
- [ ] 2.5 Scan real terminal output from a phone over SSH on light and dark backgrounds. Record terminal dimensions, font, mode and device separately from automated decoding.

## 3. Graphical clients

- [ ] 3.1 Build the Egress Console device list, detail, file and QR review, connection export and rotation actions. Verify independent state indicators and destructive confirmations against a loopback Egress.
- [ ] 3.2 Add Android request display, import, scan, independent confirmation and candidate activation. Verify stable IDs, denied camera access, manual fallback and preservation of active settings.
- [ ] 3.3 Integrate the same flows into the shared desktop client when available. Exercise Windows, Linux and macOS separately with and without camera support.
- [ ] 3.4 Run real local TLS enrollment, staged replacement, cancellation, confirmed promotion, forced offline rotation and revocation. Check both client progress and Egress counts.

## 4. Optional invitation exchange

- [ ] 4.1 Implement durable invite issuance, expiry, atomic single-use submission and approval. Test simultaneous submissions, cancellation races, restart and replay.
- [ ] 4.2 Isolate opt-in HTTPS exchange and scoped receipts. Verify disabled defaults, bounds, administrator separation and absence of secrets in ordinary output.
- [ ] 4.3 Add explicit terminal invitation QR and graphical approval. Verify redirects fail before issuance, QR scans never auto-enroll and expired invitations fail closed.

## 5. Compatibility and release evidence

- [ ] 5.1 Validate existing records, disabled states, explicit IDs, headless installs and rollback. Run formatting, locked workspace Clippy, binary builds and all-target tests.
- [ ] 5.2 Update bilingual deployment and design documents, reconcile detailed contracts and Chinese counterparts during sync, and record local, native and deployed evidence separately.
- [ ] 5.3 Check Markdown lint, documentation examples and contracts, links, anchors, strict OpenSpec validation and whitespace before archive.

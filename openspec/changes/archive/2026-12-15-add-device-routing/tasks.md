# Device routing implementation tasks

## 1. Shared route selection

- [x] 1.1 Test first-match ordering, missing facts, IPv4 and IPv6 prefixes, domains, geographic sets and strict exit selection.
- [x] 1.2 Apply the same selection to TCP and UDP, retaining the existing Egress Path pool and fallback behavior on misses.

## 2. Android facts and settings

- [x] 2.1 Verify bounded DNS attribution, expiry, conflicts and separation from DNS routing.
- [x] 2.2 Wire Android owner lookup, handle unsupported APIs, and verify private per-profile storage, validation and activation.
- [x] 2.3 Exercise ordered rule editing, exit selection and hit diagnostics with bilingual resources.

## 3. Acceptance

- [x] 3.1 Verify Android API 29+ owner routing and legacy behavior separately. Distinguish local, emulator and deployed evidence.
- [x] 3.2 Run workspace and Android checks, update paired guides and implementation status, validate documentation and strict OpenSpec.

## 4. Standalone Ingress Console

- [x] 4.1 Test authenticated projections, opt-in writes, validation, concurrent changes and transactional persistence.
- [x] 4.2 Verify both editor modes with a real daemon and exercise conflict and read-only behavior in the browser.

# Implementation tasks

## 1. Freeze the profile

- [x] 1.1 Specify enrollment/key formats, protected bootstrap, join and refill layouts, profile identification before fallback, ticket limits and expiry. Publish positive and rejection vectors for both suites.
- [x] 1.2 Prototype the vendored Rustls issuer on a ready full or resumed connection. Interoperate with an independent TLS provider, test multiple refills and concurrent tickets, verify nonce uniqueness and confirm first-flight hybrid shares.
- [x] 1.3 Verify pin mismatch, credential overlap and revocation for both roles. Check key provisioning and provider availability across supported release targets.

## 2. Admit and rotate Paths

- [x] 2.1 Implement stateful single-use ticket stores and atomic consumption. Test exhaustion, refill loss, invalid and expired tickets, no full-handshake fallback, concurrent presentations and cleartext handshake identifier uniqueness.
- [x] 2.2 Replace v1 record protection on ordered carriers. Test fragmentation, coalescing, truncation, both AEADs and independent keys with TLS early data disabled.
- [x] 2.3 Pipeline join and business after Finished. Verify that rejection creates no target or business effects, and losing confirmation after successful dispatch preserves idempotent control, TCP offsets and UDP semantics.

## 3. Validate lifecycle and performance

- [x] 3.1 Exercise both orderings of final Path loss racing join, plus revocation and restart with tickets outstanding. Check SessionID retirement, cleanup and fresh mutual authentication.
- [x] 3.2 Rotate all original Paths with overlap across two Transit Proxy routes in role process tests. Verify one bootstrap, uninterrupted Streams, unique ticket presentations and refill while existing business continues.
- [x] 3.3 Compare v1 and v2 for p50/p95 first admitted byte on local and WAN-delay fixtures, concurrent join CPU, steady-state throughput and CPU per GiB. Record native and deployed evidence separately.
- [x] 3.4 Reconcile bilingual detailed contracts, configuration schemas, design and guides, then run all workspace and documentation quality gates before archiving.

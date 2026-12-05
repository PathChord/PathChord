# Implementation tasks

## 1. Freeze the v2 profile

- [ ] 1.1 Select a reviewed construction for establishment and Session-secret join. Record its source, assumptions, exporter and transcript bindings, credential rotation semantics, Rust provider support and per-Path forward-secrecy properties.
- [ ] 1.2 Specify canonical bytes, failure responses, limits, provisional-state budgets and deterministic vectors for establishment, join, first record and rejection. Verify independent decoding and key derivation before freezing the profile.
- [ ] 1.3 Define the v2 enrollment schema, bounded credential overlap and algorithm-tagged credential references. Validate positive and revoked examples for both roles.

## 2. Establish and join

- [ ] 2.1 Implement Session establishment and exporter-backed per-Path contexts. Verify version rejection, no TOFU, role separation, key erasure and independent nonce/replay windows.
- [ ] 2.2 Implement joining on an unrelated transport. Test simultaneous joins, duplicate PathIDs, wrong roles, replay, unknown Sessions, bounded pending state and loss of final confirmation. Verify no unauthenticated candidate can retire a live Session.
- [ ] 2.3 Exercise both role daemons through process entry points. Count long-term credential operations across bootstrap and repeated complete Path turnover.

## 3. Retain and retire

- [ ] 3.1 Update the Session owner and both role runtimes. Use deterministic clocks to test recovery just before expiry, expiry at the boundary, stale timeout callbacks, pool minima, drain and revocation racing join.
- [ ] 3.2 Run a process test with two Transit Proxy routes and a period with no ready Path. Verify original SessionID, exactly-once TCP delivery, control deduplication, one target socket per flow, UDP loss semantics and bounded backpressure.
- [ ] 3.3 Test restart of either role during suspension, peer disagreement about expiry and authorization withdrawal. Verify terminal cleanup and fresh enrollment checks for a new Session.

## 4. Reconcile contracts and evidence

- [ ] 4.1 Reconcile detailed contracts, lifecycle tables, observability and configuration examples, including v1 prologues, static-key shapes and implicit last-Path teardown. Synchronize bilingual main specs, architecture and guides.
- [ ] 4.2 Run workspace quality gates, document checks, local links, bilingual structure, strict OpenSpec validation and whitespace checks. Record local, native and deployed evidence separately.

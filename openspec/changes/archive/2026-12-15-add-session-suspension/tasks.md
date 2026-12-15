# Session suspension tasks

## 1. Validate feasibility and negotiate recovery

- [x] 1.1 Trace final-Path teardown in both roles, TLS ticket ownership and stream retention. Record a reproducible loss fixture and compare 10, 15 and 30 second windows for completion, retained memory, slot pressure and application timeouts. Reconcile the chosen constant across deltas before implementation.
- [x] 1.2 Publish the versioned `session-suspend/1` registry, verify bit 2 against assigned and retired values and implement optional negotiation and immutable Session binding. Add positive, absent-bit, unknown-bit and mixed-version vectors in both directions. Check that bit 3 remains independent.
- [x] 1.3 Implement bounded ticket retention and recovery admission. Test expired, consumed, replayed, wrong-peer and revoked tickets, independent TLS state, asymmetric loss and no business dispatch before admission. Document the negotiation and replay boundary in paired design files.

## 2. Preserve live ownership through a gap

- [x] 2.1 Implement the single-owner suspension transition in Ingress and Egress. Use fake clocks to test readiness before, at and after expiry, late callbacks, competing joins, missing tickets, terminal failures and no deadline extension.
- [x] 2.2 Keep the Egress slot and application and target sockets live under the existing quotas. Inject pressure, stalled reads, authorization withdrawal and cancellation. Assert bounded memory, no competing bootstrap and exactly-once release.
- [x] 2.3 Preserve ACK and credit ledgers, outstanding control, RequestIDs, cancellation and half-close state. Drop confirmations and reorder data across recovery. Assert byte-identical delivery, one target open and no retry burst.
- [x] 2.4 Exercise UDP loss, association expiry and no replay, TCP idle and progress timeouts, abrupt endpoint restart and repeated all-Path loss. Verify terminal recovery always allocates a fresh SessionID.
- [x] 2.5 Publish redacted transitions and counters. Check that diagnostics distinguish suspended, resumed, expired and rejected attempts. Update paired operation guides with recovery limits and observable failure reasons.

## 3. Prove interoperability and reconcile contracts

- [x] 3.1 Run cross-role process tests during active transfers with zero ready Paths and no standby. Verify same SessionID, fresh PathID and independent keys on success, versus immediate retirement on legacy peers. Repeat with one peer losing state.
- [x] 3.2 Record separate controlled and deployed two-role results. With the Android integration available, compare cold standby against hot standby under identical loss and verify policy never authorizes a forbidden network during recovery.
  The controlled and deployed runs are recorded in the [status snapshot](../../../implementation-status.md#bounded-session-suspension). The [Android comparison](../2026-12-15-add-android-ingress/research/network-modes.md) covers the virtual network gap and forbidden fallback.
- [x] 3.3 Reconcile the main lifecycle tables, all final-Path rules, ticket invalidation text, capability registry and configuration baseline with both languages. Preserve other independently merged changes and repair relative links. Check scenario parity and local anchors.
- [x] 3.4 Run independent role builds, workspace Rust checks, Markdown lint, documentation contract and example checks, strict OpenSpec validation, heading review and whitespace checks. Record evidence and explicit gaps in the status snapshot before archive.

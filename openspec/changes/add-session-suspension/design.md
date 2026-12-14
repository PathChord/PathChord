# Session suspension design

## Context

Current v2 retires the Session on final ready Path loss. Ticket refill needs a surviving encrypted Path. Android also tears down its TUN reactor when replacing the default network. Retaining remote state helps only if the local host keeps the application-facing sockets alive.

## Goals / Non-Goals

Preserve admitted work across a short transport gap without a permanently active second network. Recovery covers a live Ingress and the same live Egress. Direct and ordinary Proxy sockets, process restarts, UDP delivery guarantees, cross-Egress migration and Android cost policy are outside this change.

## Decisions

### Keep the existing Session owner

Allocate no durable recovery record. The owner serializes loss, readiness, cancellation, expiry and trust withdrawal. Tag local callbacks with a suspension generation. Losing some Paths uses normal retransmission. A draining Path still follows its drain deadline. Deliberately closing the last Path for shutdown, policy removal or maintenance cannot manufacture suspension. Keep a confirmed standby Path available for promotion under its independent scheduling rules.

| Event | Result |
|---|---|
| Last involuntary loss with all guards satisfied | Enter SUSPENDED, keep the slot and live sockets, start the monotonic timer |
| No usable network | Wait for a permitted network without requesting a forbidden transport |
| Valid ticket join commits before expiry | Restore the same Session, recompute eligibility and request fresh status |
| Last ticket spent with no pending viable join, hard failure or expiry | Retire, release and reject late completion |
| Subsequent bootstrap | New SessionID, independent demand state and no old work |

Use 15 seconds as the initial proposal inside the suggested 10–30 second range. Benchmark all three durations before freezing the constant. Neither peer depends on synchronized clocks. The first peer to expire can prevent recovery. Failed attempts, stale callbacks and repeated loss notifications cannot move the deadline. Preserve the existing 30-second contiguous-ACK progress rule and all earlier per-flow deadlines. Do not accumulate retry bursts while offline.

### Reuse v2 ticket joins

Advertise bit 2 only when the owner implements all guards. Negotiate at bootstrap. Preserve the existing 32-byte opaque identity, at most eight outstanding tickets and 120-second maximum ticket lifetime. Bound the effective recovery attempt by both remaining lifetimes. No refill is possible at zero Paths. Consume a ticket per attempt and recheck enrollment, credential validity, binding and authorization at commit. An in-flight join can win only while the owner remains live. A peer unaware of the loss may still attempt an ordinary pipelined join. Hold its business frames behind local admission and discard them on rejection. Preserve the existing ban on TLS early data.

A full bootstrap after closure cannot safely attach to a previous target socket. Keeping one cellular connection permanently ready avoids some gaps but incurs continuous cost. Authenticated recovery uses existing replay protection without requiring either behavior for every Session.

### Bound retention on both sides

Freeze new opens. Stop reading ahead from local and target TCP sockets at existing flow and Session limits. Keep ACK history, credits, in-flight opens and their original RequestIDs, reliable control, FIN and reset state. Apply existing absolute limits and global target quotas throughout. Resume from acknowledged offsets with ordinary backoff. Drop ordinary UDP across the gap and expire associations normally. Continue honoring explicit stop, trust failures and cancellations while offline. Publish redacted transitions, elapsed time, retained byte counts and drop counts through existing diagnostics.

## Risks / Trade-offs

- A short outage can exceed application timeouts. Measure interrupted flows separately from Session survival.
- Repeated disconnects can pin resources. Enforce peer and global bounds and test sustained churn with no ACK progress.
- Ticket inventories may disagree. A failed join consumes its ticket. Fresh bootstrap after retirement cannot inherit any prior state.
- Android can replace the VPN or revoke permission. Treat explicit host shutdown as terminal, including during recovery.

## Migration Plan

Validate ticket and resource feasibility first. Implement both roles behind independent optional capability negotiation. Verify mixed-version pairs in both directions before enabling both ends. Removing support affects new Sessions. Drain existing negotiated Sessions before downgrade. Coordinate capability bit allocation and the shared final-Path paragraphs with `add-android-ingress`. Either change can ship alone. Run the combined matrix before claiming continuity during cold standby.

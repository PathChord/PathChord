# REALITY retry timing and Path pool diversity

## Context

Repeated Chrome REALITY attempts can receive trusted decoy certificates
even when the first connection succeeds. Bootstrap and refill can also
favor one subscription because Transit IDs share a source prefix.

## Goals and non-goals

Preserve REALITY authentication, bounded attempts and per-Path TLS state.
Use measured quality first without changing the packet scheduler, replication
budgets, minimum capacity or Path targets.

## Decisions

- Keep the initial Chrome attempt unchanged. After a fully verified decoy,
  allow 50 ms between TCP establishment and the alternate ClientHello on a
  new socket. Keep this behavior local to the affected adapter for later
  connections. Charge the pause to the existing deadline. Preserve the
  retry gate, backoff and successful profile preference. A trusted decoy
  never authorizes VLESS traffic.
- Use the configured subscription identity of each eligible Transit Proxy.
  Group static candidates without a subscription together. Do not parse
  names or infer independent physical capacity from provenance.
- Rank healthy candidates using current and recent observations for the
  selected Egress. Only compare subscription representation inside a
  quality band. Allow unknown routes a bounded opportunity to establish
  measurements, and expire failures so a recovered node can return.
- Use the best healthy sampled Path for each node on this Egress. Estimate
  latency cost as the ceiling of (RTT plus jitter) divided by the delivered
  fraction, with a one-millisecond minimum and a one-part-per-million floor
  on delivery. Control retransmissions estimate loss. An existing, fresh
  TCP probe can supply a fallback observation. Never infer bandwidth from
  idle traffic. Begin a new band above 120% of the best cost in the current
  band. Keep measurements for five minutes and penalize failures for
  30 seconds. Clear history when the connection identity changes.
- On Vision Paths enable TCP_NODELAY for prompt small ACK and heartbeat
  writes. After draining all buffered framed content, read directly into
  the caller's buffer. Preserve directional TLS handoff, wakeup ownership,
  and the existing authentication and failure boundaries.
- Keep admissions, replacement budgets, target limits and capacity guards
  intact. Never probe or retain a known worse route solely to cover a
  subscription. Count reservations made earlier in the same batch and
  rotate among peers. A subscription is a tie-breaker, never a quota.

- A heartbeat during planned drain confirms liveness for outstanding work.
  Acknowledge it without attempting to reactivate the Path or changing
  its deadline. A normal drain must not penalize the associated Transit.
  Exclude that node from optional spare probes for five minutes to avoid
  replacing and immediately reselecting it from the same observations.
  Required recovery and demand expansion ignore this guard.

## Risks and trade-offs

The pause consumes part of the existing connection budget. A source with
few usable nodes may remain underrepresented. Record attempted and
authenticated Paths separately when validating on live subscriptions.

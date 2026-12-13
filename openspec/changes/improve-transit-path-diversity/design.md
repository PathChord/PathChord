# REALITY retry timing and Path pool diversity

## Context

Repeated Chrome REALITY attempts can receive trusted decoy certificates
even when the first connection succeeds. Bootstrap and refill can also
favor one subscription because Transit IDs share a source prefix.

## Goals and non-goals

Preserve REALITY authentication, bounded attempts and per-Path TLS state.
Improve source diversity without changing packet scheduling, replication
budgets, planned drain rules or Path targets.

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
- Prefer less occupied Transit relationships first. Within ties, prefer
  sources carrying fewer Paths for this Egress. Include reservations made
  earlier in the same batch. Rotate tied choices so that repeated failures
  cannot permanently hide later candidates.
- Keep the original admission and eligibility checks. An unavailable source
  must not prevent usable alternatives from filling the baseline. Leave
  healthy existing Paths in service when subscriptions change. At the
  baseline, probe at most one missing source within the existing spare
  and backoff rules. During ordinary scale-in prefer surplus relationships
  of the same source after duplicate carriers. Following failed refill,
  rotate across sources without a load penalty until one Path succeeds.

## Risks and trade-offs

The pause consumes part of the existing connection budget. A source with
few usable nodes may remain underrepresented. Record attempted and
authenticated Paths separately when validating on live subscriptions.

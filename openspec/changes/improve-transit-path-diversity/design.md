# REALITY retry timing

## Context

Repeated Chrome REALITY attempts can receive trusted decoy certificates
even when the first connection succeeds.

## Goals and non-goals

Preserve REALITY authentication, bounded attempts and per-Path TLS state.

## Decisions

- Keep the initial Chrome attempt unchanged. After a fully verified decoy,
  allow 50 ms between TCP establishment and the alternate ClientHello on a
  new socket. Keep this behavior local to the affected adapter for later
  connections. Charge the pause to the existing deadline. Preserve the
  retry gate, backoff and successful profile preference. A trusted decoy
  never authorizes VLESS traffic.

## Risks and trade-offs

The pause consumes part of the existing connection budget.

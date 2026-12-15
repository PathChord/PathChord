# Bounded Session suspension after transport loss

## Why

A brief gap between physical networks can destroy every Path while both endpoints and the application sockets remain healthy. Keeping an extra cellular Path alive solely to cover that gap costs data and battery.

## What Changes

- Give mutually capable peers a short, bounded opportunity to recover an existing Session after involuntary loss of its final ready Path. Retain the SessionID, live sockets and reliable delivery state only while recovery remains authorized and possible.
- Use authenticated ticket joins with fresh Path keys. Preserve immediate retirement for legacy peers and terminal failures.
- Bound retained resources, apply backpressure and expose the reason for success or cleanup. Never replay ordinary UDP datagrams.
- Evaluate this transport feature before Android multi-network tuning. Android mode selection, charging policy and standby scheduling belong to `add-android-ingress`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `protocol` defines continuity and delivery across a temporary zero-Path interval.
- `wire-profile` negotiates suspension and constrains recovery joins.
- `state-machines` orders suspension, recovery, hard failure and expiry.
- `configuration` reconciles maintenance and admission with a suspended Egress slot.

## Impact

Both Ingress and Egress require support. The role-independent protocol, TLS ticket stores, scheduler, timers, resource owners, diagnostics and cross-role tests change together. Unnegotiated v2 Sessions keep the current behavior. No portable configuration fields or durable recovery secrets are introduced.

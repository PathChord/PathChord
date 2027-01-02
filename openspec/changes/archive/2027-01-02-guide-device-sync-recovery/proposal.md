# Guide device recovery after a sync incident

## Why

The trust library can verify an Epoch transition, but role controls pause on unfamiliar history. A device owner needs to understand the differences and complete or defer recovery locally.

## What Changes

- Add a resumable review to CLI, desktop and Android using role-local controls.
- Separate restoration of the original Genesis, Epoch review and enrollment under a replacement UUID. Show unresolved evidence and held deliveries.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `ingress-control-plane` — Define recovery previews, explicit device decisions and resumable outcomes.

## Impact

Extends sync.recover, native bridges, local trust and workspace transactions. Existing server authority and signing rules remain in force.

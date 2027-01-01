# Enable explicitly consented credential synchronization

## Why

The projection library models sensitive classes, while role integration only binds existing TransitProxy references. Operators who authorize sharing need an end-to-end private storage and transfer path.

## What Changes

- Connect source-specific consent to projection, delivery, receipt and private storage.
- Keep reference-only behavior and whole-Subscription exclusion as defaults. Cover revocation of consent, failed activation and destination changes.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

None. The existing requirements already define opt-in transfer and local credential reuse.

## Impact

Implements the existing configuration-schema, deployment and ingress-control-plane contracts in the Rust client, role providers and trusted interfaces. No schema or wire change is proposed.

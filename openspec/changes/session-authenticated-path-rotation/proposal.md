# Proposal

## Why

Ingress and Egress should authenticate their long-term identities once per Session and rotate Paths through any eligible Transit Proxy. Each replacement needs forward secrecy, a fresh public handshake identity and a low-latency admission path.

## What changes

- **Breaking**. Adopt TLS 1.3 with hybrid key exchange, mutual ML-DSA-65 enrollment at bootstrap and TLS record protection over reliable ordered carriers.
- Use bounded, single-use stateful TLS tickets to join an existing Session. Each join negotiates fresh hybrid keys. Replenish tickets through a ready Path.
- Pipeline the encrypted join and first application frames after Finished. Planned rotation overlaps ready Paths. Loss of the last ready Path immediately retires the Session.

## Capabilities

### Modified capabilities

- `configuration` specifies explicit peer-key enrollment and credential withdrawal.
- `protocol` specifies Session identity, join admission and reliable retries.
- `wire-profile` specifies TLS establishment, ticket presentation and encryption.
- `state-machines` specifies ticket exhaustion, Path replacement and terminal cleanup.

## Impact

Both role daemons require a coordinated upgrade and explicit provisioning of new keys. The preferred provider is the vendored Rustls. The implementation includes a narrow interface for issuing TLS tickets after readiness, updates to the Path record reader and writer, and Session-owned admission and ticket state.

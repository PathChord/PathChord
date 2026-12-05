# Proposal

## Why

A Stream currently dies when its last ready Path disappears. Changing routes also repeats long-term credential authentication. A short outage should allow the same explicitly enrolled peers to continue an existing Session through an entirely different Transit Proxy.

## What Changes

- **Breaking**. Replace wire v1 with a single v2 profile. Authenticate both roles at Session establishment with hybrid key establishment and post-quantum peer authentication.
- Admit each later Path using fresh mutual proof of Session membership and independent record protection.
- Retain bounded Session and flow state during temporary loss of every ready Path. Expiry, revocation and loss of either endpoint's Session state remain terminal.

## Capabilities

### Modified Capabilities

- `protocol` defines Session trust, flow continuity and terminal failure.
- `wire-profile` defines establishment, Path join and key separation.
- `state-machines` defines suspension, recovery and terminal cleanup.
- `configuration` defines the effect of pool availability on retained Sessions.

## Impact

Both daemons must upgrade together. Enrollment, the Noise adapter, Path admission, the Session owner and runtime diagnostics are affected. A reviewed interoperable handshake profile is required before implementation of the wire exchange.

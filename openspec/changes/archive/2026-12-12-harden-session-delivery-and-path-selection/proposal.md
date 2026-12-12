# Retire Noise and harden Session delivery

## Why

A full control window can lose TCP bytes. New Paths inherit an unfair historical advantage and recreated subscriptions can publish nodes from an earlier lifetime. Test installations can move together to the existing TLS profile.

## What Changes

- **BREAKING** Remove the PathChord v1 wire profile, Noise identities, provider and fallback. Generate tagged ML-DSA-65 credentials and use TLS 1.3 for all Paths. Resource and management API versions stay unchanged.
- Preserve ordered delivery across control pressure, use cumulative applied confirmations and isolate reset handling at the local socket.
- Account for recent scheduling service, prefer independent Transit relationships, and measure aggregation with controlled baselines.
- Bind durable cache recovery to the current subscription receipt, audit declared inventory, and bound static and imported adapter preparation.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `protocol` governs reliable delivery and Path selection.
- `wire-profile` defines the sole v2 profile and cumulative control confirmation.
- `deployment` governs identity provisioning.
- `configuration-schema` defines TLS peer fingerprints.
- `ingress-control-plane` binds cached publications to durable receipts.
- `transit-proxies` applies one construction deadline to every adapter.
- `observability` distinguishes active Transit diversity from Path count.

## Impact

Both daemons, pathchordctl, shared crates, tests, packaging and operator guides change. Reprovision legacy test identities and enroll verified fingerprints. Old unbound subscription caches require a successful refresh.

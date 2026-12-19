# Device enrollment for Egress

## Why

Pairing a phone or desktop with Egress requires copying both fingerprints,
choosing an Ingress ID and editing configuration. Operators can withdraw
the old fingerprint without seeing whether the replacement has connected.

## What Changes

- Exchange a public device request and a verified Egress connection card by
  QR or file. Generate both directly in a printable terminal with
  `pathchordctl`, including plain ASCII output over SSH.
- Add Android and desktop pairing, Egress Console device management and
  actionable CLI results. Keep manual enrollment, independent verification
  and existing identities.
- Expose per-fingerprint evidence, guarded promotion and cancellation of a
  staged Ingress key. Preserve deliberate offline administration.
- Add optional expiring invitations with explicit administrator approval
  after the offline flow. No invitation or scan alone grants access.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `deployment` defines portable enrollment artifacts, CLI output and client pairing.
- `ingress-control-plane` defines device views, operations, feedback and Egress access boundaries.
- `configuration-schema` adds the explicit Egress HTTPS exchange origin.
- `state-machines` defines rotation cleanup and single-use invitation transitions.

## Impact

Touches local control, Egress storage and runtime, CLI, Console, Android and
the planned desktop client. Adds offline QR codecs and an optional invitation
exchange. Headless pairing needs no Web Gateway. Keep existing TLS, Path,
configuration and authorization identities. The client design change owns
navigation and layout. This change owns enrollment semantics and can ship
the CLI independently.

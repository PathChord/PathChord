# Proposal

## Why

Local process tests exposed failures when a target speaks first, a long-lived connection outlasts thousands of short flows, or a subscription changes while being prepared. Control status and actual forwarding diverged. Imported nodes could also inherit another provider's preferences or select direct routing.

## What Changes

- Gate first downstream data, preserve reset semantics, and recycle completed Stream accounting without exhausting admission.
- Reconcile subscriptions independently, retain work across conflicting edits, and batch control inventory updates.
- Require local ownership of direct routes. Preserve provider identity and enforce common option limits and preparation budgets.
- Preserve packaged paths during migration and enforce UDP echo success.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `protocol` covers opening and retiring Streams across Paths.
- `wire-profile` bounds outstanding Session controls and orders newly allocated StreamIDs.
- `ingress-control-plane` covers independent subscription publication and inventory reconciliation.
- `transit-proxies` covers direct route ownership and imported node preparation.
- `deployment` covers retained package configurations.

## Impact

Both daemons, the local client, Transit adapters, package definitions and process tests are affected. Remote direct entries lose eligibility. Locally authored direct routes remain available. Upgrades must preserve unambiguous identities and avoid guessing ambiguous administrative ownership.

# Recover legacy subscription cache conflicts

## Why

Persisted management subscriptions may share a cache path from an older installation. If startup rejects the entire inventory, operators cannot use the control socket to repair those subscriptions.

## What Changes

Suspend cache access for existing conflicts, report a diagnostic and retain both source definitions. Resume caching when ownership is unique.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `configuration-schema` distinguishes stored conflicts from new claims.
- `ingress-control-plane` reports suspended cache access.

## Impact

Operators can repair existing subscriptions through management commands. There is no file or database format change.

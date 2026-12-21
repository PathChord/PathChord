# Proposal

## Why

The runtime can currently prefer one eligible ordinary Proxy node, but per-rule selection for ordinary Proxy rules that do not select an Egress is not exposed as a temporary runtime override that an operator can temporarily pin or release. This limits the management UI and MCP when an operator needs Clash-like control during an incident, testing, or a known provider outage.

## What Changes

- Add runtime-visible per-rule overrides for ordinary Proxy rules that do not select an Egress with stable group identifiers and member snapshots.
- Allow an authorized operator to pin one ordinary Proxy rule to an eligible candidate and unpin it to restore automatic selection.
- Expose rule state, selected member, eligibility, and generation through the local control plane, management UI data, and authenticated MCP.
- Apply overrides only to new flows matched to that group, preserving existing Sessions and active Streams.
- Persist the override intent safely across runtime reloads and restart only while its referenced group and node remain valid, with automatic clearing when they do not.
- Add audit records, typed errors, idempotency, generation checks, and tests for stale, unavailable, and concurrent operations.

## Capabilities

### New Capabilities

- None.

### Modified Capabilities

- `ingress-control-plane`: add runtime per-rule Proxy selection views and pin/unpin operations to local and MCP management contracts.

## Impact

The control-plane service, policy runtime selection, node inventory projections, desktop management data, MCP operation and scope registries, audit/recovery paths, and integration tests are affected. Existing `nodes.prefer` remains available for individual-node preference and is not silently reinterpreted as group pinning.

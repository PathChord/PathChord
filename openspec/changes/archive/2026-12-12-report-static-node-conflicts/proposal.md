# Report static node conflicts

## Why

A declared node keeps its own health and metadata when an import uses its ID. Operators need to see why the imported node was rejected.

## What Changes

Report the rejected count separately from imported nodes on the affected subscription.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `ingress-control-plane` exposes static ID conflicts in subscription observations.

## Impact

The subscription list gains a read-only count. The durable subscription schema stays unchanged.

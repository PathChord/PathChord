# Coordinate an operator-approved sync host cutover

## Why

The existing comparison tool verifies two complete stores but does not control which writer accepts changes. Operators need a restartable handoff with a durable stop on the old writer.

## What Changes

- Add conditional handoff operations on each host and coordinate them from a trusted operator tool.
- Support recovery when the old writer is unavailable through a separately confirmed recovery decision. Preserve per-device consent.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `sync-server` — Fence writes and persist handoff state independently of Genesis freeze.
- `deployment` — Define operator ordering, recovery and rollback boundaries.

## Impact

Extends the service API, both stores and the transfer and comparison tools. It introduces no server-to-server credentials or automatic failover.

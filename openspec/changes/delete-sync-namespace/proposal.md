# Delete a sync Namespace safely

## Why

The API describes Root-only deletion, but the shared router has no handler. Operators need a way to retire one Namespace without losing unrelated data or reopening a frozen identity.

## What Changes

- Expose conditional deletion and an explicit impact confirmation in the instance console.
- Fence concurrent access and clean up private records on both stores. Preserve a minimal deletion receipt and prevent UUID reuse.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `sync-server` — Define retirement, retry and cleanup behavior for the existing DELETE route.

## Impact

Touches the Hono router, SQLite and D1 migrations, Root inventory, console and operator guidance. Existing device-local state survives.

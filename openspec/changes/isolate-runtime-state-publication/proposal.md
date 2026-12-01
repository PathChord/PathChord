# Runtime state publication and role isolation

## Why

Subscription refreshes can report a successful revision ahead of the durable cache or disturb unrelated nodes. A reloaded probe policy can diverge from the timer that runs it. Session and management work also share blocking operations with unrelated traffic.

## What changes

Repair refresh recovery, probe scheduling and incremental node publication. Isolate carrier writes, routing observations, control persistence and Ingress startup dependencies.

## Capabilities

### New capabilities

None.

### Modified capabilities

Existing configuration, observability, deployment and protocol contracts apply. This implementation change uses `skip_specs: true`.

## Impact

Ingress, Transit, Path and role assembly. Existing resource files, cache files, SQLite databases, management requests and wire peers retain their formats and compatibility.

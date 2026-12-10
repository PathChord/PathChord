# Design

## State ownership

Record one recoverable decision for each successful cached subscription refresh. Recovery must resolve an interrupted cache replacement before importing nodes. Publish changes per source and connection identity while retaining administrator fields and in-flight observations for unchanged nodes.

The probe scheduler consumes the complete applied policy, including its optional presence and period. Stale probe completions must not override current observations.

## Runtime isolation

Keep Session state and delivery accounting under the existing owner. Isolate ordered writes per Path with bounded memory and propagate actual write completion and failure. Route admission should read a compact current view; detailed observations must retain generation consistency.

Keep a single serialized SQLite commit order. Apply row changes and append bounded events inside transactions. A delayed disk transaction must allow independent forwarding tasks to progress. The Ingress service executable owns its startup composition and consumes shared diagnostics directly.

## Verification

Use local process regressions for configuration changes, cache failure and restart. Exercise slow writers, short connections and management reads under contention with bounded fixtures. Verify the two service dependency trees independently.

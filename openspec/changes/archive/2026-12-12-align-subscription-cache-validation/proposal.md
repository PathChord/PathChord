# Align subscription cache validation

## Why

An Ingress declaration can pass CLI validation and fail at startup when two
subscriptions name the same cache using relative and absolute paths.

## What changes

Use the effective Ingress data directory during CLI validation and editing.
Reject conflicting declarations before writing a candidate. Keep management
available for legacy conflicts persisted in the control database.

## Capabilities

### Modified capabilities

- `configuration-schema` covers aliases across relative and absolute paths
  before the cache file exists.

## Impact

The CLI and Ingress share the cache ownership key. Cache contents, paths,
transaction formats and database schemas stay unchanged.

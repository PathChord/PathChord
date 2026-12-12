# Isolate subscription cache files

## Why

Two subscriptions writing the same snapshot can invalidate the first subscription's recovery receipt. The error only becomes visible after restart.

## What Changes

Reject duplicate cache paths when validating declarations and management changes. Protect another active subscription's published file when an alias is discovered during refresh.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `configuration-schema` requires exclusive subscription cache files.

## Impact

Installations that share a file must assign distinct paths. Existing single-owner caches keep their format and receipts.

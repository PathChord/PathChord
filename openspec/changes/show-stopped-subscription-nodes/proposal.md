# Offline desktop subscription inventory

## Why

Users need to inspect subscribed nodes before allowing listeners or system capture.

## What changes

Allow explicit refresh while stopped, fetch on adding a provider and show verified cached nodes in both desktop inventories.

## Capabilities

### Modified capabilities

- deployment

## Impact

The desktop uses a one-shot operation in its packaged Ingress binary. The service control protocol and cache format stay unchanged.

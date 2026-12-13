# Recover REALITY connections

## Why

A standalone REALITY connection can succeed while repeated connections to
the same node receive a trusted decoy certificate.

## What changes

- Give a Chrome REALITY adapter a bounded pause before its alternate
  ClientHello after a verified decoy response. Retain the existing peer
  verification and connection deadline.

## Capabilities

### Modified capabilities

- `transit-proxies` covers authenticated REALITY retry timing.

## Impact

The changes affect native REALITY connections.
They require no new credentials, configuration fields or wire messages.

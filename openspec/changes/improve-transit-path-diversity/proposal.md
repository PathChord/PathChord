# Recover REALITY connections and diversify Transit selection

## Why

A standalone REALITY connection can succeed while repeated connections to
the same node receive a trusted decoy certificate. A second subscription
can also remain unused when eligible Transit IDs sort behind every node of
another subscription.

## What changes

- Give a Chrome REALITY adapter a bounded pause before its alternate
  ClientHello after a verified decoy response. Retain the existing peer
  verification and connection deadline.
- Account for subscription representation when choosing eligible Transit
  relationships during Ingress bootstrap and refill.

## Capabilities

### Modified capabilities

- `transit-proxies` covers authenticated REALITY retry timing.
- `protocol` covers Transit selection within each Egress Path pool.

## Impact

The changes affect native REALITY connections and Ingress Path selection.
They require no new credentials, configuration fields or wire messages.

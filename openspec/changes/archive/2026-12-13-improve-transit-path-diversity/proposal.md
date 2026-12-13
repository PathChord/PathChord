# Recover REALITY connections and diversify Transit selection

## Why

A standalone REALITY connection can succeed while repeated connections to
the same node receive a trusted decoy certificate. A second subscription
can also remain unused when eligible Transit IDs sort behind every node of
another subscription. Long transfers also expose carrier failures that
require distinguishing TLS corruption from poor network quality.

## What changes

- Give a Chrome REALITY adapter a bounded pause before its alternate
  ClientHello after a verified decoy response. Retain the existing peer
  verification and connection deadline.
- Select Transit relationships using recent quality. Prefer diversity only
  among comparable candidates, including during ordinary scale-in.
- Exercise sustained bidirectional Vision traffic and distinguish TLS
  record errors without collecting raw error text or connection contents.

## Capabilities

### Modified capabilities

- `transit-proxies` covers authenticated REALITY retry timing.
- `protocol` covers Transit selection within each Egress Path pool.

## Impact

The changes affect native REALITY connections and Ingress Path selection.
They require no new credentials, configuration fields or wire messages.

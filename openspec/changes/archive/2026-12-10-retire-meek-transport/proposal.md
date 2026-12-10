# Retire Meek transport

## Why

Native proxy interoperability targets sing-box. Meek required a separate V2Fly peer.

## What changes

Remove Meek and the multi-core CI matrix. Reject existing Meek configurations and imports.

## Capabilities

### Modified capabilities

- `transit-proxies` defines the peer baseline and transport eligibility.

## Impact

Operators using Meek need a replacement transport supported by their server.

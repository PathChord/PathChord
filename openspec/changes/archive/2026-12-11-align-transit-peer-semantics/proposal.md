# Align Transit peer semantics

## Why

The pinned interoperability audit found source configurations that publish different
UDP capabilities, select different handshakes, or fail preparation after import.
Successful echo tests also leave protocol defaults and connection reuse untested.

## What changes

- Preserve the source-specific defaults, units, authentication and HTTP transport
  semantics of supported Clash and sing-box nodes.
- Match reference client behavior for VMess, REALITY, Shadowsocks 2022, AnyTLS,
  Hysteria2 and TUIC. Revalidate normalized subscription caches on upgrade.
- Verify both admitted configurations and the bytes or connections they produce.

## Capabilities

### Modified capabilities

- `transit-proxies` defines node import, framing, connection preparation and reuse.

## Impact

The changes affect native Transit, node normalization and subscription caches.
The reference cores remain test peers. Existing documented unsupported protocol
extensions and HTTP CONNECT final-success semantics retain their scope.

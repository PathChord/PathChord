# Stage large Epoch continuations

## Why

The current recovery request must contain every live resource and tombstone. A graph beyond 1 MiB or 1,024 changes cannot recover in that request.

## What Changes

- Add bounded, resumable staging and one atomic activation for large continuations.
- Keep the existing small request interoperable and cover the complete continuation with device-verifiable evidence.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `sync-protocol` — Define a versioned manifest, segment commitments and verification rules.
- `sync-server` — Specify isolated staging, quota, expiry and atomic visibility.
- `sync-trust` — Bind the reviewed recovery decision and signatures to the complete manifest.

## Impact

Changes OpenAPI, the Rust and TypeScript codecs, both stores, scoped proofs, archives and recovery clients. Ordinary Commit limits remain unchanged.

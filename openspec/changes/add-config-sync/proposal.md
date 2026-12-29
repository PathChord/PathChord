# Add optional configuration and identity synchronization

## Why

Operators currently repeat configuration edits and fingerprint exchange across devices. They need to share portable resources and review changes offline while retaining local control over credentials, enrollment and forwarding if the synchronization service disappears.

## What Changes

- Introduce an optional Sync Server, `pathchord-sync`, with one HTTPS API and lightweight Web administration on Docker and Cloudflare Workers. Isolate data in multiple Namespaces without user accounts.
- Allow multiple sources per client with independent access, filtering, transport, review and publication policies. Support local YAML and managed storage, pending changes, offline commits, history, recovery and atomic activation.
- Share public identities and authorization decisions. Require local review unless a locally verified signer and local policy permit automatic acceptance. Keep private keys and trust settings on their owners.
- Separate access Tokens, optional SSH signatures and local enforcement. Preserve standalone operation with no connectivity lease, forwarding dependency or change to per-Path TLS.

## Capabilities

### New Capabilities

- `sync-protocol` covers portable resource envelopes, revisions, conditional commits and restricted views.
- `sync-server` covers storage, Namespace administration, Tokens, invitations and retention.
- `sync-trust` covers administrator authority, signatures, proofs and rollback prevention.

### Modified Capabilities

- `configuration` adds source-aware device trust and identity lifecycle decisions.
- `configuration-schema` adds portable field selection, graph composition and workspace publication.
- `deployment` adds source transport, installation targets, independent releases, migration and recovery.
- `ingress-control-plane` adds client management, approval and offline operations.

## Impact

The change affects role-local persistence, existing graph validation and authorization transactions, CLI, desktop, Android and role Web interfaces. Server packaging and release dependencies stay outside Rust daemon builds. Enabling sync is optional. Existing configuration files, data-plane protocol, manual enrollment and service defaults remain usable without migration.

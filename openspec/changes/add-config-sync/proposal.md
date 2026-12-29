# Add optional configuration and identity synchronization

## Why

Operators currently repeat configuration edits and fingerprint exchange across devices. They need to share portable resources and review changes offline while retaining local control over credentials, enrollment and forwarding if the synchronization service disappears.

## What Changes

- Introduce an optional Sync Server, `pathchord-sync`, with one HTTPS API and lightweight Web administration on Docker and Cloudflare Workers. Isolate data in multiple Namespaces without user accounts. Reserve Namespace-wide operations for an unfiltered Admin Token while supporting restricted delegation. Preserve independent device credentials issued by full-scope administrators and enforce inherited limits on restricted delegation chains.
- Identify formal versions by Namespace UUID, Epoch and Revision. Keep offline Commit IDs independent. Enable signing once through full-scope administration and first Owner approval. Publish the mode transition, Revision and Genesis Checkpoint atomically. Review existing resources incrementally. Recover only an identical, independently verified Genesis. Freeze an unrecoverable Namespace and establish trust under a new UUID. Require client-side reconciliation before publication and reserve fork handling for disaster recovery.
- Allow multiple sources per client with independent access, filtering, transport, review and publication policies. Support local YAML and managed storage, offline signed edits, independent delivery to multiple destinations and activation by compatible atomic group. Share subscriptions only as complete, explicitly enabled sensitive definitions. Persist explicit unlink decisions until manual rebinding.
- Share public identities and authorization decisions. Require local review unless a locally verified signer and local policy permit automatic acceptance. Retain local control over every connection even when the Egress configuration remains on disk. Distribute minimal permanent revocations separately from filtered resources.
- Separate access Tokens, optional SSH signatures and local enforcement. Preserve standalone operation with no connectivity lease, forwarding dependency or change to per-Path TLS. Support explicit disaster recovery with or without signing keys.

## Capabilities

### New Capabilities

- `sync-protocol` covers portable resource envelopes, revisions, conditional commits and restricted views.
- `sync-server` covers storage, Namespace administration, Tokens, invitations and retention.
- `sync-trust` covers administrator authority, signatures, proofs and rollback prevention.

### Modified Capabilities

- `configuration` adds source-aware device trust and identity lifecycle decisions.
- `configuration-schema` adds portable field selection, graph composition and workspace publication.
- `deployment` adds source transport, installation targets, independent releases, ownership-aware configuration commands, complete archive migration and disaster recovery.
- `ingress-control-plane` adds client management, approval and offline operations.

## Impact

The change affects role-local persistence, existing graph validation and authorization transactions, CLI, desktop, Android and role Web interfaces. Server packaging and release dependencies stay outside Rust daemon builds. Enabling sync is optional. Existing user files, data-plane protocol, manual enrollment and service defaults remain usable without joining a source. Preserve existing authorizations under Local ownership. Local `revoke` permanently denies all currently associated device fingerprints across local sources. Use `revoke-key` to deny just one. Deleting the record never clears those denials. Removing a source grant remains reversible.

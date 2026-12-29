# Sync Server and storage

## One application, two hosts

Run the same TypeScript and Hono application under Node.js with SQLite in Docker and on Cloudflare Workers with D1. Share the HTTPS handlers, envelope checks, permissions, retention policy and static Web assets. Keep runtime bindings, secret loading, durable transactions and migration commands behind host adapters. [Packaging](packaging.md) describes the two deliverables.

The service can store data for multiple Namespaces. Each Namespace has a stable UUID independent of its display name, server address and the resource field `metadata.namespace`. Only one server is active for that UUID. Many independent Namespaces can share a host. A server holds no forwarding state and never needs to initiate connections to devices, proxy nodes or subscription providers.

The service validates envelope shape, metadata, digests, Token access, concurrency and quotas. It accepts unknown resource kinds in supported envelopes. Clients resolve dependencies, interpret compatibility, validate graphs, merge edits, verify signers and decide trust. A stored signature or checkpoint is a claim until the receiving client verifies it. A Token can permit uploading a false claim, so a remote pointer alone can never establish authority.

## Durable records

Scope keys and joins by Namespace UUID, including revision lookups by apparently unique IDs.

| Record | Stored information |
| --- | --- |
| Namespace | Stable identifier, name, retention overrides, quota, usage and current publication references |
| Access | Token verifiers and restrictions, pending invitation verifiers, expiry and redemption state |
| Resource history | Resource UUID, immutable revisions, base references, indexed metadata, content digest, payload and deletion records |
| Commit | Local submission identity, transaction membership, immutable content references, signatures and inclusion proofs |
| Publication | Pending and rejected changes, signed version references and conditional storage tip history with recovery audit records |
| Permanent key revocations | Namespace-wide minimal records with independent read progress and verification evidence |
| Retention | Explicit pins and protected records required for verification and recovery |

Preserve the last signed publication when an unsigned candidate arrives. Multiple pending edits may share a base. A later signature covers the exact reviewed content. Changing content creates a new candidate. Rejection records a review outcome without rewriting the signed version. Clients can apply a pending revision manually without affecting anyone else's trust. Store a history of revisions even for a Namespace that never has an Owner.

## Atomic persistence

For a write, authenticate and validate the whole batch first. At the durable commit boundary recheck access, expected parents, uniqueness and remaining quota. Commit payload references, index entries, usage counters, revision changes and the retry outcome together. For ordinary checkpoint publication require the expected storage tip and matching parent digest. Give no visibility to an uncommitted batch. A conditional failure must leave even the earlier writes in the batch invisible.

The server storage tip records the last accepted upload. Each client retains its own last trusted checkpoint. A malformed signature on a structurally valid record can advance storage without advancing trust. For explicit recovery, compare the observed storage tip atomically while allowing a separate last trusted parent in the recovery statement. Preserve the rejected history and append the recovery record, both references and the audit entry atomically. If storage moved, require a fresh read and review. Clients verify authority and continuity independently. A fork of valid signed histories needs explicit human resolution.

Use SQLite transactions on a persistent volume. Use D1 transactional batches with database-enforced guards that fail the entire batch on an unmet precondition. A statement affecting zero rows cannot by itself signal rollback. Test concurrent writers against the actual adapters. Authenticate a retry before returning any saved result. A repeated request cannot bypass a later scope reduction. No cross-request correctness depends on a process lock, in-memory cursor or running timer.

Reject oversized transactions before publication and advertise common limits through the API contract. Incompatible schema or unavailable storage makes the affected service unavailable. Never silently replace a missing database with an empty one on an existing deployment.

## Retention and quotas

Start with instance defaults and apply Namespace-specific retention and storage limits. Keep exact counts and durations configurable. Retention protects the union of applicable rules.

| Category | Treatment |
| --- | --- |
| Current resource and latest signed publication | Keep until superseded in their respective histories |
| Pinned revision | Keep while pinned, including referenced content and verification material |
| Pending review | Keep until decision or explicit authorized cleanup |
| Ordinary history and rejected proposals | Apply configured age and count windows |
| Deleted resources | Allow payload history to age out while retaining compact deletion evidence |
| Permanent compromise revocations | Retain permanently, independent of local cleanup or device acknowledgements |
| Administrator transitions and checkpoints | Preserve evidence required to verify continuity and protected revisions |
| Operational diagnostics | Bound retention separately and omit secret values |

Mark protected references before deleting anything. Recheck protection at deletion so a concurrent pin or new reference wins. Perform cleanup in bounded, restartable batches. A quota below protected usage blocks further oversized writes and reports the condition. It never authorizes silent deletion of evidence. Restoration creates a new forward revision. It may remain an unsigned proposal for local review. A new trusted publication requires a fresh signature. If a merge base is gone, report the gap and let clients request manual resolution. A missing record never implies remote deletion.

Keep a bounded emergency reserve separate from ordinary write capacity. Admit only constrained permanent revocation and trust recovery records and the checkpoint, evidence and audit data necessary to publish them. Check operation type, size and Token authority. Ordinary payloads cannot consume the reserve through a mixed batch. If even reserved capacity or durable storage cannot accommodate the operation, fail the transaction, alert the operator and report the decision as unpublished. Preserve existing records and retry after freeing eligible space or expanding capacity. Storage success does not attest to device enforcement.

## Server administration

Serve a lightweight Web interface on both hosts. Accept Root or Namespace Tokens, display actions according to scope and recheck every API call. Provide Namespace management, quota and usage, Token inventory, invitation generation including QR presentation, permitted history and diffs, pinning and authorized backup or restore. Identify filtered exports as partial. Keep private responses out of shared caches.

Configuration editors, approval of device identities, local trust settings and signing belong to clients. The service must handle all displayed content as untrusted data. It has no access to local private keys or an SSH Agent. See [access control](access-control.md) for the management boundary.

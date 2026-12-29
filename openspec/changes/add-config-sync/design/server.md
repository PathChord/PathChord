# Sync Server and storage

## One application, two hosts

Run the same TypeScript and Hono application under Node.js with SQLite in Docker and on Cloudflare Workers with D1. Share the HTTPS handlers, envelope checks, permissions, retention policy and static Web assets. Keep runtime bindings, secret loading, durable transactions and migration commands behind host adapters. [Packaging](packaging.md) describes the two deliverables.

The service can store data for multiple Namespaces. Each Namespace has a stable UUID independent of its display name, server address and the resource field `metadata.namespace`. Only one server is active for that UUID. Many independent Namespaces can share a host. A server holds no forwarding state and never needs to initiate connections to devices, proxy nodes or subscription providers.

The service validates envelope shape, metadata, digests, Token access, concurrency and quotas. It accepts unknown resource kinds in supported envelopes. Clients resolve dependencies, interpret compatibility, validate graphs, merge edits, verify signers and decide trust. A stored signature or checkpoint is a claim until the receiving client verifies it. A Token can permit uploading a false claim, so a remote pointer alone can never establish authority.

## Durable records

Scope keys and joins by Namespace UUID, including revision lookups by apparently unique IDs.

| Record | Stored information |
| --- | --- |
| Namespace | Stable identifier, name, retention overrides, quota, usage, latest formal Revision and highest Revision ever allocated |
| Access | Token verifiers and restrictions, pending invitation verifiers, expiry and redemption state |
| Resource history | Resource UUID, immutable revisions, base references, indexed metadata, content digest, payload and deletion records |
| Commit | Client-assigned Commit ID, proposal state, transaction membership, immutable content references, signatures and inclusion proofs |
| Publication | Formal Namespace Revision, parent, Commit ID and idempotent publication receipt |
| Checkpoint | Stored candidates, observed storage tip, signed commitments and recovery audits, independently verified by each client |
| Permanent key revocations | Namespace-wide minimal records with independent read progress and verification evidence |
| Retention | Explicit pins and protected records required for verification and recovery |

Keep three identifiers independent. An offline Commit ID names immutable content. A formal Revision orders successful publications within a Namespace. A Checkpoint establishes trusted state only after local verification. Drafts, reviews, rejections and checkpoint uploads alone allocate no formal Revision. Clients can stage competing proposals based on the same Revision. Manual application of a proposal creates a local workspace change without advancing the formal floor. A writer can explicitly publish unsigned content in an unsigned Namespace. Readers still require manual acceptance.

For example, A and B both reference Revision 12. A device tries B locally. Publishing A assigns the next Revision, 13 in this example. The device must reconcile B against 13. Approval of B alone cannot replace A. Clients must fetch, merge, validate and renew affected signatures locally before publishing against 13. A change to content or signed ancestry requires a new Commit ID with a link to the original proposal. Retain the previous publication until the new one commits.

## Atomic persistence

For formal publication compare the expected Namespace Revision against the current head in the same transaction that allocates a strictly higher, never reused Revision and appends the new state. Expose the head as an opaque precondition where a restricted view must hide unrelated activity. On a stale base reject the whole publication and require local reconciliation. A verified idempotent replay returns its original outcome without allocating again. Never merge on the server, permit force push, rewrite published history or reuse a number after pruning. A detected fork of published histories requires the [disaster recovery process](recovery.md), with a recovery Revision above all known branch heads and every verified permanent revocation preserved.

For a write, authenticate and validate the whole batch first. At the durable commit boundary recheck access, applicable parent conditions, uniqueness and remaining quota. A draft can name an older base for review. A request to publish it must match the current formal head. Commit payload references, index entries, usage counters, revision changes and the retry outcome together. For ordinary checkpoint publication require the expected storage tip and matching parent digest. Give no visibility to an uncommitted batch. A conditional failure must leave even the earlier writes in the batch invisible.

The checkpoint storage tip identifies the last stored checkpoint candidate, independent of the formal Revision and pending proposals. Each client retains its own last trusted checkpoint. A malformed signature on a structurally valid record can advance storage without advancing trust. For explicit recovery, compare the observed storage tip atomically while allowing a separate last trusted parent in the recovery statement. Preserve the rejected history and append the recovery record, both references and the audit entry atomically. If storage moved, require a fresh read and review. Clients verify authority and continuity independently. A fork of valid signed histories requires dedicated disaster recovery, never a routine checkpoint retry.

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

Mark protected references before deleting anything. Recheck protection at deletion so a concurrent pin or new reference wins. Perform cleanup in bounded, restartable batches. A quota below protected usage blocks further oversized writes and reports the condition. It never authorizes silent deletion of evidence. Restoration prepares a new Commit that can remain unsigned for local review. Only formal publication creates a forward Revision. A new trusted publication requires a fresh signature. If a merge base is gone, report the gap and let clients request manual resolution. A missing record never implies remote deletion.

Keep a bounded emergency reserve separate from ordinary write capacity. Admit only constrained permanent revocation and trust recovery records and the checkpoint, evidence and audit data necessary to publish them. Check operation type, size and Token authority. Ordinary payloads cannot consume the reserve through a mixed batch. If even reserved capacity or durable storage cannot accommodate the operation, fail the transaction, alert the operator and report the decision as unpublished. Preserve existing records and retry after freeing eligible space or expanding capacity. Storage success does not attest to device enforcement.

## Server administration

Serve a lightweight Web interface on both hosts. Accept Root or Namespace Tokens, display actions according to scope and recheck every API call. Provide Namespace management, quota and usage, Token inventory, invitation generation including QR presentation, permitted history and diffs, pinning and authorized backup or restore. Label scoped resource exports as partial and ineligible for backup restoration. Offer complete Namespace backups and migration only under the [archive rules](access-control.md#archives-and-resource-exports). Keep private responses out of shared caches.

Configuration editors, approval of device identities, local trust settings and signing belong to clients. The service must handle all displayed content as untrusted data. It has no access to local private keys or an SSH Agent. See [access control](access-control.md) for the management boundary.

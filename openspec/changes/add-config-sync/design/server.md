# Sync Server and storage

## One application, two hosts

Run the same TypeScript and Hono application under Node.js with SQLite in Docker and on Cloudflare Workers with D1. Share the HTTPS handlers, envelope checks, permissions, retention policy and static Web assets. Keep runtime bindings, secret loading, durable transactions and migration commands behind host adapters. [Packaging](packaging.md) describes the two deliverables.

The service can store data for multiple Namespaces. Each Namespace has a stable UUID independent of its display name, server address and the resource field `metadata.namespace`. Only one server is active for that UUID. Many independent Namespaces can share a host. A server holds no forwarding state and never needs to initiate connections to devices, proxy nodes or subscription providers.

The service validates envelope shape, metadata, digests, Token access, concurrency and quotas. It accepts unknown resource kinds in supported envelopes. Clients resolve dependencies, interpret compatibility, validate graphs, merge edits, verify signers and decide trust. A stored signature or checkpoint is a claim until the receiving client verifies it. A Token can permit uploading a false claim, so a remote pointer alone can never establish authority.

## Durable records

Scope formal versions by Namespace UUID, Epoch and Revision. Epoch is a unique recovery identifier. Keep resources and permanent denials bound to their stable Namespace across Epochs. Preserve the Epoch on restart and normal migration. Only disaster recovery with unprovable history may introduce a new Epoch. Start above the highest known Revision and require local confirmation on each device. Numeric Revision alone never orders different Epochs.

| Record | Stored information |
| --- | --- |
| Namespace | Stable identifier, name, retention overrides, quota, usage, active Epoch, signed or unsigned mode, freeze status, formal head and highest allocated Revision per Epoch |
| Access | Token and invitation verifiers, recorded and effective grants, deadlines and redemption state |
| Delegation | Stable issuer and child IDs, original issuer class, inherited restrictions, cumulative reductions, revocation state and audit history |
| Resource history | Resource UUID, immutable revisions, base references, indexed metadata, content digest, payload and deletion records |
| Commit | Client-assigned Commit ID, proposal state, transaction membership, immutable content references, signatures and inclusion proofs |
| Publication | Epoch, Revision, parent, Commit ID and idempotent publication receipt |
| Checkpoint | Evidence stored with each signed publication, observed storage tip and recovery audits, independently verified by each client |
| Permanent key revocations | Namespace-wide minimal records with independent read progress and verification evidence |
| Retention | Explicit pins and protected records required for verification and recovery |

Distinguish three responsibilities. An offline Commit ID names immutable content. A formal Revision orders successful publications within one Namespace Epoch. A Checkpoint establishes trusted state only after local verification. Drafts, reviews, rejections and candidate reads allocate no formal Revision. Clients can stage competing proposals based on the same Revision. Manual application of a proposal creates a local workspace change without advancing the formal floor. A writer can explicitly publish unsigned content in an unsigned Namespace. Readers still require manual acceptance.

For example, A and B both reference Revision 12 in the same Epoch. A device tries B locally. Publishing A assigns the next Revision, 13 in this example. The device must reconcile B against 13. Approval of B alone cannot replace A. Clients must fetch, merge, validate and renew affected signatures locally before publishing against 13. A change to content or signed ancestry requires a new Commit ID with a link to the original proposal. Retain the previous publication until the new one commits.

Enforce [delegation lifetime](access-control.md#delegation-lifetime) at the point of use. Serialize issuance, redemption, restriction changes and cascades with authorization checks. A revocation racing a new dependent Token must either prevent issuance or invalidate the new descendant. Preserve historical links through issuer expiry, reset and restart for impact previews and explicit full cascades. Record the durable result and audit together. A failed transition cannot expose partial enforcement or report success.

## Atomic persistence

A new Namespace can remain unsigned indefinitely. The [Genesis transaction](sync-protocol.md#genesis-transaction) is the only transition into signed mode. Recheck full-scope Namespace Admin authority inside the write transaction. Reject resource-restricted administrators even if their filters currently match everything. Check the initialization envelope and first Owner evidence structurally. Persist the mode, initialization Commit, new Revision, Genesis Checkpoint, audit and receipt together. An ordinary writer losing the race cannot publish unsigned content. Preserve pending proposals and prior history. No restore, administration or Token reset can switch the same signed Namespace back to unsigned.

1. Offer an authorized client the active Epoch, current formal head, stored Checkpoint tip when applicable and a candidate next Revision. This read reserves nothing. Keep restricted preconditions opaque where possible. A candidate number never entitles a writer to a publication.
2. Accept unsigned proposals in either mode. For a signed Namespace require one formal request carrying the Commit signature and independently signed Checkpoint for the candidate version. Check envelope shape, digests, version and parent references, access and limits. Reject standalone normal Checkpoint writes and missing evidence. Only clients verify signer authority and trust. In unsigned mode allow an authorized writer to publish explicitly without either signature.
3. Reauthorize before returning an existing receipt. For new writes recheck mode, Epoch, formal head, candidate, bases, stored tip and parent where applicable, Token scope and quota at the commit boundary. Reject a stale request in full. The client fetches, merges and validates locally and renews affected signatures before retrying. Never merge on the server, force a write or rewrite history.
4. In one durable transaction store the exact candidate Revision, Commit references, complete group data, signed Checkpoint when required, indices, audit, usage, high-water mark and receipt. Advance both signed heads together or neither. Failed requests consume no number. Never reuse an allocated number in the Epoch after pruning. A lost reply after a durable write leaves the complete publication available by its original receipt.
5. Scope receipts by Namespace, Epoch, operation and submission identity. An authorized receipt lookup needs no resource payload and cannot publish or retry a write. Unconfirmed delivery during migration or after explicit unlinking permits only this check. A missing receipt does not establish non-delivery. Retain the uncertainty for review without resending data.

A structurally consistent submission can advance storage while failing client trust checks. Extra invalid signatures alone cannot cause a trust failure when every required statement has a valid authorized signature. If Genesis itself cannot be verified, follow [original evidence restoration or freeze](recovery.md#genesis-recovery). Persist the freeze and its audit atomically. Recheck frozen state before every write to the history.

For a later failure with a trusted parent, explicit repair preserves the rejected history and audit evidence. Compare the actual storage tip while recording the separately identified last trusted parent. Any replacement publication advances to a fresh Revision with all required signatures and Checkpoint in the same transaction. If storage changes, stop and require fresh review. Resolve incompatible histories only through [disaster recovery](recovery.md). Preserve every verified permanent denial. In an unsigned Namespace only a full-scope Namespace Admin Token can initiate manual recovery without creating a signer or granting automatic trust. Each device retains its valid local state and pauses that source until it explicitly accepts recovery.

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
| Administrator transitions and checkpoints | Preserve Genesis, its baseline evidence and all links required to verify continuity and protected revisions. Serve [minimal verification evidence](access-control.md#minimum-trust-evidence) separately from filtered history |
| Operational diagnostics | Bound retention separately and omit secret values |

Mark protected references before deleting anything. Recheck protection at deletion so a concurrent pin or new reference wins. Perform cleanup in bounded, restartable batches. A quota below protected usage blocks further oversized writes and reports the condition. It never authorizes silent deletion of evidence. Restoration prepares a new Commit that can remain unsigned for local review. Only formal publication creates a forward Revision. A new trusted publication requires a fresh signature. If a merge base is gone, report the gap and let clients request manual resolution. A missing record never implies remote deletion.

Keep a bounded emergency reserve separate from ordinary write capacity. Admit only constrained permanent revocation and trust recovery records and the checkpoint, evidence and audit data necessary to publish them. Check operation type, size and Token authority. Ordinary payloads cannot consume the reserve through a mixed batch. If even reserved capacity or durable storage cannot accommodate the operation, fail the transaction, alert the operator and report the decision as unpublished. Preserve existing records and retry after freeing eligible space or expanding capacity. Storage success does not attest to device enforcement.

## Server administration

Serve a lightweight Web interface on both hosts. Accept Root or Namespace Tokens, display actions according to scope and recheck every API call. Provide Namespace management, quota and usage, Token inventory with scoped delegation and revocation previews, invitation generation including QR presentation, permitted history and diffs, pinning and authorized backup or restore. Label scoped resource exports as partial and ineligible for backup restoration. Offer complete Namespace backups and migration only under the [archive rules](access-control.md#archives-and-resource-exports). Keep private responses out of shared caches.

Configuration editors, approval of device identities, local trust settings and signing belong to clients. The service must handle all displayed content as untrusted data. It has no access to local private keys or an SSH Agent. See [access control](access-control.md) for the management boundary.

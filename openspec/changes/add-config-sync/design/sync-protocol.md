# Synchronization protocol

## Boundaries and identities

Version the HTTPS JSON API independently of server packages, role releases, the data plane and the local resource schema. Publish OpenAPI with examples, limits, errors and conditional requests. The v1 paths below are design proposals pending the machine-readable contract.

| Identity | Scope and lifetime |
| --- | --- |
| Namespace UUID | Permanent across address changes, one active origin per local binding |
| Resource UUID | Allocated locally per destination Namespace before the first commit is signed, stable across renames |
| Commit ID | Created offline and immutable across retries of identical content |
| Resource revision and base | Server receipt plus a signed base identifying creation, a published revision or a preceding local commit |
| Storage tip | Conditional write validator for the latest stored checkpoint candidate, including an invalid candidate |
| Trusted version and parent digest | Client-verified linear history independent of the storage tip and draft uploads |
| Cursor and ETag | Opaque handles for an authorized view. Neither conveys trust or authority |

Use prefix `/api/v1`. The table uses `N` for `/namespaces/{namespaceId}`. Accept bearer credentials over verified HTTPS. Keep secrets out of URLs, logs and shared caches. Support HTTP compression with bounds on compressed and expanded sizes.

| Method and path | Outcome |
| --- | --- |
| `POST /namespaces`, `DELETE N` | Instance administration |
| `GET N/manifest` | Recipient-specific summary with conditional ETag |
| `GET N/revocations` | Minimal permanent fingerprint records for every valid reader, independent of ordinary selectors and cursors |
| `GET N/changes` | Cursor-paged visible revisions, tombstones, group boundaries and proof references |
| `GET N/resources/{uuid}/revisions` | Scoped history and immutable content references |
| `POST N/commits` | Submit an atomic change set against explicit bases or store a pending proposal |
| `POST N/commits/{id}/reviews` | Attach a rejection or approval statement to exact content |
| `GET N/checkpoints`, `POST N/checkpoints` | Read continuity proofs or conditionally append a normal or recovery record |
| `POST N/invitations`, `POST /invitations/redeem` | Create or consume an invitation |
| `POST N/tokens`, `DELETE N/tokens/{id}` | Issue or revoke one credential |
| `POST N/exports`, `POST /imports` | Produce a scoped archive or stage a restoration |

## Envelope and validation

Offline signatures reference stable values available to the author. Assigned revisions, receive timestamps and cursors are outside the offline signature. The checkpoint binds the published revision to its digest.

| Field | Meaning |
| --- | --- |
| `namespaceId`, `resourceId`, `commitId` | Sync Namespace, resource and submission identifiers |
| `kind`, `metadata` | Resource kind, configuration namespace, name, labels and compatibility ranges by role |
| `operation`, `base`, `groupId` | Typed action, expected predecessor or explicit create and atomic dependency group |
| `content`, `digest` | Portable content and its canonical digest, or explicit deletion evidence |
| `signatures`, `proofs` | Detached evidence referencing the immutable change and checkpoint |

Project selected fields before constructing the envelope. Use I-JSON. Reject duplicate members, non-finite numbers and lossy conversion. Specify decimal strings for counters outside the interoperable integer range. Canonicalize JSON with RFC 8785 before hashing and signing. Preserve list order and omit YAML comments and formatting. Separate payload equality from the identity-bound signed change. A matching payload digest alone cannot authorize a move, grant or deletion.

Follow the [signing design](signing-and-trust.md). The server checks envelope structure and digests. Clients check operation authority, membership proofs, checkpoint ancestry and compatibility. An unrecognized envelope version cannot activate. An unfamiliar resource kind within a supported envelope can be retained without execution. Never materialize unknown fields into local YAML.

## Offline ancestry and target receipts

Allocate the destination resource UUID before signing even the first offline creation. For example, A creates a resource and B edits it while offline. B names A by commit ID and resource UUID within the same Namespace. The receiver resolves A to its immutable receipt before accepting B. Preserve the signed reference when assigning revisions. Reject unknown, cyclic or cross-Namespace ancestry. Hold a dependent edit if A is cancelled or conflicts. A new base requires renewed review and a fresh signature for trusted publication.

A local action can target several Namespaces. Construct a separate projection and signed statement for each destination. Record the target commit ID, base and acknowledgement independently. There is no cross-server transaction. After a lost response, request the existing result under the original ID before retrying an uncertain delivery. A successful target stays committed if another fails. Report partial success and retry only outstanding targets. Cancelling unsent work never rolls back accepted work.

## Reads and reconciliation

1. Fetch the permanent revocation directory independently for the authorized Namespace. Its progress cannot be inferred from a resource 304, ordinary grants or a configuration cursor. Verify continuity, scope and delegated authority locally. Enforce accepted denials first. A gap prevents new automatic identity trust until reconciled. Do not revoke existing grants merely because refresh failed. Ordinary grant removals still follow their specific relationships.
2. Fetch the filtered manifest with `If-None-Match`. Local policy changes, credential updates or client upgrades can trigger reevaluation even on a 304. Bind pages to the authorized view, filters and a stable snapshot. Reauthorize every page. On changed access or expired cursor restart the authorized comparison without inferring deletion.
3. Deliver complete readable objects including authored references. Sibling digests and inherent batch shape are permitted. Never enrich a response with hidden names, membership lists, counts, labels or revision details. Distinguish the signed group ID from the end of a page. Stage authorized group boundaries and completion for that snapshot before activation. Missing pages, changed views or insufficient evidence of completeness keep the group pending. An inclusion proof alone establishes only membership.
4. Persist fetched progress separately from acceptance and activation. A commit can contain several independent atomic groups. For each group choose the newest coherent revision set compatible with every visible member, its applied floor, local dependencies and all deletion or revocation barriers. With restricted access, use the complete visible subset and suitable existing dependencies. Never silently drop an incompatible visible member. Pause only the affected group if no valid combination exists.
5. Distinguish received, verified, reviewed, materialized, pending restart and active states. Local restoration or submitting an unsigned proposal can proceed through manual review. Restoring to trusted publication always needs a new forward revision and fresh signature.

## Writes and retries

Several proposals can reference one base. A draft never advances the trusted head. Fetch before sending queued work. Submit immutable commit IDs and explicit expected bases. Use `If-Match` against the observed storage tip. A normal publication extends the verified parent at that tip. A recovery publication references the observed anomaly and separately names the last verified parent under the [recovery rules](signing-and-trust.md#checkpoint-recovery). Reject a stale storage validator with 412 and fetch again. Conflict resolution can produce a fresh unsigned commit. Never silently replace an already signed parent.

Reauthorize before replaying an idempotent result. Reusing an ID with different content produces a conflict (409). Invalid credentials (401), denied scope (403 or indistinguishable 404), invalid input (400), oversized payload (413) and exhausted quota expose no partial writes. Stop affected operations until their cause changes. For transient failures and throttling honor retry hints and use bounded exponential backoff with jitter. Never split an atomic group merely to fit a limit.

Choose payload, proof, nesting, batch and paging bounds using fixtures on both hosts before freezing OpenAPI. V1 needs no persistent connection. Future notifications may trigger a fetch without carrying authority to apply a change.

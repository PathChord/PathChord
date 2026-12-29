# Synchronization protocol

## Boundaries and identities

Version the HTTPS JSON API independently of server packages, role releases, the data plane and the local resource schema. Publish OpenAPI with examples, limits, errors and conditional requests. The v1 paths below are design proposals pending the machine-readable contract.

| Identity | Scope and lifetime |
| --- | --- |
| Namespace UUID | Permanent across address changes, one active origin per local binding |
| Resource UUID | Stable across renames within that Namespace, separate from the local configuration key |
| Commit ID | Created offline and immutable across retries of identical content |
| Resource revision and base | Server-assigned revision and referenced parent in a resource history |
| Checkpoint version and parent digest | Ordered trusted publication independent of draft uploads |
| Cursor and ETag | Opaque handles for an authorized view. Neither conveys trust or authority |

Use prefix `/api/v1`. The table uses `N` for `/namespaces/{namespaceId}`. Accept bearer credentials over verified HTTPS. Keep secrets out of URLs, logs and shared caches. Support HTTP compression with bounds on compressed and expanded sizes.

| Method and path | Outcome |
| --- | --- |
| `POST /namespaces`, `DELETE N` | Instance administration |
| `GET N/manifest` | Recipient-specific summary with conditional ETag |
| `GET N/changes` | Cursor-paged visible revisions, tombstones, group boundaries and proof references |
| `GET N/resources/{uuid}/revisions` | Scoped history and immutable content references |
| `POST N/commits` | Submit an atomic change set against explicit bases or store a pending proposal |
| `POST N/commits/{id}/reviews` | Attach a rejection or approval statement to exact content |
| `GET N/checkpoints`, `POST N/checkpoints` | Read continuity proofs or conditionally append a checkpoint |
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

## Reads and reconciliation

1. Fetch the filtered manifest with `If-None-Match`. A 304 saves transfer. Local policy changes, credential updates or upgrades can still trigger reevaluation.
2. Bind pagination to the authenticated view, filters and a stable snapshot. Reauthorize every page. If access changes or a cursor expires, discard the cursor and compare the complete permitted view.
3. Stage changes and their cursor durably before advancing fetch progress. Supply proofs for visible leaves and opaque sibling digests. Omit hidden membership lists. Incomplete proof or continuity evidence blocks automatic trust.
4. Reconcile withdrawals and compromised fingerprints independently of ordinary configuration. Evaluate applicable deletion and revocation barriers before selecting a compatible revision. A filtered list alone cannot prove absence of a revocation.
5. Apply only complete visible groups with validated local dependencies. Distinguish received, verified, reviewed, materialized, pending restart and active states. A later group can progress while a different group awaits review. No view disappearance implies deletion.

## Writes and retries

Several proposals can reference one base. A draft never advances the trusted head. Fetch before sending queued work. Submit immutable commit IDs and explicit expected bases. Publishing a checkpoint uses `If-Match` on its parent. Reject stale parents with 412 and fetch again. Conflict resolution can produce a fresh unsigned commit. Never silently replace an already signed parent.

Reauthorize before replaying an idempotent result. Reusing an ID with different content produces a conflict (409). Invalid credentials (401), denied scope (403 or indistinguishable 404), invalid input (400), oversized payload (413) and exhausted quota expose no partial writes. Stop affected operations until their cause changes. For transient failures and throttling honor retry hints and use bounded exponential backoff with jitter. Never split an atomic group merely to fit a limit.

Choose payload, proof, nesting, batch and paging bounds using fixtures on both hosts before freezing OpenAPI. V1 needs no persistent connection. Future notifications may trigger a fetch without carrying authority to apply a change.

# Synchronization protocol

## Boundaries and identities

Version the HTTPS JSON API independently of server packages, role releases, the data plane and the local resource schema. Publish OpenAPI with examples, limits, errors and conditional requests. The [OpenAPI draft](../../../../sync/openapi.yaml) defines the v1 request and response shapes.

| Identity | Scope and lifetime |
| --- | --- |
| Namespace UUID | Permanent across address changes, one active origin per local binding |
| Resource UUID | Allocated locally per destination Namespace before the first commit is signed, stable across renames |
| Commit ID | Created offline and immutable across retries of identical content |
| Epoch | Unique opaque recovery identifier, stable in normal operation and planned migration |
| Revision | Strictly increasing and never reused in one Namespace and Epoch, allocated only on successful formal publication |
| Resource base | Creation, a published resource at a Revision, or an earlier local Commit ID for that resource |
| Storage tip | Conditional write validator for the stored publication, independent of client verification |
| Checkpoint | Signed statement binding the Namespace UUID, Epoch, candidate Revision, parent digest (except Genesis) and revocation progress, verified independently by each client |
| Cursor and ETag | Opaque handles for an authorized view. Neither conveys trust or authority |

Use prefix `/api/v1`. The table uses `N` for `/namespaces/{namespaceId}`. Accept bearer credentials over verified HTTPS. Keep secrets out of URLs, logs and shared caches. Support HTTP compression with bounds on compressed and expanded sizes.

| Method and path | Outcome |
| --- | --- |
| `POST /namespaces`, `DELETE N` | Instance administration |
| `GET N/manifest` | Recipient-specific summary with conditional ETag |
| `GET N/revocations` | Minimal permanent fingerprint records for every valid reader, independent of ordinary selectors and cursors |
| `GET N/changes` | Cursor-paged visible revisions, tombstones, group boundaries and proof references |
| `GET N/resources/{uuid}/revisions` | Scoped history and immutable content references |
| `GET N/resources/{uuid}/diff`, `GET N/export` | Compare two authorized Revisions or export a partial, non-importable resource view |
| `PUT N/resources/{uuid}/pins`, `GET N/resources/{uuid}/revisions/{revision}/restore` | Protect a publication or prepare an unsigned draft for its historical atomic group |
| `POST N/commits` | Store an immutable proposal under its Commit ID without issuing a Revision |
| `POST N/commits/{id}/reviews` | Attach a rejection or approval statement to exact content |
| `GET N/publications/candidate` | Non-reserving next Revision, Epoch and current publication preconditions |
| `POST N/publications` | Atomically publish a Commit and, in signed mode, its matching Checkpoint |
| `GET N/checkpoints` | Read published Checkpoints and continuity proofs |
| `GET N/trust-evidence` | Return minimal public verification material to a valid Namespace reader independently of ordinary selectors |
| `GET N/receipts/{commitId}` | Query authorized delivery status by operation and identity without resending content |
| `POST N/invitations`, `POST /invitations/redeem` | Create or consume an invitation |
| `POST N/tokens`, `DELETE N/tokens/{id}` | Issue or revoke one credential |
| `POST N/exports`, `POST /imports` | Produce or stage a complete Namespace archive after explicit risk confirmation |

## Dedicated evidence and archives

A dedicated Commit carries exactly one of `genesis`, `authority`, `revocation` or `repair`
and an empty change list. Hash the canonical single-property object with that
key and value as the statement root. Include the same property in the Commit
statement. A repair binds the observed publication digest and the selected
parent Checkpoint digest and Revision. It appends above the observed tip.

Use comment-free OpenSSH public keys for authority evidence. Hash the
post-transition authority as a canonical object with `owner`, `recoveryKey`
(null when absent) and, when nonempty, `admins` mapping each public key to
`configuration`, `device` or `both`. Validate the transition against the
preceding authority before adopting this digest. Across an undisclosed
ordinary batch, verify Checkpoint continuity and unchanged authority without
inferring approval of hidden resources. Verify each revealed leaf separately.

A compromise fingerprint encodes 32 bytes as unpadded base64url. Match write
selectors against kind `PermanentRevocation`, namespace `default`, no labels and
the same bytes encoded as lowercase unpadded RFC 4648 base32 for the name.
This fits the resource name grammar without losing case-sensitive bits.
The independent directory starts at version zero with the digest of `[]`.
For each addition increment its version and hash the canonical object containing
`previous` (the prior directory digest), `version` (the publication identity),
`commitId` and `revocation`. Checkpoints commit to both directory values.

Complete exports bind a confirmed full Admin request to one storage generation.
Concatenate zero-based raw chunks to recover UTF-8 newline-delimited canonical
JSON records with `section` and `record`. Verify SHA-256 for each raw chunk and
the canonical manifest excluding its own `digest`. The Web download wraps this
manifest as `archive` alongside the base64-encoded `chunks`. Discard incomplete
downloads after a generation change. Verify trust separately before migration.

## Envelope and validation

Formal identity is `(namespaceId, epoch, revision)`. Compare Revision numbers only within a single Epoch. Scope bases, cursors, conditional validators, delivery receipts and retry identities to the Epoch. Preserve historical IDs in archives. Reject ordinary writes from an old Epoch even if the number matches. Resource UUIDs and explicit unlink decisions remain stable across Epochs. A new Epoch requires [disaster recovery](recovery.md#epoch-selection).

Offline Commit signatures bind the destination Namespace, Epoch and recorded ancestry. The next formal number, receive timestamps and cursors are outside that signature. The independent Checkpoint signature binds the exact candidate publication. Prior-Epoch queued work needs local reconciliation and any necessary new signatures before sending.

| Field | Meaning |
| --- | --- |
| `namespaceId`, `epoch`, `resourceId`, `commitId` | Sync Namespace, recovery generation, resource and submission identifiers |
| `kind`, `metadata` | Resource kind, configuration namespace, name, labels and compatibility ranges by role |
| `operation`, `base`, `groupId` | Typed action, expected predecessor or explicit create and atomic dependency group |
| `content`, `digest` | Portable content and its canonical digest, or explicit deletion evidence |
| `signatures`, `proofs` | Detached evidence referencing the immutable change and checkpoint |

Project selected fields before constructing the envelope. Use I-JSON. Reject duplicate members, non-finite numbers and lossy conversion. Specify decimal strings for counters outside the interoperable integer range. Canonicalize JSON with RFC 8785 before hashing and signing. Preserve list order and omit YAML comments and formatting. Separate payload equality from the identity-bound signed change. A matching payload digest alone cannot authorize a move, grant or deletion.

Follow the [signing design](signing-and-trust.md). The server checks envelope structure and digests. Clients check operation authority, membership proofs, checkpoint ancestry and compatibility. An unrecognized envelope version cannot activate. An unfamiliar resource kind within a supported envelope can be retained without execution. Never materialize unknown fields into local YAML.

## Genesis transaction

Use a distinct `genesis` operation on the conditional publication endpoint. It targets the current unsigned Namespace UUID and Epoch. The expected predecessor is the exact unsigned formal head or an explicit empty head. Bind its Revision and digest when present. Only Genesis has no parent Checkpoint. Do not invent a signed predecessor or change Epoch.

1. A full-scope Namespace Admin selects the first Owner and optional Recovery Key. Review the proposed keys, previous head and candidate Revision. Obtain the first Owner’s separate signatures on the initialization Commit and Genesis Checkpoint. This operation makes no ordinary resource edits.
2. Recheck unfiltered Admin authority, unsigned mode, Epoch, previous head, candidate, signature envelopes and matching references at commit time. A changed base requires fresh review and signatures. Concurrent initializations cannot both succeed. An identical authorized retry returns the original result.
3. Commit the mode change and complete publication atomically. Failed transactions leave the previous state intact and consume no Revision. Reject all subsequent initialization attempts and stale unsigned formal writes. Continue accepting unsigned proposals.
4. Retain prior content, drafts, grants and revocations. The previous head identifies history only. Publish reviewed legacy resources later through normal signed Commits, individually or in batches. Follow [local root verification](signing-and-trust.md#initial-signing-authority) before automatic acceptance.

A successful storage receipt alone cannot establish a valid Genesis. [Restoring original evidence](recovery.md#genesis-recovery) repairs damaged storage without consuming a Revision or submitting another initialization. A frozen Namespace rejects new drafts, reviews, publications, initialization and head-changing recovery. Freeze state must be rechecked at the durable write boundary. Keep authorized evidence reads, receipt lookup, audit and controlled export available.

## Draft, publication and trust

A Commit ID identifies immutable content and its recorded ancestry. Upload, rejection, cancellation, review or signature alone never allocates a Revision. Drafts may share a base. Review is distinct from publication. A locally applied proposal is a working copy with its source and base retained. Fetching, reviewing or applying it never advances a formal or trusted floor.

Before pushing, fetch current remote state. Resolve stale bases locally, including edits against an intervening formal publication. Validate the resulting graph and policy. If signed content or ancestry changes, create a replacement Commit ID linked to its predecessor and obtain the necessary fresh signatures. Never infer approval from a local merge. Retain the original proposal and audit outcome. If local changes overlap an incoming publication, preserve them for conflict handling.

1. Fetch the destination mode, current Epoch, head validator, stored Checkpoint tip where applicable and a candidate next Revision. This read neither reserves a number nor creates a publication. A draft upload or review has no such effect either.
2. For ordinary signed publication, verify the parent locally and sign a separate Checkpoint covering the candidate version, reviewed Commit, resulting state and revocation progress. Send the approved Commit with its signature evidence and the matching signed Checkpoint in one conditional request. Unsigned proposals remain legal. An unsigned Namespace permits explicit unsigned formal publication by an authorized writer and requires manual acceptance at each recipient.
3. In one transaction recheck mode, Epoch, candidate, observed head and affected bases, access, quota and required envelope structure. In signed mode check the presence, digest binding and parent references of both statements. The server makes no signer trust decision. Persist the Revision, state, matching Checkpoint when required, head and publication receipt together. There is no ordinary standalone Checkpoint write.
4. A failed transaction consumes no Revision. After a stale precondition (412), fetch and reconcile locally. Sign the new candidate Checkpoint. Reuse a Commit signature only for exactly unchanged signed inputs. An authorized identical replay after a lost acknowledgement returns the original receipt, even if the head advanced. Separate proposal receipts from publication receipts.
5. Clients validate state, continuity and signer authority separately for each required statement. Additional invalid signatures are diagnostic. If a required statement lacks valid authorization, preserve the last trusted state and never reuse the allocated Revision. Never accept a missing or invalid Checkpoint as an unsigned publication of a locally signed Namespace.

For example, two proposals A and B start at Revision 12. Applying B locally creates a dirty workspace. Publishing A allocates Revision 13. Compare B against 13 using 12 as the common base. Retain conflicts, and require a new reviewed publication for any merged result. Neither a later draft upload nor a higher cursor can block consideration of 13.

## Offline ancestry and target receipts

Allocate the destination resource UUID before signing even the first offline creation. For example, A creates a resource and B edits it while offline. B names A by commit ID and resource UUID within the same Namespace. For formal delivery, publish A first and resolve its receipt before B can advance the formal head. An unchanged B can use the resolved parent when it is still current. A proposal receipt alone cannot satisfy a formal predecessor. Preserve the signed reference when assigning revisions. Reject unknown, cyclic or cross-Namespace ancestry. Hold a dependent edit if A is cancelled or conflicts. A new base requires renewed review and a fresh signature for trusted publication. If a parent was rejected or pruned, preserve the offline chain and its audit evidence. Offer local reconstruction against the current head from retained bases and payloads. Missing evidence requires manual reconciliation. Never republish a rejected parent implicitly.

A local action can target several Namespaces. Construct a separate projection and signed statement for each destination. Record the target commit ID, base and acknowledgement independently. There is no cross-server transaction. After a lost response, query the original operation receipt before retrying. During migration review or after explicit unlinking, only a body-free receipt lookup is allowed for uncertain deliveries. Never resend to settle them. A successful target stays committed if another fails. Report partial success and retry only outstanding targets. Cancelling unsent work never rolls back accepted work.

## Reads and reconciliation

1. Obtain the [minimum trust evidence](signing-and-trust.md#evidence-for-restricted-readers) for signed history and verify it from locally confirmed anchors. Missing links block affected automatic decisions even when all visible payloads are intact. Fetch the permanent revocation directory independently for the authorized Namespace. Its progress cannot be inferred from a resource 304, ordinary grants or a configuration cursor. Verify continuity, scope and delegated authority locally. Enforce accepted denials first. Compare verified directory progress with the revocation version and commitment bound to the candidate Checkpoint after fetching it. If the candidate advanced between reads, catch up and recheck before any new automatic grant. A gap suspends new automatic identity trust, leaving unrelated eligible groups available. Do not revoke existing grants merely because refresh failed. Ordinary grant removals still follow their specific relationships.
2. Fetch the filtered manifest with `If-None-Match`. Local policy changes, credential updates or client upgrades can trigger reevaluation even on a 304. Establish Token-authorized group membership first, then apply client filters. Mark truncation of the authorized group explicitly without exposing excluded objects. A local exclusion cannot turn an incomplete group into an eligible one. Bind pages to the authorized view, filters and a stable snapshot. Reauthorize every page. On changed access or expired cursor restart the authorized comparison without inferring deletion.
3. Deliver complete readable objects including authored references. Sibling digests and inherent batch shape are permitted. Never enrich a response with hidden names, membership lists, counts, labels or revision details. Distinguish the signed group ID from the end of a page. Stage authorized group boundaries and completion for that snapshot before activation. Missing pages, changed views or insufficient evidence of completeness keep the group pending. An inclusion proof alone establishes only membership.
4. Persist fetched progress separately from acceptance and activation. A commit can contain several independent atomic groups. For each group choose the newest coherent revision set compatible with every visible member, its applied floor, local dependencies and all deletion or revocation barriers. With restricted access, use the complete visible subset and suitable existing dependencies. Never silently drop an incompatible visible member. Pause only the affected group if no valid combination exists.
5. Distinguish received, verified, reviewed, materialized, pending restart and active states. Local restoration or submitting an unsigned proposal can proceed through manual review. Restoring to trusted publication always needs a new forward revision and fresh signature.

## Writes and retries

Use `If-Match` against the observed publication state. A signed recovery operation references the anomalous stored tip separately from its last verified parent under the [recovery rules](signing-and-trust.md#checkpoint-recovery). Any recovery changing the head follows the same atomic publication boundary. Neither a retry nor a recovery request authorizes server-side merge, force replacement or history rewriting.

Reauthorize before replaying an idempotent result. Reusing an ID with different content produces a conflict (409). Invalid credentials (401), denied scope (403 or indistinguishable 404), invalid input (400), oversized payload (413) and exhausted quota expose no partial writes. Stop affected operations until their cause changes. For transient failures and throttling honor retry hints and use bounded exponential backoff with jitter. Never split an atomic group merely to fit a limit.

Choose payload, proof, nesting, batch and paging bounds using fixtures on both hosts before freezing OpenAPI. V1 needs no persistent connection. Future notifications may trigger a fetch without carrying authority to apply a change.

## V1 interoperability profile

The [OpenAPI draft](../../../../sync/openapi.yaml) describes exchange shapes. The [publication vectors](../../../../sync/fixtures/publications.json) carry public test evidence for two independent Namespaces. One initializes without a predecessor. The other publishes unsigned content, initializes signing, creates three resources and renames one through two offline descendants. Use the [JCS vectors](../../../../sync/fixtures/jcs.json) to check byte-level equivalence before comparing commitments.

### Identifiers and ordering

Use lowercase random UUIDv4 identifiers for new Namespaces, Epochs, resources, groups and Commits. Allocate a resource UUID locally per destination before signing and keep it across moves. Allocate a fresh Commit ID for changed signed inputs. Group IDs partition one Commit into activation units. A change names either a creation with a null base, an earlier formal resource Revision in the same Epoch or the immediate predecessor Commit ID for that same resource. Publication requires a matching current resource head. A local parent reference survives server numbering unchanged.

V1 uses positive integers up to 9007199254740991 for formal Revisions. Zero represents an empty local head only. Comparisons require matching Namespace and Epoch. The server chooses an increasing candidate without reservation. Never wrap on exhaustion. Distinguish a draft receipt (digest of the unsigned Commit statement) from a formal receipt (digest of the complete publication body). Both use SHA-256 of JCS UTF-8. Only the latter includes a formal Revision.

### Signed messages and membership

Use lowercase hex SHA-256 digests. The SSHSIG message is the UTF-8 JCS serialization of the statement without a trailing newline. Use SSHSIG hash sha256 and distinct purposes.

| Purpose | Statement |
| --- | --- |
| `pathchord-sync-commit-v1` | Object with `version` 1, `hash` sha256, `namespaceId`, `epoch`, `commitId`, leaf `count`, `root` and the dedicated evidence property when present |
| `pathchord-sync-checkpoint-v1` | Complete Checkpoint object omitting only `signatures`. Its digest identifies the trusted parent for a successor |

For an ordinary Commit, keep the authored change array order. Hash each entire canonical change including the content digest, base, operation, metadata, group and fresh 16-byte nonce encoded in lowercase hex. Prefix the canonical bytes with one zero byte. For a pair, hash one byte of value 1 followed by the two raw 32-byte digests in left-to-right order. Promote a final unpaired node unchanged. A single leaf is its own root. Dedicated evidence has zero ordinary leaves and uses the SHA-256 digest of its canonical single-property object.

A proof contains only zero-based `index`, signed `count` and bottom-up `siblings`. Determine direction by index parity and skip unpaired levels without consuming a sibling. Require exactly the path for that index and count, at most ten siblings for 1–1024 leaves. Ordinary payload digests cover JCS content, including null for a tombstone. An authored reference remains visible. No supplementary manifest or hidden metadata is permitted.

The empty and populated Genesis vectors bind the Owner, optional Recovery Key, previous head or null, candidate and Epoch separately from ordinary edits. Their initial trusted resource map is empty. In the ordinary test sequence the state digest covers a canonical map keyed by resource UUID containing the Revision, Commit ID and canonical change digest for each latest approved record. The authority digest covers the initial Owner and recovery binding. The revocation digest covers an empty list. These simple fixture states do not establish local trust or approve legacy resources.

For historical acceptance, verify both purposes against authority at the recorded transition, using previously verified Checkpoints to establish ordering. A signature timestamp or server receipt cannot establish authorization before removal. Apply compromise and recovery decisions, preserve permanent denials and require local verification of the first root as defined in [signing and trust](signing-and-trust.md).

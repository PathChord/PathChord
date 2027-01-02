# Sync Server

**English** | [简体中文](spec.zh-CN.md)

## Purpose

Provide optional durable synchronization storage and scoped administration for independent Namespaces across interchangeable deployment targets.

## Requirements

### Requirement: Account-free Namespace administration

The Sync Server SHALL isolate multiple Namespaces by stable UUID independently of host address, display name and resource `metadata.namespace`. It SHALL require the instance Root Token for Namespace creation, deletion, instance limits and Namespace Admin Token reset. It SHALL support explicit default Namespace provisioning during initialization without requiring user accounts.

#### Scenario: Anonymous creation request

- **WHEN** a requester without instance authority tries to create a Namespace
- **THEN** the service refuses creation and issues no credential.

#### Scenario: Repeat initialization

- **WHEN** a provisioned default Namespace exists at restart
- **THEN** its identity, data and access credentials remain unchanged.

### Requirement: Per-device Tokens

The Sync Server SHALL support multiple named Tokens per Namespace with Read, Write or Admin authority, selectable expiry and individual revocation. Write SHALL include permitted reads and submissions. Admin SHALL additionally manage delegated Tokens and invitations within scope. Delegation SHALL stay within the issuer's authority. API credentials SHALL confer no signing or traffic authorization.

#### Scenario: One device loses access

- **WHEN** an administrator revokes one Token or it expires
- **THEN** subsequent requests including retries with that Token fail while unrelated valid device Tokens remain usable.

#### Scenario: Distinct administration credentials

- **WHEN** a caller presents only an Owner SSH signature to mint a device Token
- **THEN** the service denies the operation without Namespace Admin API authority.

### Requirement: Namespace administration by declared scope

Only a Namespace Admin Token free of configured and inherited resource restrictions SHALL have full scope. Namespace-wide Token management, retention changes, complete archive export and import, signing initialization, disaster recovery and Epoch changes SHALL require a full-scope Namespace Admin Token. Root authority SHALL remain separate. API authorization SHALL NOT replace an operation's required signing authority.

#### Scenario: Selector happens to cover all data

- **WHEN** a restricted Admin matches every current resource and requests an Epoch change, complete archive or Namespace-wide policy update
- **THEN** the service denies the request regardless of the current contents and permits only authorized object operations such as exporting recovery evidence.

#### Scenario: Instance administration alone

- **WHEN** the caller presents only the instance Root Token after provisioning the destination
- **THEN** complete import still requires a full-scope destination Namespace Admin Token.

### Requirement: Restricted delegation

Restricted Admins SHALL be able to issue Tokens and invitations within their authority and revoke Tokens they issued. The service SHALL enforce containment at issuance and redemption, reject unverifiable or wider grants and prevent restricted Admins from managing unrelated Tokens.

#### Scenario: Indirect scope expansion

- **WHEN** a restricted Admin requests an unrestricted child Admin Token directly or via invitation
- **THEN** the service refuses the wider grant even when the issuer can currently see every object.

#### Scenario: Delegation within scope

- **WHEN** a restricted Admin issues a narrower invitation that a device redeems
- **THEN** the device Token retains its restrictions and the issuer can revoke it without receiving control over unrelated Tokens.

### Requirement: Independent and dependent Token lifetimes

The service SHALL retain issuer identity and issuance class for every Token. Full-scope Admin issuance SHALL permit independent expiry, including permanent Tokens. Later issuer expiry, ordinary revocation, reset or narrowing SHALL leave these issued grants unchanged. Restricted Admin issuance SHALL bind descendants to effective ancestor permissions and absolute expiry within the delegated subtree.

#### Scenario: Routine administrator reset

- **WHEN** a full-scope Admin is reset after issuing a permanent device Token and a restricted Admin Token
- **THEN** both remain usable under their own grants and the restricted Admin's children continue to depend on that restricted Admin.

#### Scenario: Delegation exceeds remaining time

- **WHEN** an expiring restricted Admin requests a permanent Token or any Token expiring later than its effective deadline
- **THEN** the service refuses issuance, including through another restricted Admin or invitation.

#### Scenario: Unbounded restricted grant

- **WHEN** a restricted Admin with no effective deadline issues a permanent Token within its authority
- **THEN** the Token has no time limit but retains the restricted delegation relationship.

### Requirement: Descendant enforcement and explicit cascade

Revocation or expiry SHALL invalidate all dependent descendants at every depth. Narrowing SHALL immediately reduce dependent grants and later expansion SHALL NOT automatically restore rights or remove inherited limits. A full-scope Namespace Admin MAY explicitly revoke all historical descendants across independent issuance boundaries. Token loss SHALL NOT remove local configuration or traffic grants.

#### Scenario: Restricted chain changes

- **WHEN** a restricted Admin issues another restricted Admin that issues a device Token and the first Admin loses access to a resource
- **THEN** neither descendant can access that resource, even after the first Admin regains it, and revoking the first Admin invalidates both descendants.

#### Scenario: Original issuance class survives reclassification

- **WHEN** a full-scope issuer is narrowed and issues a new child before revocation
- **THEN** ordinary revocation invalidates the new dependent child and leaves the independently issued older children valid.

#### Scenario: Explicit full cascade

- **WHEN** a full-scope Admin confirms revocation including historical descendants of a former full-scope issuer
- **THEN** the service invalidates all affected branches, including independently issued children, without affecting unrelated issuers.

### Requirement: Delegation visibility and audit

The service SHALL provide scoped lineage and revocation impact previews and durably audit issuance, redemption, narrowing and revocation outcomes without secrets. Changes SHALL serialize against concurrent issuance and use of affected grants.

#### Scenario: Issuance during cascade

- **WHEN** redemption races revocation of the restricted issuer
- **THEN** redemption fails or its dependent Token is covered by revocation, and the audit reflects the actual outcome.

### Requirement: Resource-level access enforcement

Tokens MAY restrict kind, name, resource `metadata.namespace` and labels. Whole Namespace access SHALL be the default only without inherited restrictions. For ordinary resources the service SHALL apply Token scope before client filters. It SHALL enforce visibility on individual reads, manifests, incremental results, history, differences, proofs and exports without adding hidden resource metadata. Writes SHALL check every applicable prior and resulting scope.

#### Scenario: Relabeling to escape a restriction

- **WHEN** an update would move a resource into or out of a writer's authorized set without authority over both states
- **THEN** the entire batch fails without publishing any resource.

#### Scenario: Partial visibility of a signed batch

- **WHEN** a reader can access only one resource in a batch
- **THEN** the service returns that object intact with its independent proof, allowing the batch structure inherent in the proof while withholding added lists and statistics about hidden resources.

#### Scenario: Authorized object references a hidden resource

- **WHEN** an authorized rule names an Egress outside the Token scope
- **THEN** the rule retains the reference verbatim without disclosing additional Egress content or metadata, and the reference grants no access to that Egress.

#### Scenario: Access narrowed after a read

- **WHEN** a client with an old cursor, history identifier or export link requests data beyond its current scope
- **THEN** the service enforces the current restriction without leaking the excluded metadata or interpreting lost visibility as deletion.

### Requirement: Authorized groups and client selection

The service SHALL signal when client selection truncates a returned Token-authorized atomic group. This indication SHALL be independent of pagination and SHALL reveal no additional information about unauthorized members. A client SHALL defer a truncated group without blocking independent groups.

#### Scenario: Permission hides the second member

- **WHEN** a Token permits only A in group A/B and the client selects A
- **THEN** the service returns the complete authorized view of A without a client truncation flag or additional B metadata.

#### Scenario: Local exclusion hides the second member

- **WHEN** a Token permits A and B but client filters select only A
- **THEN** the service marks the result as truncated by selection and the client defers the group even if a local B already exists.

### Requirement: Minimum trust evidence for every reader

All valid Namespace readers SHALL have access to the public evidence needed for independent verification regardless of ordinary selectors. Evidence SHALL include necessary Genesis, public key succession, Admin grants and withdrawals, recovery, Epoch and Checkpoint continuity proofs. It SHALL omit hidden resource details, unrelated management data and secrets. Clients SHALL retain local verification and confirmation requirements.

#### Scenario: Empty visible set after rotation

- **WHEN** a late device with a valid Read Token matches no ordinary resources after an Owner rotation and Admin withdrawal
- **THEN** it can obtain the minimum evidence to verify succession and withdrawal without receiving hidden resource names, payloads, counts or management notes.

#### Scenario: Evidence access revoked during paging

- **WHEN** a reader loses access between requests for verification evidence
- **THEN** the service refuses further reads and the client retains its last verified baseline without inferring trust from incomplete history.

### Requirement: Independent permanent key revocation directory

The service SHALL retain a separate permanent key revocation directory per Namespace and grant every valid Namespace reader access regardless of ordinary filters. Entries SHALL contain only fingerprint, type, scope, version and necessary verification evidence. Ordinary grant removal SHALL remain scoped to its grant. Directory access SHALL NOT permit additional writes or change local trust.

#### Scenario: Labels no longer match

- **WHEN** a valid read Token loses visibility of a previously trusted device after relabeling
- **THEN** its holder can still fetch permanent key revocations without receiving device names, labels, addresses or other extra metadata.

#### Scenario: Token revoked

- **WHEN** a caller loses Namespace read authority
- **THEN** it cannot retrieve further entries even through a previously issued directory cursor.

### Requirement: Single-use device invitations

Only a Namespace Admin Token SHALL authorize creation of a short-lived invitation. It SHALL bind the destination Namespace, resulting Token permissions, expiry policy and device note. The service SHALL support cancellation before redemption and atomically exchange each valid invitation for one device Token subject to its delegation chain. It SHALL exclude reusable bearer credentials from invitation artifacts, logs and exports.

#### Scenario: Web invitation lacks a trusted baseline

- **WHEN** the server Web interface creates an invitation without an independently trusted checkpoint
- **THEN** it marks the baseline unverified and conveys no automatic trust or traffic approval.

#### Scenario: Concurrent redemption

- **WHEN** two clients redeem the same invitation concurrently
- **THEN** only one succeeds and exactly one device Token is created.

#### Scenario: Invalid invitation

- **WHEN** an expired, cancelled or consumed invitation is presented
- **THEN** no additional credential is issued.

#### Scenario: Root credentials alone

- **WHEN** an instance operator attempts to create an invitation with only the Root Token
- **THEN** the service requires a Namespace Admin Token.

### Requirement: Invitation authority at redemption

Every redemption SHALL recheck the original issuer's current validity, delegation chain, Admin authority, requested permissions and resulting Token expiry atomically with consumption. The invitation and current authority SHALL both limit the resulting grant. Redemption SHALL preserve applicable issuer dependencies. The invitation expiry SHALL remain distinct from the device Token deadline.

#### Scenario: Full-scope issuer expires before redemption

- **WHEN** an unused invitation still has time remaining but its issuer has expired, been reset or been revoked
- **THEN** redemption fails without creating a Token even though independent Tokens already issued by that administrator remain valid.

#### Scenario: Scope or deadline changed

- **WHEN** an invitation requests a grant that now exceeds the issuer's effective permissions or deadline
- **THEN** redemption fails without issuing the broader or longer-lived credential.

### Requirement: Portable envelope storage

The service SHALL enforce envelope, digest, quota and concurrency checks independently of resource semantics. It SHALL store supported envelopes containing unknown resource kinds. It SHALL retain pending unsigned proposals alongside signed publications and allow independent review across devices. It SHALL leave configuration validation, signature trust, merging and device enrollment decisions to clients.

#### Scenario: Candidate from a newer client

- **WHEN** an authorized client submits a well-formed unsigned candidate of a kind unknown to the server
- **THEN** the candidate is available for review and the previous signed publication remains accessible.

#### Scenario: Lost durable binding

- **WHEN** an existing deployment cannot open its store or finds an incompatible schema
- **THEN** publication fails without silently substituting an empty store.

### Requirement: Linear Namespace publication

The server SHALL allocate a strictly increasing, never reused Revision within each Namespace Epoch only on successful formal publication after atomically comparing the expected Epoch and head. Commit IDs SHALL remain independent of formal version allocation. The service SHALL reject stale publication, server-side merges, forced replacement and history rewrites. A writer MAY explicitly publish an unsigned Commit in an unsigned Namespace.

#### Scenario: Draft approval competes with a newer publication

- **WHEN** two proposals reference the same formal Revision and one is published first
- **THEN** only that publication advances the head and the other requires local reconciliation before a new publication attempt.

#### Scenario: Review activity and duplicate requests

- **WHEN** a client submits or rejects a draft, queries a candidate Revision or retries an accepted publication with identical identity and content
- **THEN** none of those actions allocates another formal Revision and the authorized retry returns its original receipt.

#### Scenario: Unsigned Namespace

- **WHEN** a writer explicitly publishes a current unsigned proposal to an unsigned Namespace
- **THEN** the new formal Revision conveys no automatic trust and readers require manual acceptance.

### Requirement: Atomic signing initialization

The server SHALL require full-scope Namespace Admin access, a first Owner-signed initialization Commit and a separately Owner-signed Genesis Checkpoint without a parent Checkpoint. It SHALL check structural bindings to the Namespace, Epoch, expected unsigned head and candidate Revision. It SHALL commit the mode, authority metadata, Revision, Commit, Genesis Checkpoint and receipt atomically. Only clients SHALL decide signature trust.

#### Scenario: Initialize an existing unsigned Namespace

- **WHEN** the first Owner and a full-scope administrator initialize signing against the current unsigned head
- **THEN** the service preserves history, pending proposals, grants and permanent denials, without conferring trust on existing content or approving it for any device.

#### Scenario: Authorization or evidence missing

- **WHEN** a caller presents only a full-scope Admin Token, only Owner signatures, or Owner signatures with a restricted Admin Token
- **THEN** the server refuses initialization without changing mode or consuming a Revision.

#### Scenario: Concurrent unsigned publication

- **WHEN** an unsigned publication advances the expected head before signing initialization commits
- **THEN** initialization fails atomically and requires fresh review against the new head, while an unsigned formal write racing after a successful transition fails the mode check.

### Requirement: Irreversible signed mode

The service SHALL prohibit in-place downgrade of a signed Namespace, including by Root or full-scope Admin operations. It SHALL continue to permit unsigned proposals for review. Neither reset nor recovery SHALL remove signed publication requirements.

#### Scenario: Pre-initialization archive

- **WHEN** an operator attempts to restore an earlier unsigned archive over a signed Namespace
- **THEN** the service rejects the downgrade and leaves signed mode unchanged.

### Requirement: Atomic signed publication

The server SHALL offer candidate Revisions without reservation. A signed Namespace SHALL require distinct Commit and Checkpoint signatures for formal publication. The server SHALL check structure, digests, scope, candidate, bases and stored tip, then persist the Revision, matching Checkpoint and receipt in one transaction. It SHALL reject standalone normal Checkpoint writes. Clients SHALL decide signature trust.

#### Scenario: Signing interrupted

- **WHEN** the client reads a candidate but stops before submitting both signatures
- **THEN** neither head advances and the candidate remains unallocated even if the draft is already stored.

#### Scenario: Two writers prepare the same candidate

- **WHEN** the server accepts one complete publication before another based on the same head arrives
- **THEN** the second fails the precondition without consuming another Revision or appending a Checkpoint.

#### Scenario: Interrupted transaction

- **WHEN** persistence fails between writing resource data and storing the matching Checkpoint
- **THEN** neither record becomes visible and allocation, usage and the success receipt roll back together.

### Requirement: Receipt lookup without retransmission

The server SHALL support authorized read-only receipt lookup by Namespace, Epoch and operation identity without a resource body. The client SHALL restrict uncertain delivery to receipt checks while outbound data is paused or explicitly unlinked. An unavailable receipt SHALL NOT establish that delivery failed.

#### Scenario: Uncertain result while transfer is blocked

- **WHEN** a client with current read authority checks an uncertain delivery after unlinking or during migration
- **THEN** it can query the original receipt by identifier without uploading resource data or triggering another write.

### Requirement: Recovery Epoch

Servers SHALL preserve the Epoch during normal migration. Only disaster recovery with unprovable complete history MAY create a new unique Epoch for the same Namespace UUID. Recovery SHALL advance above known formal Revisions and preserve all verified permanent revocations. Every device SHALL explicitly confirm an Epoch change before resuming that source. A full-scope Namespace Admin Token SHALL be required to initiate recovery.

#### Scenario: Archive from before an unknown last publication

- **WHEN** surviving evidence cannot establish the previous final Revision
- **THEN** recovery uses a fresh Epoch and an old-Epoch request cannot publish even if a numeric Revision matches.

#### Scenario: Unsigned recovery

- **WHEN** a full-scope Namespace Admin Token initiates recovery of an unsigned Namespace
- **THEN** no signing key is installed, and each device keeps its locally confirmed denials and valid state with synchronization paused pending its own confirmation.

### Requirement: Conditional storage recovery

Signed repair SHALL compare the observed storage tip and reference the last trusted parent separately. The server SHALL append the recovery publication, matching Checkpoint and audit evidence atomically without erasing prior history or reusing a Revision. Storage acceptance SHALL NOT decide signature trust.

#### Scenario: Invalid candidate occupies the tip

- **WHEN** a full-scope Namespace Admin submits a recovery record with the required signatures referencing an earlier trusted parent and the unchanged current storage tip
- **THEN** the service appends the recovery record and audit entry atomically without discarding the intervening history.

#### Scenario: Concurrent recovery

- **WHEN** the storage tip changes before recovery commits
- **THEN** publication fails the precondition without partial changes and requires the writer to fetch the new state.

### Requirement: Protected revision retention

The Sync Server SHALL support instance retention defaults, Namespace overrides and storage quotas, explicit revision pins and category-specific cleanup. It SHALL preserve current and still-needed signed versions, pending proposals until resolved or explicitly cleared, pinned revisions, compact deletion evidence, permanent revocations and the evidence needed to verify trust continuity. Quotas SHALL NOT override these protections.

#### Scenario: Quota exhausted by protected records

- **WHEN** an ordinary transaction would exceed its Namespace quota after allowed cleanup
- **THEN** the service reports the quota error without partial publication or pruning protected records.

#### Scenario: Pin survives age limit

- **WHEN** a pinned version reaches the ordinary history limit
- **THEN** it remains available with the material required to verify it until unpinned.

#### Scenario: Missing merge base

- **WHEN** retention has removed a requested ordinary historical revision
- **THEN** the service indicates unavailability without representing the resource as deleted.

### Requirement: Reserved emergency capacity

The service SHALL reserve bounded capacity for permanent key revocations and trust recovery including required evidence, checkpoint and audit writes. Ordinary writes SHALL NOT consume this reserve. On failure to persist an emergency transaction the service SHALL alert the operator, reject the entire transaction and never acknowledge publication.

#### Scenario: Ordinary quota full

- **WHEN** ordinary data cannot grow but an authorized revocation with its evidence fits the reserve
- **THEN** the service can commit it without evicting protected history.

#### Scenario: Emergency reserve exhausted

- **WHEN** even the reserved space cannot hold a recovery transaction
- **THEN** the service reports an unpublished recovery and preserves the preceding storage tip and existing revocations.

### Requirement: Complete migration archives

Backup and migration SHALL use complete retained Namespace archives only. The service SHALL require full-scope Namespace Admin access for export and import and exclude private keys, API access secrets, invitation material and local settings. Export and import clients SHALL warn about sensitive content and require explicit confirmation before export and before transfer to the import target. Archive confirmation SHALL NOT grant future upload consent.

#### Scenario: Historical secret and cancelled transfer

- **WHEN** an archive includes a removed subscription in retained history and an operator declines the import warning
- **THEN** no archive data reaches the target, including staging storage.

#### Scenario: Restricted export

- **WHEN** a scoped reader requests migration of only the visible resources
- **THEN** the service refuses selective migration and any permitted resource export remains ineligible for backup import.

### Requirement: Lightweight administration interface

Both deployment targets SHALL provide the same Web interface for Token-authenticated Namespace, quota, invitation, storage, version, diff and backup management. The interface SHALL display only permitted actions and the service SHALL enforce access independently. Configuration editing, local trust, device approval and signing SHALL remain with clients.

#### Scenario: Direct API request from a read-only session

- **WHEN** a Read Token holder bypasses the interface to submit a management mutation
- **THEN** the service denies the request and preserves the existing state.

#### Scenario: Administrator reviews a proposed change

- **WHEN** a Namespace administrator inspects an allowed diff on the server
- **THEN** the interface can display it without requesting private keys, invoking an SSH Agent or approving the change.

### Requirement: Frozen Namespace after unrecoverable Genesis

A full-scope Namespace Admin SHALL be able to freeze an unrecoverable Namespace without removing signed mode. Freeze SHALL serialize with ordinary writes, persist across restart and preserve history and audit. The service SHALL reject mutation of frozen history, further initialization and in-place trust reset. Authorized read-only inspection, receipt lookup and protected export SHALL remain possible.

#### Scenario: Publication races a freeze

- **WHEN** the freeze commits before a queued write reaches its durable commit boundary
- **THEN** the write is rejected without allocating a Revision and the frozen history remains available to authorized reviewers after restart.

### Requirement: Conditional Namespace retirement

The service SHALL require instance Root authority, the current inventory ETag and a request ID for deletion. A successful deletion SHALL immediately deny all access to that UUID, preserve a redacted replay record and prevent reuse on that instance. Frozen history SHALL remain protected.

#### Scenario: Deletion races a publication

- **WHEN** a publication commits after the reviewed inventory snapshot
- **THEN** deletion returns 412 and leaves the Namespace intact.

#### Scenario: Uncertain deletion result

- **WHEN** Root retries the accepted deletion with identical parameters after restart
- **THEN** the service returns 204 without repeating cleanup or disclosing deleted data.

#### Scenario: Frozen history

- **WHEN** Root requests deletion of a frozen Namespace
- **THEN** the service returns 409 and preserves protected inspection and export.

#### Scenario: Previously issued credentials

- **WHEN** a reader, invitation holder or staged importer tries to continue after deletion
- **THEN** the service denies access without changing another Namespace.

### Requirement: Conditional host handoff

A full-scope Namespace Admin SHALL be able to seal the old writer against a reviewed inventory and conditionally activate a staged destination. A durable handoff identity SHALL bind the Namespace, Epoch, source and target origins, final head and complete archive digest. Handoff SHALL preserve inspection, evidence and receipt lookup.

#### Scenario: Old writer restarts

- **WHEN** a sealed writer restarts before activation
- **THEN** it rejects new mutations and still supplies authorized comparison evidence.

#### Scenario: Inventory changes before sealing

- **WHEN** a pending proposal changes without advancing the formal head
- **THEN** the stale seal fails and the destination remains inactive.

#### Scenario: Lost activation response

- **WHEN** an authorized operator retries the same committed handoff
- **THEN** the destination returns its durable outcome without allocating a Revision or reopening the source.

### Requirement: Isolated Epoch staging

Only a currently authorized full-scope Namespace Admin SHALL stage or finalize a continuation. The service SHALL account for temporary storage, support expiry and cancellation, and atomically publish exactly one complete verified generation against unchanged source state.

#### Scenario: Interrupted upload

- **WHEN** the sender retries a previously stored segment
- **THEN** identical bytes succeed idempotently and changed bytes conflict.

#### Scenario: Incomplete inventory

- **WHEN** a resource or tombstone is missing or repeated across segments
- **THEN** activation fails without advancing the Epoch, Revision or Checkpoint.

#### Scenario: Expired or unauthorized staging

- **WHEN** the staging deadline passes or the issuer loses access
- **THEN** further writes are refused and cleanup cannot remove active history.

## Detailed contract

### Storage and archive format

The [v1 API](../../../sync/openapi.yaml) defines the role and condition for
each operation. Validate the storage schema before serving requests. Grant
issuance returns the bearer secret once. An uncertain response requires
checking issuance and revoking lost credentials before replacement.

Archive bytes are UTF-8 NDJSON. Each line is one JCS object with `section` and
`record`, terminated by LF. The [field registry](#archive-records) is closed.
Order by the listed keys within each section. Preserve serialized evidence
strings. Chunk the byte stream at 1,048,576 bytes, allowing a shorter last
chunk and splitting even within a UTF-8 character. The manifest digest covers
the JCS object containing `namespaceId`, `epoch`, `complete: true` and ordered
`chunks` of raw SHA-256 hex digests. A downloaded backup pairs this manifest
(`archive`, including its digest) with indexed standard base64 `chunks`.

Explicit UUID provisioning reserves an empty isolated destination. Stage the
confirmed manifest under its new full Admin credential and retain the returned
ETag. Recheck authority, generation, quota and indexed digest on upload.
Activation requires If-Match and complete continuity through the declared head,
including receipts, audit, resource index and denial commitments. Apply all
records and the Revision floor or none. Retention stubs preserve predecessor
and access metadata only for superseded unsigned changes. They cannot replace
active content. A successful storage transaction confers no local trust.

### Archive records

| Section | Fields | Order |
| --- | --- | --- |
| `namespace` | `id,name,epoch,head` | `id` |
| `epoch_parts` | `epoch,part,descriptor,body` | `epoch,part` |
| `publications` | `epoch,revision,commit_id,body,receipt` | `revision` |
| `resources` | `epoch,id,revision,commit_id,change` | `epoch,id` |
| `proposals` | `epoch,id,body,digest,decision` | `epoch,id` |
| `receipts` | `epoch,actor,operation,request,fingerprint,result` | `epoch,actor,operation,request` |
| `genesis_repairs` | `epoch,revision,actor,request,observed,body` | `epoch,revision,actor,request` |
| `pins` | `epoch,revision` | `epoch,revision` |
| `policies` | `retention` | `—` |
| `retired` | `epoch,id` | `epoch,id` |
| `denials` | `epoch,revision,position,digest` | `position` |
| `audit` | `seq,actor,operation,target,recorded` | `seq` |

### Recovery storage

A full-scope Admin supplies the observed publication ETag and request identity
for an Epoch transition. Commit the new Epoch, publication, resource index,
receipt, quota usage and audit in one transaction. Retain earlier Epoch rows
under their original keys. Export publications in continuation order, which
is increasing Revision for this single stored lineage. Never compare independent
branches from different Epochs by number. Recheck the current grant on old
receipt lookup. `GET /api/v1/namespaces/{namespaceId}/epochs/{epochId}` returns
only the public statement, signature envelopes, candidate and Checkpoint.

### Retirement

`DELETE /api/v1/namespaces/{namespaceId}` requires the Root inventory entry's
`If-Match` and a UUID `Idempotency-Key`. Missing conditions return 428.
An accepted deletion returns 204 once access is fenced. A conflicting retry
returns 409. Retain only UUID, request ID, fingerprint, time and cleanup
progress after reclamation. Never release retired UUIDs for provisioning.

### Handoff version 1

The Namespace `/handoff` resource returns the publication ETag and phase. Conditional POST accepts `prepare`, `seal`, `cancel` or `release`. Bind each proof to the canonical plan using the JCS digest of the array containing its canonical string and the private random proof. Expose the source proof only after sealing and target proof only after cancellation. Activation consumes `X-Handoff-Seal` in the import transaction. A sealed source rejects ordinary writes including Root retirement.

### Staging lifecycle

Namespace `/epoch-staging` GET reports limits and up to 128 descriptors per
zero-based page. Conditional POST reserves a single target for 24 hours.
PUT to the indexed child stores one immutable segment under the reservation
ETag. DELETE cancels it. POST to `/activate` rechecks authority, generation,
expiry, manifest, complete predecessor coverage and quota. Only the final
transaction exposes prepared indexes. Include committed segments in archives
immediately before publications. Exclude uncommitted segments and resources.

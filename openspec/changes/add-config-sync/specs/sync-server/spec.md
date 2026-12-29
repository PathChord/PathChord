# Sync Server

## Purpose

Provide optional durable synchronization storage and scoped administration for independent Namespaces across interchangeable deployment targets.

## ADDED Requirements

### Requirement: Account-free Namespace administration

The Sync Server SHALL isolate multiple Namespaces by stable UUID independently of host address, display name and resource `metadata.namespace`. It SHALL require the instance Root Token for Namespace creation, deletion, instance limits and Namespace Admin Token reset. It SHALL support explicit default Namespace provisioning during initialization without requiring user accounts.

#### Scenario: Anonymous creation request

- **WHEN** a requester without instance authority tries to create a Namespace
- **THEN** the service refuses creation and issues no credential.

#### Scenario: Repeat initialization

- **WHEN** a provisioned default Namespace exists at restart
- **THEN** its identity, data and access credentials remain unchanged.

### Requirement: Independent device Tokens

The Sync Server SHALL support multiple named Tokens per Namespace with Read, Write or Admin authority, selectable expiry and individual revocation. Write SHALL include permitted reads and submissions. Admin SHALL additionally manage Tokens, invitations and Namespace policy within instance limits. Delegation SHALL stay within the issuer's authority. API credentials SHALL confer no signing or traffic authorization.

#### Scenario: One device loses access

- **WHEN** an administrator revokes one Token or it expires
- **THEN** subsequent requests including retries with that Token fail while other valid device Tokens remain usable.

#### Scenario: Distinct administration credentials

- **WHEN** a caller presents only an Owner SSH signature to mint a device Token
- **THEN** the service denies the operation without Namespace Admin API authority.

### Requirement: Resource-level access enforcement

Each Namespace Token SHALL default to the whole Namespace and MAY be restricted by resource type, name, resource `metadata.namespace` and label selector. For ordinary resources the service SHALL apply Token scope before client filters. It SHALL enforce visibility on individual reads, manifests, incremental results, history, differences, proofs and exports without adding hidden resource metadata. Writes SHALL check every applicable prior and resulting scope.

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

### Requirement: Independent permanent key revocation directory

The service SHALL retain a separate permanent key revocation directory per Namespace and grant every valid Namespace reader access regardless of ordinary filters. Entries SHALL contain only fingerprint, type, scope, version and necessary verification evidence. Ordinary grant removal SHALL remain scoped to its grant. Directory access SHALL NOT permit additional writes or change local trust.

#### Scenario: Labels no longer match

- **WHEN** a valid read Token loses visibility of a previously trusted device after relabeling
- **THEN** its holder can still fetch permanent key revocations without receiving device names, labels, addresses or other extra metadata.

#### Scenario: Token revoked

- **WHEN** a caller loses Namespace read authority
- **THEN** it cannot retrieve further entries even through a previously issued directory cursor.

### Requirement: Single-use device invitations

Only a Namespace Admin Token SHALL authorize creation of a short-lived invitation. It SHALL bind the destination Namespace, resulting Token permissions, expiry policy and device note. The service SHALL support cancellation before redemption and atomically exchange each valid invitation for one independent device Token. It SHALL exclude reusable bearer credentials from invitation artifacts, logs and exports.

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

Servers SHALL preserve the Epoch during normal migration. Only disaster recovery with unprovable complete history MAY create a new unique Epoch for the same Namespace UUID. Recovery SHALL advance above known formal Revisions and preserve all verified permanent revocations. Every device SHALL explicitly confirm an Epoch change before resuming that source. A Namespace Admin Token SHALL be required to initiate unsigned recovery.

#### Scenario: Archive from before an unknown last publication

- **WHEN** surviving evidence cannot establish the previous final Revision
- **THEN** recovery uses a fresh Epoch and an old-Epoch request cannot publish even if a numeric Revision matches.

#### Scenario: Unsigned recovery

- **WHEN** a Namespace Admin Token initiates recovery of an unsigned Namespace
- **THEN** no signing key is installed, and each device keeps its locally confirmed denials and valid state with synchronization paused pending its own confirmation.

### Requirement: Conditional storage recovery

Signed repair SHALL compare the observed storage tip and reference the last trusted parent separately. The server SHALL append the recovery publication, matching Checkpoint and audit evidence atomically without erasing prior history or reusing a Revision. Storage acceptance SHALL NOT decide signature trust.

#### Scenario: Invalid candidate occupies the tip

- **WHEN** an authorized writer submits a recovery record referencing an earlier trusted parent and the unchanged current storage tip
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

Backup and migration SHALL use complete retained Namespace archives only. The service SHALL require full access for backup and exclude private keys, API access secrets, invitation material and local settings. Export and import clients SHALL warn about sensitive content and require explicit confirmation before export and before transfer to the import target. Archive confirmation SHALL NOT grant future upload consent.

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

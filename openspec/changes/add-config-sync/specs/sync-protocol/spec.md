# Synchronization protocol

## Purpose

Exchange versioned resources across independently released clients and servers while preserving identity, restricted visibility and offline work.

## ADDED Requirements

### Requirement: Portable resource identity and signed representation

The HTTPS JSON REST API SHALL have its own version and OpenAPI definition. Clients SHALL use RFC 8785 JCS for signed JSON and digest input, preserve array order and exclude YAML presentation. The envelope SHALL distinguish the stable Namespace UUID, Epoch, resource UUID, configuration identity, revision, parents, operation, compatibility and content. A rename SHALL preserve the UUID and history without changing the local YAML schema. The server SHALL treat application content as opaque.

#### Scenario: Reformat without changing content

- **WHEN** two YAML sources differ only in comments, whitespace and mapping key order
- **THEN** their normalized resource payloads produce the same digest while swapping ordered routing rules produces a different digest.

#### Scenario: Move with dependent references

- **WHEN** an editor moves a resource to another configuration namespace within one sync Namespace and updates its dependants
- **THEN** the commit preserves the resource UUID and records the move and references together.

#### Scenario: Unknown resource kind

- **WHEN** a compatible envelope carries a kind unknown to an older client
- **THEN** storage and authorized retrieval remain possible and the older client reports unsupported content without activating, rewriting or deleting it.

### Requirement: Conditional atomic commits

A client SHALL identify each offline commit independently of server revisions. The server SHALL enforce conditional writes, authorize every member before committing a batch, publish all members or none and make retries of an identical accepted operation idempotent. Clients SHALL preserve concurrent pending proposals separately from signed publications. A changed parent SHALL require reconciliation and, for signed publication, a fresh Checkpoint signature.

#### Scenario: Failed member

- **WHEN** one mutation in a batch conflicts with its expected base or exceeds the caller's scope
- **THEN** no member, deletion or checkpoint in the batch becomes visible.

#### Scenario: Lost response after durable acceptance

- **WHEN** the authorized sender repeats the same commit identifier and content after losing the response
- **THEN** it obtains the original result without duplicate revisions and reuse with different content fails.

#### Scenario: Concurrent review

- **WHEN** two devices upload unsigned alternatives to a signed version
- **THEN** both proposals remain reviewable without replacing the signed version and an authorized reviewer on a third device can accept, reject or sign a candidate.

### Requirement: Restricted incremental synchronization

The API SHALL support conditional manifests, cursor-based deltas, bounded pages and recovery by full authorized comparison. It SHALL return authorized objects intact, including authored references and necessary proofs. It SHALL NOT add hidden object details, lists or statistics. Clients SHALL stage complete visible groups before activation and track fetch progress separately from local acceptance, activation and trusted checkpoints. Missing results SHALL NOT imply deletion.

#### Scenario: Partial transaction visibility

- **WHEN** a Token can read only two members of a three-resource commit
- **THEN** the client can verify the two authorized members independently and apply them together if compatible local dependencies suffice, otherwise only that group waits.

#### Scenario: Cursor lost or permissions changed

- **WHEN** a cursor expires or its visibility scope changes
- **THEN** the client reestablishes an authorized baseline without erasing previously applied resources or exposing newly forbidden history.

#### Scenario: Interrupted page sequence

- **WHEN** a connection drops before the visible group is complete
- **THEN** no partial group activates and a retry resumes from durable progress or repeats an idempotent fetch.

### Requirement: Compatible revisions and explicit deletion

Clients SHALL select the latest eligible compatible atomic group under role-specific SemVer and local review policy. Every member SHALL respect applied floors, tombstones and permanent revocations. Publishing restored content SHALL allocate a new forward Revision. Local manual use or unsigned proposals MAY precede a fresh signature, which SHALL be required for trusted republication. Ordinary deletion SHALL require an explicit tombstone.

#### Scenario: Restore under different trust policies

- **WHEN** a user restores a pinned historical resource
- **THEN** a manually reviewed copy can be used locally or submitted unsigned, but no original signature authorizes its new revision.

#### Scenario: Compatible predecessor

- **WHEN** the newest revision requires a newer runtime and an eligible compatible predecessor is at or above the applied floor with no intervening deletion
- **THEN** the client can select that predecessor and reevaluates after an upgrade.

#### Scenario: Pruned or deleted predecessor

- **WHEN** no eligible revision remains after history pruning, a tombstone or a version floor check
- **THEN** the client reports the cause, retains any still-valid local state and never resurrects deleted or revoked data.

### Requirement: Stable offline ancestry

Clients SHALL assign a resource UUID per destination at first local commit before signing. A signed base SHALL support a preceding local commit ID for the same Namespace and resource. Publication SHALL resolve previous receipts without rewriting signed references. Unresolved parents SHALL block dependent publication.

#### Scenario: Two signed edits before connectivity

- **WHEN** a client creates and edits one resource offline and then publishes both commits in order
- **THEN** the second references the first local commit and the server resolves its formal parent receipt without mutating either signature, provided no intervening change requires reconciliation.

#### Scenario: Cancelled predecessor

- **WHEN** a user cancels a queued parent with dependent signed edits
- **THEN** dependent edits wait for reconciliation and any change to their signed ancestry requires fresh signing for trusted publication.

### Requirement: Per-destination commit receipts

A multi-target push SHALL commit atomically per destination, report outcomes separately, preserve successful receipts and retry only unresolved destinations. An uncertain delivery SHALL be reconciled under the original identity. During migration review or after unlinking, only body-free receipt lookup SHALL be allowed for that delivery. Cancellation SHALL affect only unsent work.

#### Scenario: Mixed push result

- **WHEN** one target accepts a change, one refuses permission and one times out
- **THEN** the client reports partial success, leaves the accepted target intact and checks the uncertain receipt before retry without duplicating accepted revisions.

### Requirement: Complete visible groups

A commit MAY contain multiple independently applicable atomic groups. Clients SHALL verify completeness of each authorized group view before activation. They SHALL NOT mix revisions from different group versions to bypass compatibility or silently omit visible members. Existing suitable local dependencies MAY satisfy references outside the authorized view.

#### Scenario: One incompatible member

- **WHEN** A2 and B2 form one group, only B2 is incompatible, and A1 and B1 together remain eligible
- **THEN** the client keeps A1 and B1 together, excludes the mixed A2 and B1 pair and can independently apply another eligible group in the commit.

#### Scenario: No group clears all floors

- **WHEN** selecting a compatible predecessor would regress even one applied member
- **THEN** the client keeps the still-valid active group, reports the mismatch and reevaluates on upgrade.

### Requirement: Independent submission and publication identities

An immutable Commit ID SHALL identify offline work and pending proposals. Only successful formal publication SHALL receive a Namespace Revision. Local application of a proposal SHALL retain its origin and base as a working copy without advancing formal or trusted floors. A Checkpoint SHALL independently identify trusted state. An authorized writer MAY explicitly publish unsigned content in an unsigned Namespace, subject to manual acceptance by each recipient.

#### Scenario: Newer draft applied before earlier proposal approved

- **WHEN** A and B both target Revision 12, a client manually applies B and A is subsequently published as 13
- **THEN** B has consumed no Revision, the client considers 13 and reconciles the dirty working copy against it without discarding B.

#### Scenario: Proposal rejected without publication

- **WHEN** an uploaded proposal is signed then rejected before publication
- **THEN** its Commit ID and review history remain distinct from the unchanged formal Revision and trusted Checkpoint.

### Requirement: Linear publication and local reconciliation

Clients SHALL fetch and reconcile changes locally before pushing, validate the result and renew signatures for changed signed content or ancestry. The server SHALL atomically compare the Epoch and formal head before assigning a strictly greater Revision never reused within that Epoch. Normal operation SHALL prohibit force push, server-side merging, branches and history rewriting. Only disaster recovery MAY reconcile divergent formal histories.

#### Scenario: Concurrent publishers

- **WHEN** two publishers submit against Revision 100 and the first publishes 101
- **THEN** the second publication fails without changes until the client fetches 101, reconciles and validates locally, obtains any required signatures and conditionally publishes against the current head.

#### Scenario: Lost publication acknowledgement

- **WHEN** an authorized publisher repeats an identical successful publication after a later Revision has appeared
- **THEN** the original publication receipt is returned without advancing the head or confusing it with the proposal receipt.

#### Scenario: Unpublished predecessor no longer available

- **WHEN** a queued chain depends on a rejected or pruned remote proposal
- **THEN** dependent publication stops, the original work and audit history remain available and the client offers local reconstruction against the current formal state with manual review where the base is missing.

### Requirement: Epoch-scoped formal versions

A formal version SHALL consist of Namespace UUID, unique Epoch and Revision. Numeric comparison SHALL apply only within the same Namespace and Epoch. Receipts, bases, cursors and publication preconditions SHALL distinguish Epochs. Ordinary writes from a previous Epoch SHALL fail even when numbers coincide.

#### Scenario: A late device has a matching number

- **WHEN** the recovered Namespace publishes B/101 after recovery from A/100 and a device later presents A/101
- **THEN** the client preserves both identities and the late evidence for review without equating versions or replaying the old write.

### Requirement: Conditional signed publication

The candidate Revision SHALL reserve no number. A signed Namespace SHALL accept unsigned proposals but require a Commit signature and separate matching Checkpoint signature for formal publication. A single transaction SHALL publish the candidate Revision, Checkpoint and receipt or none. Failure SHALL consume no Revision. Standalone ordinary Checkpoint writes SHALL be rejected.

#### Scenario: Interruption between signature preparation and commit

- **WHEN** a client stops after preparing a candidate or a transaction fails before durable commit
- **THEN** neither head advances and that candidate number remains available if the base is unchanged.

#### Scenario: Concurrent candidate or interrupted response

- **WHEN** two writers prepare the same candidate and one commits but loses its response
- **THEN** the winner can retrieve its atomic receipt, the other must reconcile and sign a new Checkpoint, and no delayed standalone signature can change the result.

### Requirement: Genesis publication boundary

The initialization operation SHALL require an unsigned Namespace and bind the current UUID, Epoch, unsigned head or explicit empty head and non-reserved candidate Revision. It SHALL carry first Owner signatures on distinct initialization and Genesis statements. It SHALL compare the mode and head atomically with the one-way transition. An authorized identical retry SHALL return the original receipt.

#### Scenario: First publication in an empty Namespace

- **WHEN** the first Owner and a full-scope Namespace Admin initialize an empty Namespace
- **THEN** Genesis binds the explicit empty baseline without a parent Checkpoint and the new Revision and signed mode become visible together.

#### Scenario: Competing first Owners

- **WHEN** two distinct initialization requests target the same unsigned head
- **THEN** only one transition succeeds, the other cannot replace the Owner or consume a Revision and retrying the winner returns its existing receipt.

#### Scenario: Interruption during initialization

- **WHEN** a write fails before all initialization state and evidence are durable
- **THEN** the entire transaction rolls back, retaining the unsigned mode, original head and pending proposals.

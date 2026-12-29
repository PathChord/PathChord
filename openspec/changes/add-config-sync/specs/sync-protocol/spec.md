# Synchronization protocol

## Purpose

Exchange versioned resources across independently released clients and servers while preserving identity, restricted visibility and offline work.

## ADDED Requirements

### Requirement: Portable resource identity and signed representation

The HTTPS JSON REST API SHALL have its own version and OpenAPI definition. Clients SHALL use RFC 8785 JCS for signed JSON and digest input, preserve array order and exclude YAML presentation. The envelope SHALL distinguish the stable Namespace UUID, resource UUID, configuration identity, revision, parents, operation, compatibility and content. A rename SHALL preserve the UUID and history without changing the local YAML schema. The server SHALL treat application content as opaque.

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

A client SHALL identify each offline commit independently of server revisions. The server SHALL enforce conditional writes, authorize every member before committing a batch, publish all members or none and make retries of an identical accepted operation idempotent. Clients SHALL preserve concurrent pending proposals separately from signed publications. An intervening trusted parent SHALL require reconciliation and a new checkpoint signature.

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

The API SHALL support conditional manifests, cursor-based deltas, bounded pages and recovery by full authorized comparison. It SHALL disclose only permitted resources and independent proofs without exposing other resource names, labels, content or revision metadata. Clients SHALL stage complete visible groups before activation and track fetch progress separately from local acceptance, activation and trusted checkpoints. Missing results SHALL NOT imply deletion.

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

Clients SHALL select the latest compatible eligible revision under signed SemVer constraints and local review policy. They SHALL enforce local version floors, accepted tombstones and permanent fingerprint revocations before selection. Restoration SHALL create a fresh revision requiring fresh approval or signature. Ordinary deletion SHALL require an explicit tombstone.

#### Scenario: Compatible predecessor

- **WHEN** the newest revision requires a newer runtime and an eligible compatible predecessor is at or above the applied floor with no intervening deletion
- **THEN** the client can select that predecessor and reevaluates after an upgrade.

#### Scenario: Pruned or deleted predecessor

- **WHEN** no eligible revision remains after history pruning, a tombstone or a version floor check
- **THEN** the client reports the cause, retains any still-valid local state and never resurrects deleted or revoked data.

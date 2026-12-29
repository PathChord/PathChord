# Synchronized identities and authorization

## ADDED Requirements

### Requirement: Local enrollment from a shared directory

Roles SHALL support manual verification of public directory entries without sharing private keys. Automatic trust of signed Ingress keys and signed Egress keys SHALL be separate local options per source, both off by default. Each requires a valid administrator signature authorizing that operation. Membership, display name and Token access alone SHALL NOT authorize traffic. Normal peer ID, target, credential possession and per-Path TLS checks SHALL remain mandatory.

#### Scenario: Only one peer enables automatic acceptance

- **WHEN** a signed association reaches an opted-in Ingress and an Egress with manual review
- **THEN** only Ingress can accept automatically and Egress still requires explicit enrollment approval.

#### Scenario: Device selects an unsigned entry

- **WHEN** an operator verifies a displayed fingerprint and explicitly accepts its peer and target locally
- **THEN** the role records that association without authorizing unrelated peers or conferring approval on other devices.

### Requirement: Independent grant provenance

Roles SHALL share fingerprint identity while retaining independent local and per-source grants. For the same peer and target any effective grant SHALL satisfy enrollment unless global compromise or local forced disable blocks admission. Forced disable SHALL remain local until explicitly cleared. Egress SHALL reconcile against its observed authorization generation. Loss of effective authorization SHALL close affected Sessions and invalidate tickets.

#### Scenario: One source removes access

- **WHEN** a Namespace withdraws its grant while another source retains a valid grant
- **THEN** access continues and later explicit reauthorization by the first source remains possible.

#### Scenario: Synchronized approval follows a local block

- **WHEN** another source grants a locally disabled peer access
- **THEN** the peer remains disabled until an explicit local action clears the block.

### Requirement: Credential continuity and forced replacement

Normal synchronized rotation SHALL verify continuity from a valid predecessor and preserve existing bounded staging and promotion rules. Replacement without continuity SHALL require explicit local approval or both a trusted replacement signature and a distinct source-local opt-in, off by default. A matching name SHALL NOT overwrite a different fingerprint.

#### Scenario: Revoked predecessor signs a rotation

- **WHEN** a compromised predecessor purports to authorize its successor
- **THEN** the role rejects that continuity claim and requires a fresh key with explicit replacement or enrollment, allowing reuse of the name.

### Requirement: Permanent fingerprint revocation

Accepted compromise SHALL remove active trust for that fingerprint and permanently deny reuse in scope. Clients SHALL distinguish reversible grant removal from this permanent decision. Unsigned withdrawal SHALL require manual confirmation. Automatic signed withdrawal SHALL require local delegation for the affected source.

#### Scenario: Unsigned withdrawal request

- **WHEN** a peer receives an unsigned withdrawal for an active grant
- **THEN** it requires local confirmation before removal.

### Requirement: Local control of global revocation

Widening to all sources and local manual grants SHALL require explicit local approval or separate delegation of signed global revocation to that source, off by default. Permanent denials SHALL survive detach, restoration and newer approval attempts.

#### Scenario: Global request without global delegation

- **WHEN** a source compromise is accepted but its request to widen scope lacks local delegation
- **THEN** the role denies that fingerprint within the source and requests confirmation before affecting other grants.

#### Scenario: Offline peer catches up

- **WHEN** an offline role next obtains an applicable permanent revocation while ordinary configuration edits remain unresolved
- **THEN** it enforces the accepted denial independently of those edits and rejects later re-enrollment of that fingerprint in scope.

#### Scenario: Missing directory entry

- **WHEN** a record disappears, a Token loses access or the server becomes unreachable
- **THEN** the role preserves existing local grants without inferring withdrawal or imposing a connectivity lease.

### Requirement: Distinct local authorization operations

Existing grants SHALL migrate to `Local` without resetting state. `remove-source` SHALL remove only the selected provenance. Local `revoke` SHALL permanently deny that fingerprint across all local sources and retain terminal record semantics without automatic propagation. `delete` SHALL wait for cleanup and preserve permanent denials. Another key for the same logical ID SHALL require rotation or replacement, never an additional primary.

#### Scenario: Final grant removed without compromise

- **WHEN** an operator removes the only source for a fingerprint
- **THEN** the role stops admission and cleans up active connections, ignores replay of the removed grant and permits a subsequent explicit enrollment.

#### Scenario: Terminal local revocation

- **WHEN** a locally revoked fingerprint returns through another source after deletion and restart
- **THEN** it remains denied on that device and no other device receives an automatic withdrawal.

#### Scenario: Conflicting key for a legacy enrollment

- **WHEN** a source proposes a new primary for the same Ingress ID as a migrated local record
- **THEN** Egress preserves the local record and reports the conflict without expanding the allowed staging set.

### Requirement: Independent eligibility of configured Egress keys

Ingress SHALL retain synchronized Egress descriptors but evaluate `publicKey` and `nextPublicKey` independently under local identity policy. Losing effective authorization SHALL immediately stop affected connections. Generated YAML, localization, reload and restart SHALL NOT establish trust. User-authored local YAML SHALL retain its explicit enrollment semantics subject to local disable and permanent fingerprint denial.

#### Scenario: Retained descriptor after detach

- **WHEN** configuration survives detachment but the last grant for the primary is removed
- **THEN** its connections stop and it remains visible but ineligible after restart until explicitly authorized again.

#### Scenario: Secondary fingerprint in a signed configuration

- **WHEN** a signed configuration adds a second Egress key without an approved identity operation
- **THEN** the additional key remains ineligible while the independently authorized primary can continue operating.

#### Scenario: Local configuration follows revocation

- **WHEN** user-authored YAML names a locally revoked fingerprint
- **THEN** the local denial prevails.

### Requirement: Priority of compromise processing

Clients SHALL process the independent permanent revocation directory before ordinary configuration on authorized synchronization regardless of resource filters and working file conflicts. They SHALL verify and enforce applicable entries according to local policy. Ordinary withdrawals SHALL remain scoped to their grant relationships.

#### Scenario: Changed labels after enrollment

- **WHEN** an enrolled key no longer matches a device's resource selector but its Namespace remains readable
- **THEN** its permanent revocation remains available for local verification and enforcement without access to the excluded resource.

#### Scenario: Revocation history incomplete during enrollment

- **WHEN** the client cannot verify the applicable revocation history for a proposed automatic grant
- **THEN** it defers that automatic grant and retains independently valid existing grants and all known denials.

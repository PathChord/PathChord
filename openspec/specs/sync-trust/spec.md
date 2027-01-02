# Synchronization trust

**English** | [简体中文](spec.zh-CN.md)

## Purpose

Define how clients verify optional management signatures, administrator succession and trusted publication history across disconnected devices.

## Requirements

### Requirement: Local trust establishment

Clients SHALL permit indefinitely unsigned Namespaces and explicit local approval of unsigned data. Each device SHALL verify the initial Owner and optional Recovery Key fingerprints locally through independent confirmation. Server credentials, invitations and first contact SHALL NOT establish signing authority. Local acceptance SHALL NOT approve a change on another device.

#### Scenario: Existing unsigned source gains an Owner

- **WHEN** the server advertises a new Owner for a previously unsigned source
- **THEN** each client continues manual review until it independently confirms the fingerprint.

### Requirement: Initial signing authority

Only a full-scope Namespace Admin Token together with first Owner signatures on the initialization Commit and Genesis Checkpoint SHALL enable signing. Genesis SHALL bind the Namespace, Epoch, previous unsigned head or explicit empty state, candidate Revision and proposed trust roots without a parent Checkpoint. Each device SHALL independently verify the evidence and confirm the fingerprints. No in-place downgrade SHALL be permitted.

#### Scenario: Existing devices confirm independently

- **WHEN** one device confirms Genesis and another defers
- **THEN** the latter retains valid configuration, grants and denials and can manually review unsigned data without automatically trusting the proposed root.

#### Scenario: Downgrade through administration or restore

- **WHEN** an operator attempts to restore an unsigned image over a signed Namespace or disable signing using administrative credentials
- **THEN** the transition is rejected and signed history remains authoritative.

### Requirement: Progressive review of legacy resources

Genesis SHALL preserve previous configuration, grants, permanent denials, pending proposals and unsigned history. It SHALL confer no approval on those resources. Clients SHALL support later individual and batch approval by new signed publication without rewriting prior records.

#### Scenario: Partial endorsement after initialization

- **WHEN** Genesis follows Revision 100 and the Owner later signs only two of fifty resources
- **THEN** only the two reviewed resources gain signed approval subject to local checks, all other legacy entries remain unsigned and pending proposals stay available for review.

### Requirement: Initial evidence failure

Clients SHALL distinguish an uncommitted attempt, missing evidence, pending local confirmation and failed verification of a committed Genesis. They SHALL preserve valid local operation and suspend affected automatic decisions on failure. Without a trusted parent, ordinary Checkpoint repair SHALL NOT substitute another root. A single client report SHALL NOT trigger an automatic Namespace freeze.

#### Scenario: Confirmation deferred or evidence temporarily unavailable

- **WHEN** an invited device has not confirmed the fingerprints or cannot fetch a required link
- **THEN** it withholds automatic acceptance without declaring the original Genesis invalid, reinitializing the Namespace or freezing other devices.

#### Scenario: Committed Genesis has no valid first Owner signature

- **WHEN** a structurally accepted initialization fails authorization on either required statement and no trusted parent exists
- **THEN** the client preserves evidence and its valid local state, pauses affected synchronization and requires recovery of the original evidence without unsigned fallback.

### Requirement: Minimal public trust evidence

Every valid Namespace reader SHALL be able to retrieve the minimum public evidence needed to verify Genesis, authority changes, Checkpoint continuity and applicable permanent revocations regardless of ordinary selectors. Evidence SHALL exclude unrelated resource details, private material and administrative annotations. Clients SHALL verify continuity independently and defer affected automatic decisions on gaps.

#### Scenario: No ordinary resources after Owner rotation

- **WHEN** a late reader with no matching ordinary objects verifies the permanent revocation directory after Owner rotation
- **THEN** it can obtain the necessary initial and successor evidence without listing excluded objects and must still confirm the initial root locally.

### Requirement: Administrator succession and recovery

A signed Namespace SHALL have one Owner, zero or more Admins and at most one distinct Recovery Key. Owner authority SHALL permit ordinary management, Admin membership changes, Owner rotation and initial recovery delegation. Admin authority SHALL cover ordinary configuration and device decisions within scope. After Genesis each authority transition SHALL require proof from the preceding trusted authority.

#### Scenario: Owner rotates without recovery

- **WHEN** the current Owner signs an ordinary successor transition
- **THEN** the new Owner takes over without changing the recovery binding.

### Requirement: Independent recovery authority

A bound Recovery Key SHALL have final authority over its removal or replacement and MAY replace the Owner while preserving or clearing all Admins. Recovery authority alone SHALL NOT approve ordinary changes.

#### Scenario: Stolen Owner key attempts to remove recovery

- **WHEN** the Owner signs removal of a bound Recovery Key without its consent
- **THEN** clients reject the operation and retain the recovery binding.

#### Scenario: Recovery retains administrators

- **WHEN** verified recovery replaces the Owner and elects to retain Admins
- **THEN** the former Owner loses signing authority and existing Admins and device grants remain in place.

#### Scenario: Admin attempts elevation through a checkpoint

- **WHEN** a trusted Admin signs a checkpoint granting itself Owner authority without a valid succession proof
- **THEN** the client refuses the transition even though the checkpoint signature verifies.

### Requirement: Management signing and review

Clients SHALL use SSHSIG with distinct commit and checkpoint purposes. Signing clients SHALL support OpenSSH generation, import including encrypted keys, and compatible SSH Agent signing. They SHALL default to Ed25519, accept ECDSA P-256, P-384 and P-521 and RSA SHA-256 or SHA-512, enforce 2048-bit minimum imported and 3072-bit minimum generated RSA keys, and reject DSA and SHA-1 signatures.

#### Scenario: Undersized RSA import

- **WHEN** a user imports a 1024-bit RSA private key
- **THEN** the client rejects the key before signing.

### Requirement: Explicit approval for signing

Automatic signing SHALL default off per source and type and be limited to direct user edits of ordinary configuration. Identity and authority changes SHALL always require explicit signing approval.

#### Scenario: Remote change arrives at a signing client

- **WHEN** a pending change arrives from another device, an external API, a merge, file watcher or background refresh
- **THEN** automatic signing is ineligible even when enabled for an ordinary resource type.

#### Scenario: Agent declines review batch

- **WHEN** a selected agent refuses a batch signing request
- **THEN** the batch remains pending without fallback to another signer or release as approved.

### Requirement: Selective verification of signed batches

A signed commit SHALL bind its Namespace, Epoch, commit identity and Merkle root over canonical changes including resource identity, base, operation, compatibility and content. Clients SHALL verify a visible change independently using its inclusion proof and authorized signature without requiring hidden names or contents.

#### Scenario: Batch member substitution

- **WHEN** a server changes a signed member’s compatibility metadata
- **THEN** the client rejects its inclusion proof.

### Requirement: Independent signature evaluation

Each required statement SHALL independently require one valid authorized signature covering its operation. Extra failed signatures SHALL NOT veto a valid approval. Clients SHALL diagnose unknown and invalid signatures separately and SHALL NOT silently downgrade failed verification to unsigned data. Signature envelopes SHALL distinguish version, purpose, signer and algorithms and support multiple signatures and separate generation and historical verification policies.

#### Scenario: Restricted reader verifies a batch member

- **WHEN** a reader can access one member of a signed batch
- **THEN** it verifies that member against the signed root with sibling digests and rejects a substituted operation or payload.

#### Scenario: Extra invalid signature

- **WHEN** one signature covers the operation with sufficient authority and another fails
- **THEN** the failed signature produces a diagnostic without vetoing the valid approval.

#### Scenario: Invalid signature alone

- **WHEN** a batch presents only a failed signature
- **THEN** it cannot use the unsigned acceptance path.

#### Scenario: Valid approvals with invalid extras

- **WHEN** both Commit and Checkpoint have authorized valid signatures and either also carries invalid or unknown signatures
- **THEN** clients report the extras and continue normal processing.

#### Scenario: Only one statement is approved

- **WHEN** either the Commit or the Checkpoint lacks an authorized valid signature while the other passes
- **THEN** the client suspends affected automatic acceptance and publication, preserves its last verified state and rejects unsigned fallback.

### Requirement: Linear trusted checkpoints

Clients SHALL persist the last verified checkpoint and validate continuity from the accepted invitation baseline or local history. Trusted Checkpoints SHALL bind Namespace, Epoch, candidate Revision, parent digest, resource commitments, authority state and revocation directory version and commitment. Signed publication SHALL compare the observed tip and commit both statements atomically. Except for Genesis, clients SHALL independently verify the trusted parent.

#### Scenario: History rollback after restart

- **WHEN** a device reopens the same Namespace with an older server checkpoint
- **THEN** it refuses to replace its persisted baseline.

### Requirement: Checkpoint enforcement

Clients SHALL verify operation authority separately from checkpoint publication and reject rollback. Invalid checkpoints and incompatible histories SHALL suspend affected automatic publication and application and report the anomaly. Unsigned sources SHALL retain version checks and manual review. Local service SHALL require neither periodic re-signing nor a server lease.

#### Scenario: Concurrent checkpoint publication

- **WHEN** another authorized signer advances the parent before publication
- **THEN** the competing publisher fetches the new tip, sends conflicts to review and signs a new checkpoint before retrying.

#### Scenario: Previously accepted branch disappears

- **WHEN** a restarted client receives a valid but conflicting signed branch
- **THEN** it preserves its trusted baseline, reports the fork and suspends automatic application.

### Requirement: Signing key compromise

Clients SHALL distinguish removal from compromise. Removal SHALL preserve already established grants and verifiable pre-removal history. Compromise SHALL permanently reject the key for new approval, retain applied configuration and grants flagged for review, block automatic application of outstanding affected changes and preserve permanent device revocations. Clients SHALL report affected records and support batch review, re-signing or withdrawal, including after Owner recovery.

#### Scenario: Backdated approval

- **WHEN** an approval from a removed signer has only an earlier timestamp and no trusted evidence of prior acceptance
- **THEN** the client refuses automatic historical acceptance.

#### Scenario: Compromised Owner replaced

- **WHEN** recovery follows Owner compromise
- **THEN** the client reports affected changes for review without undoing permanent revocations or automatically disabling all devices.

### Requirement: Invitation continuity

An inviting client with a verified checkpoint SHALL include its latest known baseline. Recipients SHALL distinguish missing or unverified evidence from an independently verified baseline. Redemption alone SHALL NOT establish trust.

#### Scenario: Older invitation after local progress

- **WHEN** an invitation includes a checkpoint predating the recipient's locally verified history
- **THEN** the client retains the later verified baseline and rejects any resulting regression.

### Requirement: Explicit recovery of checkpoint history

Signed recovery SHALL require full-scope Namespace administration and authorized signatures. It SHALL publish a fresh Revision and Checkpoint together, naming the last trusted parent while comparing the observed storage tip separately. The server SHALL preserve anomalous history and audit records. Clients SHALL verify the recovery independently before resuming. Valid forks SHALL require explicit disaster recovery without automatic preference by time or version.

#### Scenario: Invalid stored successor

- **WHEN** checkpoint 101 is trusted and stored Revision 102 fails signature validation
- **THEN** automatic publication and application pause for that history, existing trusted operation continues and the administrator can reference the anomaly while extending trusted 101 without trusting 102.

#### Scenario: Recovery races another write

- **WHEN** the storage tip changes before a reviewed recovery record is appended
- **THEN** the service refuses the stale append without deleting evidence and the administrator reviews the new tip before retry.

#### Scenario: Divergent signed histories

- **WHEN** a competing valid branch has a higher version than the locally accepted branch
- **THEN** the client requires an explicit branch decision, preserves local floors and permanent denials and resumes only after verifying continuity and authority.

### Requirement: Disaster recovery across accepted histories

Signed forks SHALL require explicit disaster recovery with full-scope Namespace Admin access and signing approvals. Operators SHALL reconcile locally, preserve evidence and all verified denials in scope and publish above known Revisions. The signed decision SHALL identify the chosen history and covered heads. Devices on other histories SHALL require coverage of their accepted head and local confirmation before resuming.

#### Scenario: Devices previously accepted different branches

- **WHEN** one device accepted 102-A and another accepted 102-B and the administrator selects A
- **THEN** the recovery continues above both histories, preserves verified denials from both, and the second device can resume only after verifying explicit coverage of B and confirming locally.

#### Scenario: Unknown divergent head discovered late

- **WHEN** a device holds a verified divergent head absent from the recovery decision
- **THEN** it preserves its baseline and pending changes and remains paused for further recovery even if the offered Revision is higher.

### Requirement: Unsigned disaster recovery

Only a full-scope Namespace Admin Token holder MAY initiate unsigned recovery without a signed Checkpoint. Each device SHALL independently review the recovery basis, previous versions, selected data and differences before resuming. Recovery SHALL preserve local permanent denials and SHALL NOT install an Owner or administrator keys, authorize peers automatically or downgrade a signed Namespace.

#### Scenario: Two devices manually accepted different histories

- **WHEN** one device confirms the unsigned recovery and another declines
- **THEN** the first resumes unsigned operation, the second retains its valid local state with that source paused and neither acquires a signing root.

#### Scenario: Unconfirmed withdrawal from another device

- **WHEN** an unsigned recovery includes a previously unknown revocation report
- **THEN** the recipient requests manual review while enforcing its own confirmed permanent denials and requiring explicit confirmation of any Epoch switch.

### Requirement: Whole-continuation approval

For signed segmented recovery, both Commit and Checkpoint approvals SHALL bind the complete ordered commitment and reviewed decision. Each device SHALL independently verify continuity, denial coverage and its explicit confirmation before resuming. Restricted proofs SHALL disclose only authorized leaves and necessary commitments.

#### Scenario: Substitution after review

- **WHEN** a segment is reordered or replaced after signing
- **THEN** verification fails even if the substituted segment has a valid individual digest.

#### Scenario: Restricted device

- **WHEN** a reader can see only one carried member
- **THEN** it can verify membership against the signed commitment without hidden resource names or payloads.

#### Scenario: Unsigned continuation

- **WHEN** a device receives an unsigned segmented recovery
- **THEN** it requires manual review and installs no signing authority.

## Detailed contract

### SSHSIG statement registry

Use SSHSIG hash `sha256` on the [canonical encoding](../sync-protocol/spec.md#detailed-contract).
The signature envelope carries version 1, format `sshsig`, purpose, key ID,
algorithm, hash and armored signature. Retain up to 32 envelopes per statement.
Validate historical authority at the verified transition independently of the
current generation policy. A timestamp alone cannot establish that order.

| SSHSIG namespace | Signed input |
| --- | --- |
| `pathchord-sync-commit-v1` | `version=1`, `hash=sha256`, `namespaceId`, `epoch`, `commitId`, `count`, `root` and exactly the applicable evidence field, if present |
| `pathchord-sync-checkpoint-v1` | Complete Checkpoint excluding only `signatures`. Its digest identifies the next trusted parent. |

### Epoch approval

The `decisionDigest` binds the local recovery plan, including the candidate,
original Genesis when present, selected and covered heads, denial set,
directory commitment and the digests of the reconciled state and differences.
A verifier must match the complete transition to its independently prepared
plan. Signed transitions require both SSHSIG purposes under the selected
predecessor authority, covering configuration and devices. Check the parent,
state, authority and revocation commitments before recording a decision.
Unsigned transitions require empty signatures and a null Checkpoint.
Every device must confirm the exact plan digest before switching. Preserve
the previous Epoch and all local denials if confirmation or verification fails.

### Segment commitments

Use SHA-256 on JCS arrays. Hash `["epoch-segment-v1", descriptor]` for
each leaf and `["epoch-pair-v1", left, right]` for lowercase hexadecimal
child digests, promoting odd nodes unchanged. Verify exact sibling counts at
both levels. The signed root is the digest of
`["epoch-continuation-v1", manifest, transition]`. Bind the same root to
the Checkpoint and include the manifest and total count in the Commit statement.

# Synchronization trust

## Purpose

Define how clients verify optional management signatures, administrator succession and trusted publication history across disconnected devices.

## ADDED Requirements

### Requirement: Local trust establishment

Clients SHALL permit indefinitely unsigned Namespaces and explicit local approval of unsigned data. Each device SHALL verify the initial Owner and optional Recovery Key fingerprints locally through independent confirmation. Server credentials, invitations and first contact SHALL NOT establish signing authority. Local acceptance SHALL NOT approve a change on another device.

#### Scenario: Existing unsigned source gains an Owner

- **WHEN** the server advertises a new Owner for a previously unsigned source
- **THEN** each client continues manual review until it independently confirms the fingerprint.

### Requirement: Administrator succession and recovery

A signed Namespace SHALL have one Owner, zero or more Admins and at most one distinct Recovery Key. Owner authority SHALL permit ordinary management, Admin membership changes, Owner rotation and initial recovery delegation. Admin authority SHALL cover ordinary configuration and device decisions within scope. Each authority transition SHALL require proof from the preceding trusted authority.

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

A signed commit SHALL bind its Namespace, commit identity and Merkle root over canonical changes including resource identity, base, operation, compatibility and content. Clients SHALL verify a visible change independently using its inclusion proof and authorized signature without requiring hidden names or contents.

#### Scenario: Batch member substitution

- **WHEN** a server changes a signed member’s compatibility metadata
- **THEN** the client rejects its inclusion proof.

### Requirement: Independent signature evaluation

One valid authorized signature per operation SHALL suffice. Clients SHALL diagnose unknown and invalid signatures separately and SHALL NOT silently downgrade failed verification to unsigned data. Signature envelopes SHALL distinguish version, purpose, signer and algorithms and support multiple signatures and separate generation and historical verification policies.

#### Scenario: Restricted reader verifies a batch member

- **WHEN** a reader can access one member of a signed batch
- **THEN** it verifies that member against the signed root with sibling digests and rejects a substituted operation or payload.

#### Scenario: Extra invalid signature

- **WHEN** one signature covers the operation with sufficient authority and another fails
- **THEN** the failed signature produces a diagnostic without vetoing the valid approval.

#### Scenario: Invalid signature alone

- **WHEN** a batch presents only a failed signature
- **THEN** it cannot use the unsigned acceptance path.

### Requirement: Linear trusted checkpoints

Clients SHALL persist the last verified checkpoint and validate continuity from the accepted invitation baseline or local history. Trusted checkpoints SHALL bind Namespace, version, parent digest, resource commitments, authority state and permanent revocations. Publication SHALL compare the expected parent atomically.

#### Scenario: History rollback after restart

- **WHEN** a device reopens the same Namespace with an older server checkpoint
- **THEN** it refuses to replace its persisted baseline.

### Requirement: Checkpoint enforcement

Clients SHALL verify operation authority separately from checkpoint publication and reject rollback. Incompatible signed histories SHALL suspend automatic application and report divergence. Unsigned sources SHALL retain version checks and manual review. Local service SHALL require neither periodic re-signing nor a server lease.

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

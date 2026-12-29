# Sync deployment and recovery

## ADDED Requirements

### Requirement: Optional synchronization and independent delivery

PathChord SHALL support standalone roles with no Sync Server dependency, discovery or mandatory lease. The separately versioned TypeScript and Hono service `pathchord-sync` SHALL ship shared API behavior and Web assets on Node.js with SQLite in Docker and on Cloudflare Workers with D1. Rust daemon builds SHALL remain independent of server build tooling. Releases SHALL provide GHCR images for linux/amd64 and linux/arm64, a Workers package and one-click deployment entry, migrations and OpenAPI.

#### Scenario: No reachable Sync Server

- **WHEN** a device starts or restarts with its sources offline
- **THEN** independently valid local configuration and authorizations still permit forwarding, new Paths and Sessions without renewal or an online management check.

#### Scenario: Equivalent deployments

- **WHEN** identical authorized clients use either supported deployment
- **THEN** registration by invitation, incremental reads, conflict outcomes and recovery use the same protocol without deployment-specific client settings.

### Requirement: Per-source reachability and scheduling

Each source SHALL default to direct HTTPS and allow manual checks. Automatic sources SHALL default to five-minute polling with immediate startup and network recovery checks and jittered exponential retry. Clients SHALL support system and explicit HTTP or SOCKS5 proxies and Ingress SHALL also support its active routing policy. Clients SHALL prevent loops, avoid silently falling back to direct access and keep connectivity settings local.

#### Scenario: Configured proxy unavailable

- **WHEN** a source needs an unavailable proxy or a route that recursively depends on the same sync request
- **THEN** the client reports that source unavailable, retries with backoff and sends no direct fallback request.

#### Scenario: Multiple sources after reconnection

- **WHEN** the network returns with two enabled automatic sources and an offline queue
- **THEN** each source checks its own current state before processing its queue and one failure does not block the other.

### Requirement: Single active binding and portable migration

Clients SHALL bind each stable Namespace UUID to one active server. Clients SHALL support platform-neutral export, import and reconstruction from multiple device copies. Migration SHALL preserve verifiable history, signatures, trust continuity and permanent revocations, require new Tokens and explicit local endpoint confirmation, and report incomplete or conflicting evidence. Automatic failover and implicit trust in restored state SHALL be prohibited.

#### Scenario: Divergent old server

- **WHEN** an old instance offers later independent changes after a manual cutover
- **THEN** the client handles them through recovery review without silently changing the active endpoint or accepting a fork.

#### Scenario: Partial device reconstruction

- **WHEN** recovered devices hold different subsets of the Namespace
- **THEN** absence never deletes a resource, unverifiable content waits for review and uncertain identity authority stays disabled.

### Requirement: Local recovery mode

Clients SHALL persist and back up trust decisions separately from ordinary synchronization data. On database corruption they SHALL preserve original files, suspend automatic synchronization and signing, retain independently verifiable configuration, deny uncertain grants and offer recovery of pending work. They SHALL NOT bootstrap trust or erase revocations automatically.

#### Scenario: Corruption at restart

- **WHEN** the workspace database is unreadable and some local configuration is independently valid
- **THEN** the role retains that configuration where its graph validates, reports recovery mode and refuses to infer missing trust from a remote snapshot.

### Requirement: Destination-specific migration consent

On verified migration clients SHALL retain Namespace trust history, authorizations, denials, resource mappings, local policies and pending work. They SHALL pause delivery and require local confirmation of the endpoint, network mode, sensitive upload permissions, automatic commit, push and signing. A fresh Token SHALL be required. Clients SHALL NOT silently reuse proxy credentials.

#### Scenario: Same Namespace on a different host

- **WHEN** the client confirms the same Namespace and trusted history on a new server
- **THEN** existing grants, local trust and filters remain effective but no outbound client content, including drafts and retries, reaches the target before destination review, independently of prior archive transfer consent.

#### Scenario: Sensitive uploads declined after migration

- **WHEN** the user resumes ordinary delivery but declines subscription sharing or automatic signing
- **THEN** queued work is checked against current access and consent before sending, disallowed content stays pending and no declined automation runs.

#### Scenario: Unrelated target still reachable

- **WHEN** a pending multi-target change includes a migrating Namespace
- **THEN** only that destination pauses, acknowledged deliveries remain acknowledged and other destinations retain their own settings.

### Requirement: Complete transfer and independent device approval

Normal migration SHALL preserve the complete retained Namespace, Epoch and highest allocated Revision. The operator SHALL confirm sensitive-data warnings before backup export and again before any transfer to the import target. Clients SHALL treat subsequent device publishing consent independently. Filtered exports SHALL NOT qualify for migration. Reconstruction of incomplete evidence SHALL be isolated from ordinary archive import.

#### Scenario: Archive includes a former credential

- **WHEN** a current configuration contains no credentials but a retained historical or pending change contains one
- **THEN** the operator still receives both warnings and declining import prevents any archive transfer to the target.

#### Scenario: Publication after migration

- **WHEN** a full archive has been accepted and local delivery is still paused
- **THEN** the server preserves the existing Revision floor and the device does not send queued changes until destination review and reconciliation complete.

### Requirement: Original Genesis restoration

Only the identical original signed initialization Commit and Genesis Checkpoint from a trusted retained copy SHALL be eligible to repair damaged Genesis storage. Clients SHALL verify both initial Owner approvals and the original publication identity independently. Repair SHALL preserve evidence, audit, authority, Epoch, Revision and later history. A newly signed substitute SHALL NOT be accepted.

#### Scenario: Verified original recovered

- **WHEN** an independent backup supplies the exact original signed statements and publication references
- **THEN** storage repair consumes no Revision and clients verify continuity and local root confirmation before resuming.

#### Scenario: Same Owner submits a replacement

- **WHEN** a full-scope Admin offers a regenerated Genesis signed by the original Owner
- **THEN** the replacement is refused even if its keys and proposed settings match.

### Requirement: Recovery without an original trust root

When an identical valid Genesis cannot be recovered after review, the old Namespace SHALL be frozen. Recovery SHALL use a new Namespace UUID, fresh initialization, independent device confirmation and renewed review of salvaged data. Clients SHALL retain valid local configuration, permanent denials and explicit unlink decisions. No Token, Epoch switch or restoration SHALL reset the original root.

#### Scenario: Reconstruct under a fresh identity

- **WHEN** the original signed initialization cannot be verified from any trusted copy
- **THEN** the previous history stays frozen, the new Namespace receives no inherited trust or queued uploads, and recovered resources remain subject to review and local exclusions.

### Requirement: Recovery Epoch confirmation

Only incomplete-history recovery MAY replace an existing Epoch. Signed recovery SHALL require a verifiable original root. Every device SHALL explicitly confirm a change before resuming the source. Clients SHALL preserve the Namespace UUID, trust decisions, grants, permanent denials, resource mappings, unlink markers and pending work. Old-Epoch writes SHALL NOT transfer automatically.

#### Scenario: Complete migration

- **WHEN** an operator moves the quiesced Namespace to another host with a verified complete history
- **THEN** its Epoch stays unchanged and the next successful publication continues above the preserved head.

#### Scenario: Missing final history

- **WHEN** a recovery device has the selected history but cannot establish the old final Revision
- **THEN** it requires explicit local approval of the new Epoch even with valid recovery signatures, preserving current valid operation while paused.

### Requirement: Epoch-aware reconstruction

Reconstruction SHALL distinguish formal publications by Namespace UUID, Epoch and Revision, and resource occurrences by that version plus Resource UUID. Digest equality MAY permit payload reuse but SHALL NOT coalesce distinct history, parentage, receipts, signatures or Checkpoints. Conflicting evidence under the same identity SHALL remain available for review.

#### Scenario: Same content in different Epochs

- **WHEN** two devices supply the same Resource UUID and digest at A/101 and B/101 for one Namespace
- **THEN** both history entries retain their separate parents, receipts and verification evidence.

#### Scenario: Competing evidence under one version

- **WHEN** two copies identify the same Namespace, Epoch, Revision and Resource UUID with different payloads or conflicting ancestry
- **THEN** reconstruction retains both for review without choosing by arrival order.

## MODIFIED Requirements

### Requirement: Declarative resource editing

Resource edit commands SHALL resolve ownership and validate the complete graph before writing. Local file-backed managed edits SHALL update the managed YAML file. Sync-owned edits SHALL use the synchronization workspace without implicit signing or publication. Local database edits SHALL use the owning local transaction without adoption. No edit SHALL directly mutate runtime state.

#### Scenario: Create a managed resource

- **WHEN** an operator runs `config create` for a valid resource against a
  directory source
- **THEN** the client validates the complete candidate, atomically updates
  `managed.yaml`, and reports the file change and restart or reload requirement.

#### Scenario: Patch or delete a resource

- **WHEN** an operator runs `config patch` or `config delete` for a resource managed in
  the local YAML file
- **THEN** the client applies the identity-based change to `managed.yaml`,
  rejects unresolved references or duplicates, and leaves all files unchanged
  when validation fails.

#### Scenario: Edit a sync-owned resource

- **WHEN** an operator patches a sync-owned resource or explicitly confirms its deletion
- **THEN** the client stages an uncommitted change in its owning workspace, reports activation separately and does not create a duplicate entry in `managed.yaml`.

#### Scenario: Single-file source is read-only for resource editing

- **WHEN** an operator requests an edit to a declaration in the selected
  single configuration file
- **THEN** the client refuses the edit and instructs the operator to migrate to
  a directory source first.

#### Scenario: Database resource beside a single user file

- **WHEN** a sync-owned resource is held in managed storage alongside a single selected user file
- **THEN** validated workspace edits remain available without changing that file or creating a managed YAML duplicate.

#### Scenario: Editing after localization

- **WHEN** an operator patches or confirms deletion of a localized database resource
- **THEN** the local transaction preserves unlink decisions and updates any materialized copy consistently without writing a selected single user file, requiring adoption or queuing synchronization.

### Requirement: User-resource adoption

The client SHALL support explicit adoption of user-authored resources into the
managed YAML file while preserving unrelated source content. It SHALL reject direct adoption of sync-owned entries until explicit `sync localize` transfers ownership.

#### Scenario: File contains a sync-owned resource

- **WHEN** a single or bulk adoption includes a sync-owned declaration
- **THEN** the entire adoption stops before changing files and identifies the resource requiring localization.

#### Scenario: User-owned declaration with sync associations

- **WHEN** an otherwise eligible user file also carries content shared with a remote source
- **THEN** adoption follows the normal local file procedure, preserves the associations and emits no second declaration.

#### Scenario: Adopt one resource

- **WHEN** an operator runs `config adopt <kind>/<name>` for an eligible local declaration
- **THEN** the client previews the managed addition and source removal, requires
  a second confirmation, then commits both sides only after full validation.

#### Scenario: Adopt all resources from one file

- **WHEN** an operator runs `config adopt --all-from <file>` on eligible local declarations
- **THEN** the client previews every selected resource and requires explicit
  confirmation before moving them into `managed.yaml`.

#### Scenario: Adoption preserves source organization

- **WHEN** selected resources are adopted from a user-authored file
- **THEN** only those resource documents are removed, while unrelated
  documents, comments, and an empty source file remain present.

#### Scenario: Adoption failure is atomic

- **WHEN** validation, permission, fingerprint, or replacement checks fail
- **THEN** neither the managed file nor source files are changed and the client
  reports the failed check.

#### Scenario: Interrupted adoption is recovered

- **WHEN** adoption is interrupted while replacing files
- **THEN** the next PathChord configuration load or edit recovers a complete
  pre-adoption or post-adoption bundle before consuming it.

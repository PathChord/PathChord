# Synchronized resource projection and activation

## ADDED Requirements

### Requirement: Role Web synchronization management

Both role service specifications SHALL accept the optional local boolean
`spec.web.manageSync`, defaulting to false. Enabling it SHALL require
`web.bind` and `web.tokenFile`. A change requires restart. The field SHALL
remain local and SHALL NOT appear in a synchronized resource projection.

#### Scenario: Existing bearer-authenticated gateway

- **WHEN** the option is omitted
- **THEN** the gateway allows redacted synchronization inspection only.

#### Scenario: Explicit management access

- **WHEN** an authenticated Web operator uses a gateway with management enabled
- **THEN** the role permits reviewed source, configuration, queue and peer operations with the corresponding local capabilities, while keeping private keys, Agent access and secret-bearing setup on trusted clients.

### Requirement: Portable field allowlist

Clients SHALL classify fields and feature-specific minimum versions together. Only selected portable declarative fields and explicitly permitted sensitive values MAY cross the synchronization boundary. Unknown fields SHALL default to denied in both directions. Local settings, secrets, runtime state and user preferences SHALL remain on their owner. Sync envelopes SHALL leave the authored YAML schema unchanged.

#### Scenario: Subscription with imported nodes

- **WHEN** Ingress publishes an explicitly permitted subscription and a separately authored manual node
- **THEN** it projects the subscription definition and manual node under the field policy, excluding the raw response, parsed nodes, caches, pins, runtime choices and observations.

#### Scenario: Incoming local settings

- **WHEN** a signed update includes listener settings, TUN or interface bindings, host paths, system DNS interception, forced disables, sync options or local trust policy
- **THEN** it cannot change those local fields or cause a partial invalid graph to run.

#### Scenario: Missing field classification

- **WHEN** a new schema field has no classification
- **THEN** coverage validation reports the omission and the field is ineligible for sync.

### Requirement: Whole subscription consent

Clients SHALL classify each Subscription as one sensitive resource, defaulting to `skip` without a `reference` alternative. Only explicit per-source consent SHALL permit synchronization of its complete portable definition and required authentication data. Existing URL validation, private storage, host-local fields and forbidden-secret exclusions SHALL remain in force.

#### Scenario: Subscription excluded despite reference mode

- **WHEN** credential references are enabled for other resources but Subscription sharing is off
- **THEN** no Subscription entry, name, URL, policy, placeholder or tombstone is published and dependent resources follow the configured dependency policy.

#### Scenario: Subscription accepted in directory mode

- **WHEN** an approved definition can be materialized under the current schema
- **THEN** Ingress uses the existing URL and private credential model without a new URL reference field and fetches its own subscription content.

### Requirement: Credential sharing and reuse boundaries

Sharing SHALL default off per source and credential type with a first-use risk warning. Device and administrator private keys, sync Tokens and local management credentials SHALL stay private. Other sensitive resources SHALL support default `reference` and optional `skip`. Use scopes and confirmations SHALL stay local. A host, port, protocol, authentication or TLS verification change SHALL require local reconfirmation before reuse even if signed.

#### Scenario: Reference without a local value

- **WHEN** a resource omits a sensitive value in reference mode
- **THEN** the client preserves a compatible local binding or marks the candidate incomplete and inactive pending local input without automatically uploading that input.

#### Scenario: Excluded credentials

- **WHEN** a denied credential occurs in skip mode or cannot reliably be separated in either mode
- **THEN** the entire resource is skipped without publishing credentials, weakening authentication or generating a deletion.

#### Scenario: Signed endpoint change

- **WHEN** a trusted revision changes the TLS verification conditions for a local credential
- **THEN** the old valid configuration remains active and the client waits for local approval before using that credential with the changed target.

### Requirement: Egress descriptor provenance

Clients SHALL preserve the origin of each synchronized Egress key outside YAML across reload, localization, detach and restart. An unknown origin in a synchronized workspace SHALL prevent inferring local enrollment. Existing explicit user-authored declarations SHALL retain their local meaning subject to permanent denials and forced disable.

#### Scenario: Missing workspace provenance

- **WHEN** a materialized Egress descriptor remains on disk but its source metadata cannot be recovered
- **THEN** the client keeps the descriptor available for review without treating its presence as a manual grant.

### Requirement: Stable resource identity and independent sources

Each synchronized resource SHALL retain its UUID through acknowledged renames and moves. Runtime identity SHALL remain the configuration namespace, kind and name. Related references SHALL change atomically. Eligible linked sources with identical content at a common key SHALL share one effective declaration with distinct source UUIDs and provenance. Different definitions SHALL require resolution without last-file-wins replacement.

#### Scenario: Ambiguous external rename

- **WHEN** external edits remove one declaration and add another without a reliable identity match
- **THEN** the client asks before connecting their histories and checks all dependent references before publication.

#### Scenario: Source divergence

- **WHEN** previously identical definitions diverge without a remembered local choice
- **THEN** the client preserves the active graph and offers keeping local content, choosing a source or saving a separate resource, with optional local binding to the chosen source.

### Requirement: Compatible revision selection

Clients SHALL derive role-specific minimum SemVer requirements from used fields and features, conservatively restrict uncertain cases and permit users only to narrow known bounds. Clients SHALL select the newest compatible atomic group without splitting it, falling below any member’s applied Revision within the confirmed Epoch or bypassing deletion or revocation. Missing ranges SHALL add no extra restriction. Local validation remains mandatory.

#### Scenario: Revision number reused in a recovered Epoch

- **WHEN** the same Namespace offers a different Epoch with a previously seen numeric Revision
- **THEN** the client defers switching until explicit local confirmation and reconciliation, preserves permanent denials and compares applied floors only within the confirmed Epoch.

#### Scenario: Older client with an eligible history

- **WHEN** the newest revision requires a later client and an earlier trusted compatible revision is above the local floor
- **THEN** the client selects the latter subject to graph validation and rechecks eligibility after upgrade.

#### Scenario: Mixed compatibility in one commit

- **WHEN** an atomic group contains A2 and B2 but only A2 is compatible and another group in the same commit is eligible
- **THEN** the client can use an eligible A1 and B1 group together, never A2 with B1, and updates the independent group separately.

#### Scenario: History below the floor

- **WHEN** every compatible candidate predates the applied revision or an effective deletion
- **THEN** the client reports no eligible revision, preserves any still-valid active configuration and never restores deleted content.

### Requirement: Scoped dependency resolution and atomic activation

Source-specific selectors SHALL support kind, name, configuration namespace and labels within Token permissions. Dependencies SHALL use suitable existing local resources first. Missing dependencies SHALL follow the source policy of `prompt` by default, `strict` or `include`. Automatic inclusion SHALL respect explicit exclusions and never fetch from another source. Related changes SHALL activate together under complete graph, ownership and restart rules.

#### Scenario: Missing dependency while unattended

- **WHEN** a selected resource lacks a local dependency under prompt mode
- **THEN** the group waits for a decision while unrelated groups can proceed through normal validation.

#### Scenario: Excluded dependency

- **WHEN** include mode encounters an explicitly excluded missing dependency
- **THEN** it leaves the group pending without overriding selection or revealing restricted metadata.

#### Scenario: Strict dependency policy

- **WHEN** strict mode cannot resolve a dependency from the selected data and valid local graph
- **THEN** it refuses that group without extending the selection.

#### Scenario: Mixed restart requirements

- **WHEN** an accepted candidate combines a dynamic rule with changed referenced TrafficPolicy contents
- **THEN** it reports restart required and keeps the entire prior active generation until successful restart.

### Requirement: Three-way reconciliation and deletion

Automatic three-way merge SHALL be limited to demonstrably compatible ordinary changes with a shared base. Clients SHALL revalidate and produce an unsigned new result. Identity, authorization and administrator conflicts SHALL require manual review. Ordinary deletion SHALL require an explicit tombstone, with separate per-source automatic acceptance of trusted signed deletions off by default. Unsigned deletions SHALL require manual confirmation.

#### Scenario: Ambiguous concurrent changes

- **WHEN** the base was pruned, ordered rule changes are ambiguous or deletion races a local modification
- **THEN** the client retains the competing versions for manual resolution without overwriting local changes.

#### Scenario: Independent edits

- **WHEN** a verified common base permits a safe merge of compatible independent mapping edits
- **THEN** the client validates the complete result and creates an unsigned candidate with a fresh Commit ID without inheriting either signature.

#### Scenario: Source-specific deletion

- **WHEN** an accepted deletion affects a resource also provided identically by another source
- **THEN** only the departing association is removed and the resource remains available.

#### Scenario: Restoring ordinary data

- **WHEN** a user restores a deleted configuration or explicitly recreates it
- **THEN** restoration uses a new forward revision requiring fresh signing for trust, or recreation uses a new identity, without undoing permanent revocations.

### Requirement: Directory and managed storage

Clients SHALL default to directory mode with a writable configuration directory and provide managed mode for Android and other managed environments. Both SHALL use common validation and synchronization logic with a dedicated sync database in the data directory. Existing user files SHALL retain their ownership. Accepted sync-owned directory resources SHALL be materialized as YAML and loaded by normal discovery. Managed resources SHALL join local declarations in one validated graph.

#### Scenario: Managed startup

- **WHEN** Android starts offline with accepted managed resources
- **THEN** graph construction combines the database resources and local declarations once and validates the result before activation.

### Requirement: Resource files in the sync workspace

Directory clients SHALL materialize one YAML file per sync-owned resource under `synced/<metadata.namespace>/<kind>/<metadata.name>.yaml`, using lowercase kebab-case kinds and retaining `default`. The database SHALL map the single shared file to every contributing UUID. A dirty file SHALL block only its resource and associated atomic groups. User-owned publication files MAY contain multiple resources.

#### Scenario: Two sources share a default Egress

- **WHEN** two Namespaces deliver identical Egress definitions named `hongkong` in the default configuration namespace with no pre-existing user declaration
- **THEN** the workspace contains only `synced/default/egress/hongkong.yaml` with both source associations stored outside YAML.

#### Scenario: Interrupted directory update

- **WHEN** publication stops after only part of a related file set was written
- **THEN** no partial generation activates and restart reconciles the batch before loading it.

### Requirement: Source detachment and permission loss

Clients SHALL distinguish intentional detachment from permission loss. They SHALL allow independent grant and configuration choices and preserve local credential bindings when retaining resources. Source loss alone SHALL NOT trigger cleanup.

#### Scenario: Explicit localization

- **WHEN** a user removes a source using default choices
- **THEN** the client preserves configuration and credential bindings as locally owned resources backed by local storage, drops that source's authorization, keeps permanent revocations and offers separate YAML export without automatic forwarding.

#### Scenario: Lost access

- **WHEN** a Token expires or loses permission
- **THEN** the client retains existing local data, pauses affected transfers, reports the condition and checks current revisions before resuming after access returns.

### Requirement: Ownership-aware publication

User-owned YAML SHALL support one-way manual publication and optional automatic commit and push after validation, both automatic actions off by default. Remote changes SHALL NOT rewrite those files. External edits SHALL follow actual ownership regardless of path. Sync-owned edits SHALL require explicit commit before push. Neither file path SHALL automatically sign edits or propagate file deletion. Apply, Commit, Sign and Push SHALL be independent operations.

#### Scenario: Edited workspace file

- **WHEN** an external edit of a sync-owned declaration passes local validation
- **THEN** normal reload rules apply and the changed content remains uncommitted without inherited signatures.

#### Scenario: Background fetch during editing

- **WHEN** remote updates arrive for a dirty file and unrelated clean resources
- **THEN** the client stores the updates in its database, protects the dirty file until explicit merge, commit or discard and continues independent updates and permanent revocations.

#### Scenario: Publishing device with several destinations

- **WHEN** a local resource matches multiple writable sources
- **THEN** the client requires explicit target selection unless a remembered choice applies, supports multiple destinations and prevents automatic forwarding of remote edits by default.

#### Scenario: Automated publication of user YAML

- **WHEN** opt-in automation observes a validated local update and an external file removal
- **THEN** publication filters the update through field and credential policies, leaves it unsigned and waits for explicit deletion confirmation.

### Requirement: Local declaration ownership

A matching user YAML declaration SHALL remain the sole carrier of an identical resource. Clients SHALL retain eligible source associations separately, leave user files untouched by sync and require explicit ownership transfer before materializing the resource in the workspace. Loss of the local declaration SHALL require a choice between transfer and unlinking without automatic recreation or remote deletion.

#### Scenario: Local and remote declarations match

- **WHEN** user YAML and two remote sources define the same Egress identically
- **THEN** the client records both remote associations without writing a second declaration and reports later divergence as a conflict.

#### Scenario: User removes the original declaration

- **WHEN** a local declaration disappears while remote associations remain
- **THEN** the client prompts for workspace transfer or unlinking, rechecks dependencies and grants and neither recreates the file nor uploads a tombstone automatically.

### Requirement: Directory publication limits

Before writing live files the client SHALL validate the complete projected tree against the existing discovery limits, including unchanged files. On overflow it SHALL reject the candidate, preserve active files and report current usage, projected usage and limits.

#### Scenario: One additional file exceeds the directory budget

- **WHEN** the combined candidate exceeds 1024 resource files, 4 MiB or 16 levels of subdirectories
- **THEN** no live files or active generation change and the diagnostic identifies the exceeded limit.

### Requirement: Editing by ownership

Configuration commands SHALL resolve resource ownership before mutation. They SHALL reject duplicate creation, show synchronization status and validate the complete graph. A patch to a sync-owned resource SHALL be an uncommitted edit. Deletion SHALL require confirmation and stage a local change. Clients SHALL reject direct adoption of sync-owned resources, including batch adoption. Source associations alone SHALL NOT bar adoption.

#### Scenario: Patch then delete

- **WHEN** an operator patches a sync-owned resource and declines the subsequent delete confirmation
- **THEN** the workspace retains the uncommitted patch with no tombstone, inherited signature or push.

#### Scenario: Localize before adoption

- **WHEN** an operator requests adoption of a sync-owned file
- **THEN** the operation refuses without moving any declaration and offers explicit localization before normal adoption.

#### Scenario: User YAML with a matching source

- **WHEN** an eligible user-owned directory declaration with remote associations is adopted
- **THEN** adoption preserves the associations and provenance while retaining one effective declaration.

#### Scenario: Managed edits alongside a read-only file

- **WHEN** the selected configuration is a single user file and the operator patches a sync-owned database resource
- **THEN** the client validates the combined graph and stages the managed edit while refusing edits to the selected file itself.

### Requirement: Explicit resource localization

`sync localize` SHALL preserve the selected content and private bindings under local database ownership and unlink its configuration sources. It SHALL NOT delete remote resources, create local grants, clear permanent denials or initiate forwarding. Directory mode SHALL maintain a single local declaration across conversion and subsequent adoption.

#### Scenario: Localizing a shared Egress

- **WHEN** an operator localizes an Egress with two contributing sources
- **THEN** configuration associations are removed while independent identity policies remain in force and neither server receives a deletion.

### Requirement: Editing localized database resources

Clients SHALL apply `config patch` and confirmed `config delete` to local database-owned resources without requiring adoption. They SHALL validate the complete graph and commit a recoverable local transaction preserving provenance and unlink decisions. These edits SHALL NOT write a selected single user file, create grants, enqueue synchronization changes or release held work.

#### Scenario: Local database edit after localization

- **WHEN** an operator localizes a resource beside a read-only user file and patches it
- **THEN** the validated edit persists in the local database across restart without changing the file, granting trust or creating a pending Commit.

#### Scenario: Directory deletion after localization

- **WHEN** a confirmed deletion of a localized database resource passes full directory validation
- **THEN** the database record and its sole materialized declaration are removed as one recoverable operation without a remote tombstone, and existing unlink decisions remain effective.

#### Scenario: External edit of a localized YAML file

- **WHEN** a user edits the materialized YAML of a localized database resource under `synced/` and the complete graph validates
- **THEN** the local transaction preserves the edit across restart with no uncommitted sync change, queued transfer or automatic association.

### Requirement: Persistent unlink decisions

Clients SHALL persist each explicit unlink locally by Namespace UUID and Resource UUID. The decision SHALL take precedence over automatic association, filtering and forwarding across restart, migration and Epoch changes. Only a manually reviewed rebind SHALL restore that pair. Configuration unlinking SHALL NOT prevent processing permanent identity revocations.

#### Scenario: Localized resource appears again

- **WHEN** an unlinked resource returns unchanged, renamed or modified during a full refresh after migration or a confirmed Epoch change
- **THEN** the client leaves it unlinked even if its local copy was deleted or the selection rules match.

#### Scenario: New resource uses the old name

- **WHEN** a new UUID appears under the former name
- **THEN** the client evaluates it independently and prompts on a naming conflict without reviving the old association.

#### Scenario: Explicitly rebind one source

- **WHEN** a user approves a `sync link` after reviewing scope, differences and conflicts for one of two unlinked sources
- **THEN** only the reviewed pair becomes eligible for reconciliation, with other unlink decisions and local trust controls preserved.

### Requirement: Local exclusion continuity across Namespace replacement

After unrecoverable Genesis failure clients SHALL retain original unlink decisions and review local mappings to replacement resources before activation. Confirmed mappings of unlinked entries SHALL preserve the exclusion under both UUID pairs. Mapping SHALL NOT confer trust, create a link or redirect queued work. Unresolved mappings SHALL remain paused.

#### Scenario: Unlinked resource restored under a new Namespace UUID

- **WHEN** an operator confirms the local mapping of a previously unlinked resource to a reviewed replacement
- **THEN** both pairs remain excluded and the replacement requires explicit manual linking without inheriting the original trust or deliveries.

#### Scenario: Ambiguous restored identity

- **WHEN** a restored resource matches an excluded local name but the UUID mapping remains uncertain
- **THEN** the client waits for explicit local review without inferring a link or publishing local content.

### Requirement: Delivery protection after unlink

Clients SHALL pause entire unsent Commits containing an unlinked association and block dependent deliveries. For uncertain outcomes they SHALL permit only receipt lookup without payload retransmission. Accepted results and unrelated work SHALL remain intact. Clients SHALL NOT silently split, rewrite or resume held Commits.

#### Scenario: Mixed Commit awaiting transfer

- **WHEN** the operator localizes one member of a queued atomic submission
- **THEN** the whole submission stays paused pending explicit resolution, and removing a member requires a new validated Commit and any necessary fresh signatures.

#### Scenario: Previous delivery is uncertain

- **WHEN** an affected Commit lost its acknowledgement before localization
- **THEN** the client may query its receipt without sending its body again and retains unresolved evidence if confirmation is unavailable.

### Requirement: Recovery of local ownership and delivery decisions

Clients SHALL independently persist and back up local ownership, unlink decisions, queue holds and receipt evidence outside the ordinary sync database. Before refreshing or sending after recovery they SHALL reconcile this evidence with recovered work. If the evidence is incomplete or stale, affected automatic association and delivery SHALL remain paused pending local review.

#### Scenario: Full refresh after restoring an older workspace

- **WHEN** the restored workspace predates a confirmed unlink and a full refresh returns the same UUID
- **THEN** the independent unlink and queue holds prevail, no automatic link is created and an uncertain transfer remains restricted to receipt lookup.

#### Scenario: Missing ownership evidence

- **WHEN** a damaged database leaves no reliable evidence that a resource is eligible for synchronization
- **THEN** the client preserves independently valid local operation and requires manual review without inferring permission from a matching remote object.

### Requirement: Selection within authorized groups

Clients SHALL establish the Token-authorized group before local filtering. Local truncation of that group SHALL block activation until resolved. A group restricted by Token scope MAY use existing compatible dependencies outside that scope. Neither condition SHALL justify disclosing hidden object details.

#### Scenario: Same visible member under different filters

- **WHEN** the client sees only A from an A and B group and has a suitable local B
- **THEN** a Token limited to A can allow activation after validation, but a local exclusion of authorized B holds the group.

### Requirement: Pending workspace and ancestry recovery

Manual application of a pending Commit SHALL remain a workspace edit without raising the applied Revision floor. Clients SHALL preserve local content and history for unresolved offline work. Missing or rejected predecessors SHALL block dependent publication until explicit reconciliation, validation and any required fresh signing.

#### Scenario: Another candidate becomes official

- **WHEN** a user applies pending B locally and pending A from the same base later becomes a formal Revision
- **THEN** the client compares A with the local work using the retained base and protects dirty edits without treating B as a later formal Revision.

#### Scenario: Pruned offline predecessor

- **WHEN** an offline queue references a rejected or pruned ancestor
- **THEN** the client retains the original work for review and offers a new Commit against current state without restoring the missing ancestor or carrying signatures onto changed ancestry.

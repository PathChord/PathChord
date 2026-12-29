# Client synchronization management

## ADDED Requirements

### Requirement: Shared role-local management

The CLI SHALL provide complete management through role-local controls. Desktop, Android and role Web surfaces SHALL provide applicable daily source management, synchronization, public identity review, diffs and conflict resolution. Android SHALL support these independently. All surfaces SHALL enforce existing local actor, capability, generation, redaction and retry controls. A Web surface SHALL NOT read host private keys or invoke arbitrary Agent operations.

#### Scenario: Independent Android review

- **WHEN** an Android operator joins a source and selects an unsigned Egress public key
- **THEN** the device can inspect its fingerprint, approve locally, review a resource conflict and synchronize without another management client.

#### Scenario: Browser requests a signature

- **WHEN** a role Web operator submits a change needing a signature
- **THEN** the browser can expose a review request to a trusted signing client but receives no host key access or unrestricted signing function.

### Requirement: Explicit invitation and trust bootstrap

Clients SHALL support manual setup, QR codes including printable terminal output, deep links and invitation files. They SHALL exchange short-lived single-use invitations for individually revocable device Tokens subject to issuer dependencies and require independent local confirmation of initial Owner and optional Recovery Key fingerprints. An invitation SHALL NOT enable automatic trust. Without a verified root the client SHALL allow manual review and prohibit automatic trust.

#### Scenario: Valid invite with unconfirmed root

- **WHEN** the client redeems an invitation carrying an unfamiliar Owner and a known checkpoint
- **THEN** it retains the checkpoint as a proposed baseline, requires local verification and grants neither device authorization nor automatic signature acceptance from redemption alone.

### Requirement: Independent local operations

Clients SHALL distinguish Apply, Commit, Sign and Push. They SHALL support offline commits with unique IDs, offline signing of available content, persistent cancellable unsent queues and explicit review of diffs. They SHALL fetch first on reconnect, reconcile before publication and require fresh signatures for changed content. Automatic signing SHALL default off and be opt-in per source and type for explicitly user-edited ordinary configuration only.

#### Scenario: Unsaved remote progress

- **WHEN** a pending local commit survives restart and its remote base has advanced
- **THEN** the client fetches the new state before pushing and resolves conflicts without silently reusing a previous signature.

#### Scenario: Agent refuses a request

- **WHEN** the selected signing Agent declines or is unavailable
- **THEN** the request stays pending without silently publishing a signed result or switching to unsigned publication.

#### Scenario: Background change

- **WHEN** an API, MCP, file watcher, merge or inbound update changes a resource
- **THEN** automatic signing does not run and identity or administrative signing always requires explicit human approval.

### Requirement: Source-local policy and ownership

Each source SHALL persist independent filters, direction, transport, interval, credential classes, signing and trust policies locally. A fetched edit SHALL NOT propagate to another source by default. Detaching SHALL present separate configuration and grant choices with an impact preview and preserve permanent revocations.

#### Scenario: Two writable sources

- **WHEN** a local resource matches two writable sources without a saved destination decision
- **THEN** the operator chooses one or more destinations and can remember the selection locally without granting additional Token permissions.

#### Scenario: Detach defaults

- **WHEN** an operator confirms removal with default choices
- **THEN** exclusive configuration becomes local with its credentials, the source's grants disappear, other sources remain intact and no upload is initiated.

### Requirement: Direction and publication controls

Each source SHALL support pull, push, bidirectional and manual operation. Push-only reconciliation SHALL NOT import remote resources into the active graph. Manual sources SHALL require explicit transfers. Every publication SHALL recheck destination and Token scope. The CLI SHALL distinguish fetching, merging, restoring, committing, signing and pushing.

#### Scenario: Restored remembered destination

- **WHEN** a remembered upload destination no longer allows writes
- **THEN** the client retains the queued change and reports the restriction without redirecting it to another source.

### Requirement: Local synchronization capabilities

Both roles SHALL enforce `sync:read` for redacted inspection, `sync:write` for transfers and queue edits, `sync:admin` for source administration and `sync:trust` for trust roots and approval decisions. Underlying resource permissions SHALL remain mandatory. Egress SHALL expose `authorizations.remove_source` with `authorization:write` to remove one grant without removing the whole source.

#### Scenario: Operator can transfer but cannot delegate trust

- **WHEN** a caller with only synchronization write permission requests automatic peer approval or a new signing root
- **THEN** the role rejects the request without changing policy, even if a remote Admin Token is available.

#### Scenario: Remove one grant

- **WHEN** an authorized Egress operator uses `remove-source` on a grant with current authorization generation
- **THEN** Egress audits the mutation, reports the effective state and cleanup and preserves unrelated grants and the source binding.

### Requirement: Revocation target selection

Egress SHALL require `authorization:write` for `authorizations.revoke` and `authorizations.revoke_key`. The former SHALL target the device record. The latter SHALL require an exact fingerprint associated with that device. Both SHALL verify the reviewed target set against the authorization generation and report durable audit and cleanup outcomes.

#### Scenario: Rotation changed after preview

- **WHEN** the staged fingerprint changes between approval and execution of a device-wide or key-specific revocation
- **THEN** the stale mutation fails without denying the newly staged identity and requires fresh review.

### Requirement: Generation-checked synchronization mutations

Source, trust-policy, review and queue mutations SHALL use a durable `sync` generation and the existing actor-bound idempotency rules. Cross-store operations SHALL carry one `sync` expectation in the existing envelope and an actor-bound `preview_id` in the body referencing the exact action and all affected generations. Clients SHALL persist a recoverable decision across stores and withhold completion until all affected owners durably acknowledge it.

#### Scenario: Grant changed after detach preview

- **WHEN** an affected authorization generation advances before detach starts
- **THEN** the role rejects the stale preview without modifying source ownership, configuration or grants.

#### Scenario: Configuration changed after localization preview

- **WHEN** a localization request has the correct sync generation but a stale captured configuration generation
- **THEN** the role reports `GENERATION_CONFLICT` with HTTP 409 on REST, leaves every store unchanged and requires a fresh preview.

#### Scenario: Retry after a lost response

- **WHEN** an authorized caller repeats an identical committed action with the original preview and request IDs
- **THEN** the role returns the recorded outcome without applying it again or requiring a new preview for the same result.

#### Scenario: Interrupted detach

- **WHEN** a restart interrupts detach after one owner commits
- **THEN** the role isolates affected records until it completes the recorded operation idempotently or enters recovery review without restoring revoked access.

### Requirement: Persisted source preconditions

A preview affecting configuration SHALL bind the persisted source revision, file membership and affected file digests to its `preview_id`. The role SHALL recheck these under the source transaction lock before committing any change, including edits pending reload or restart. A stale preview SHALL fail without partial writes.

#### Scenario: Persisted edit awaiting activation

- **WHEN** an external edit changes a source file after a detach or localization preview but the active generation remains unchanged
- **THEN** the operation reports `GENERATION_CONFLICT` before any write, preserves the edit and requires a fresh preview.

### Requirement: Sync invitation isolation

Sync invitations SHALL carry a versioned kind distinct from Egress enrollment, include the issuer's known trusted checkpoint when available and identify an unverified baseline. Importers SHALL reject the wrong type before exchange. Deep links SHALL carry only non-secret locators, with the one-time secret supplied separately. Terminal QR output SHALL require interactive display before issuance.

#### Scenario: Invitation misrouted or redirected

- **WHEN** the sync importer receives a pairing invitation or CLI output is redirected during creation of a terminal QR invitation
- **THEN** the client rejects the operation before redemption or issuance and discloses no secret.

#### Scenario: Server-only invitation without a verified baseline

- **WHEN** a server-only invitation has no independently verified baseline
- **THEN** the recipient displays that limitation and preserves any higher locally accepted checkpoint.

### Requirement: Independent destination outcomes

Clients SHALL track delivery and review per destination, report partial success as a nonzero CLI result and preserve successful receipts. Cancellation SHALL apply only to unsent work. Uncertain outcomes SHALL require reconciliation before retry or reporting cancellation.

#### Scenario: Mixed delivery outcomes

- **WHEN** one Namespace accepts a commit, one refuses access and a third times out
- **THEN** the client retains the accepted publication, reports each outcome and reconciles only unresolved destinations without cross-server rollback.

### Requirement: Ownership-aware configuration commands

Existing configuration commands SHALL resolve ownership before editing. Clients SHALL reject duplicate creation and direct adoption of sync-owned resources. For sync-owned resources, patch and confirmed delete SHALL create uncommitted edits without implicit publication. `sync.localize` SHALL require `sync:write` and underlying resource permissions to transfer selected resources to local ownership without changing identity trust or deleting remote data.

#### Scenario: Synchronized patch and delete

- **WHEN** the client patches a sync-owned resource and then declines a proposed deletion
- **THEN** the patch remains uncommitted, the resource remains present and neither change has been published.

#### Scenario: Explicit deletion

- **WHEN** a user confirms a validated deletion of a sync-owned resource
- **THEN** the workspace records an uncommitted deletion and no remote tombstone is published by the edit alone.

#### Scenario: Bulk adoption contains a sync-owned entry

- **WHEN** an operator attempts to adopt a sync-owned resource directly or through `config adopt --all-from`
- **THEN** the command refuses before modifying files and directs the user to `sync localize`.

#### Scenario: Localize shared configuration

- **WHEN** an authorized operator explicitly localizes a sync-owned Egress
- **THEN** its content and local credentials survive, its sync links are removed, grants are not converted, permanent denials persist and other resources retain their source bindings.

#### Scenario: User file associated with a remote source

- **WHEN** a user adopts an eligible user-owned declaration that also matches a remote resource
- **THEN** the client preserves its source associations and applies normal adoption rules without requiring localization.

#### Scenario: Managed resource beside a single file

- **WHEN** an operator patches a sync-owned database resource with a single user configuration file selected
- **THEN** the client validates and stages the database edit while leaving the selected file read-only.

### Requirement: Explicit link control

Clients SHALL persist each explicit unlink by Namespace UUID and Resource UUID locally across migration and Epoch changes. A match SHALL suppress automatic association and delivery. Only a manually reviewed `sync.link` with `sync:write` and applicable resource permissions MAY rebind the selected pair. Clients SHALL pause affected unsent Commits intact and limit uncertain deliveries to receipt lookup.

#### Scenario: Localized member of a pending batch

- **WHEN** an operator localizes one member of an unsent atomic Commit and another submission containing it has no confirmed result
- **THEN** the entire unsent Commit pauses and only a receipt lookup may resolve the uncertain submission without resending its content.

#### Scenario: Explicit rebind after migration

- **WHEN** a migrated source in a new Epoch matches a previously unlinked resource
- **THEN** the client retains the unlink until manual comparison and confirmation and does not silently release previously paused work.

### Requirement: Device recovery confirmation

Each device SHALL explicitly confirm any Epoch switch and any unsigned Namespace recovery. The review SHALL show the prior and proposed histories and permanent denials. An unconfirmed device SHALL retain independently valid local operation while suspending the affected synchronization. An Admin Token SHALL NOT approve a device's trust decisions.

#### Scenario: Recovery offered to an unsigned device

- **WHEN** the user defers review of a server recovery initiated with a full-scope Namespace Admin Token
- **THEN** the device keeps its existing valid configuration and local denials, introduces no signing key and keeps synchronization paused.

### Requirement: Destination review before sending data

Clients SHALL block outgoing resource data for a migrating destination until local destination review completes. This includes drafts, review attachments, signatures, retries and manual pushes. Independently authorized archive transfer SHALL confer no ongoing consent. Necessary endpoint checks, history and revocation reads and receipt queries MAY proceed without sending resource content.

#### Scenario: Draft upload pending at cutover

- **WHEN** an automatic upload of a pending subscription Commit would run before the new destination is approved
- **THEN** the client sends no draft or retry body even though draft storage consumes no formal Revision.

### Requirement: Local signing initialization review

The `sync.initialize_signing` operation SHALL require both `sync:admin` and `sync:trust`, full-scope Namespace Admin API authority and the first Owner’s approval of both statements. Clients SHALL display the unsigned head and proposed fingerprints and distinguish server mode from local root confirmation. An unconfirmed device SHALL retain local operation without enabling automatic acceptance or unsigned formal publication to a signed Namespace.

#### Scenario: Device defers Genesis confirmation

- **WHEN** a device observes the transition while its own proposals are queued
- **THEN** it reports pending root confirmation and permits manual review or draft submission under existing policy without treating old proposals as approved.

#### Scenario: Only one local permission

- **WHEN** the caller has only one of `sync:admin` and `sync:trust`, even with valid remote credentials and first Owner approval
- **THEN** the role denies initialization before requesting signatures or sending changes and audits the denial.

### Requirement: Reviewed initialization execution

Initialization SHALL use a generation-checked actor-bound preview covering the Namespace, Epoch, unsigned head, candidate Revision and proposed roots. The role SHALL audit the operation and enforce request idempotency without disclosing secrets. Local permissions SHALL NOT substitute for remote access or either Owner signature.

#### Scenario: Initialization loses local authority

- **WHEN** the actor loses either required local permission after preview
- **THEN** execution fails before publication and requires authorized review.

#### Scenario: Changed initialization preview

- **WHEN** the sync generation or proposed keys differ from the approved preview
- **THEN** the role rejects the stale or mismatched request without submitting the Genesis transaction.

#### Scenario: Initialization response lost

- **WHEN** an authorized caller repeats the same initialization request after an uncertain response
- **THEN** the role reconciles the original receipt and returns a recorded success without allocating a second Revision.

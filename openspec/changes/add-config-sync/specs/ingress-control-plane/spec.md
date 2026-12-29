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

Clients SHALL support manual setup, QR codes including printable terminal output, deep links and invitation files. They SHALL exchange short-lived single-use invitations for independent device Tokens and require independent local confirmation of initial Owner and optional Recovery Key fingerprints. An invitation SHALL NOT enable automatic trust. Without a verified root the client SHALL allow manual review and prohibit automatic trust.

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

Existing configuration commands SHALL resolve ownership before editing. Clients SHALL reject duplicate creation and direct adoption of synchronized resources. For synchronized resources, patch and confirmed delete SHALL create uncommitted edits without implicit publication. `sync.localize` SHALL require `sync:write` and underlying resource permissions to transfer selected resources to local ownership without changing identity trust or deleting remote data.

#### Scenario: Synchronized patch and delete

- **WHEN** the client patches a synchronized resource and then declines a proposed deletion
- **THEN** the patch remains uncommitted, the resource remains present and neither change has been published.

#### Scenario: Explicit deletion

- **WHEN** a user confirms a validated deletion of a synchronized resource
- **THEN** the workspace records an uncommitted deletion and no remote tombstone is published by the edit alone.

#### Scenario: Bulk adoption contains a synchronized entry

- **WHEN** an operator attempts to adopt a synchronized resource directly or through `config adopt --all-from`
- **THEN** the command refuses before modifying files and directs the user to `sync localize`.

#### Scenario: Localize shared configuration

- **WHEN** an authorized operator explicitly localizes a synchronized Egress
- **THEN** its content and local credentials survive, its sync links are removed, grants are not converted, permanent denials persist and other resources retain their source bindings.

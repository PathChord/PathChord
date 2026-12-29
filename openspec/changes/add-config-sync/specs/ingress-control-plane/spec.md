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

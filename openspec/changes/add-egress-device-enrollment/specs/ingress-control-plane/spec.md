# Egress device administration

## ADDED Requirements

### Requirement: Device evidence and actionable enrollment results

Authorized Egress reads SHALL distinguish enrollment state, current activity and rotation. Detail SHALL expose the primary and optional staged public fingerprints with separate authenticated Session and Path counts and freshness. CLI and Console SHALL distinguish duplicate registration, conflicting identity, revoked records and stale generation using sanitized reasons. Existing manual commands and generation checks SHALL remain available.

#### Scenario: Staged identity not observed

- **WHEN** activity is confirmed only for the original key
- **THEN** the replacement is shown without confirmed activity even when aggregate counts are positive

#### Scenario: Missing activity source

- **WHEN** the runtime cannot supply current activity
- **THEN** authorization remains visible to permitted readers and activity is unknown

#### Scenario: Already assigned ID

- **WHEN** a different fingerprint is submitted for an enrolled ID
- **THEN** the operation reports an identity conflict without changing the record or exposing protected request fields

### Requirement: Egress device administration and key review

The Egress Console SHALL support device search, registration, connection card export, enable, disable, revoke, cleanup-aware deletion and key rotation.

#### Scenario: Review a device

- **WHEN** an authorized administrator selects a device
- **THEN** the Console separates authorization, connection evidence and rotation controls and shows cleanup impact before withdrawal

### Requirement: Egress key actions

Egress SHALL support local stage, promote and cancel operations and authenticated POST actions at `/api/v1/authorizations/{ingress_id}/stage-key`, `promote-key` and `cancel-key` under the same record path. Writes SHALL enforce authorization capability, generation, idempotency and durable audit. Ingress SHALL expose none of these administrative operations.

#### Scenario: Promotion without fresh proof

- **WHEN** a staged key has no confirmed current Session
- **THEN** interactive promotion requires explicit offline impact acknowledgment bound to the reviewed key and generation while deliberate local unattended promotion retains its explicit confirmation flag

#### Scenario: Review superseded

- **WHEN** a replacement changes after review
- **THEN** the old confirmation cannot promote or cancel the newer key

### Requirement: Isolated optional invitation exchange

Egress SHALL keep remote pairing disabled by default and separate bounded HTTPS submission and receipt operations from administration. Creation, cancellation and approval SHALL require authorized administrators. Invitations SHALL carry a verified target connection card, HTTPS exchange address and one-time secret. Secrets SHALL stay out of logs, URLs, ordinary exports and process arguments.

#### Scenario: Remote request

- **WHEN** an invited device submits its public request
- **THEN** it receives a scoped status receipt without management access or automatic approval

### Requirement: Private terminal invitation display

`pathchordctl enroll invite --qr` SHALL support the same printable compact, ASCII and inverted modes only on an explicit interactive terminal.

#### Scenario: Redirected invitation

- **WHEN** invitation display is redirected
- **THEN** the CLI refuses before creating an invitation or printing a secret

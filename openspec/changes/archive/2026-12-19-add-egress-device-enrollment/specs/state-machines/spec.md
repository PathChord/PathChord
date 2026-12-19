# Enrollment lifecycle

## ADDED Requirements

### Requirement: Withdraw a staged identity independently

An Egress authorization SHALL accept at most one distinct staged fingerprint. Promotion SHALL retire the previous primary. Cancellation SHALL retire only the staged fingerprint. Either withdrawal SHALL invalidate matching tickets, stop pending admissions, close affected Sessions and report cleanup while preserving the retained fingerprint and record state. Revocation SHALL remain terminal.

#### Scenario: Cancellation with both identities active

- **WHEN** a staged fingerprint is cancelled while both fingerprints have live Sessions
- **THEN** only staged Sessions and their dependent resources are retired and new authentication with the staged identity fails

#### Scenario: Revoked during review

- **WHEN** revocation commits before a pending key action
- **THEN** neither promotion nor cancellation can reactivate the record

### Requirement: Single-use invitation lifecycle

An invitation SHALL bind one Egress and an expiry. Only one unexpired submission may atomically move it from issued to pending. Explicit approval of the verified device SHALL atomically commit enrollment and mark the invitation approved. Expiry or cancellation from issued or pending and rejection from pending SHALL be terminal. Restart SHALL preserve consumption and expiry. Idempotent replay SHALL NOT create additional grants.

#### Scenario: Concurrent submissions

- **WHEN** two devices submit the same invitation simultaneously
- **THEN** at most one request becomes pending and neither device gains access through submission

#### Scenario: Expired pending review

- **WHEN** the deadline passes before approval commits
- **THEN** approval fails and no authorization is created

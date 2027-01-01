# Isolated Epoch staging

## ADDED Requirements

### Requirement: Isolated Epoch staging

Only a currently authorized full-scope Namespace Admin SHALL stage or finalize a continuation. The service SHALL account for temporary storage, support expiry and cancellation, and atomically publish exactly one complete verified generation against unchanged source state.

#### Scenario: Interrupted upload

- **WHEN** the sender retries a previously stored segment
- **THEN** identical bytes succeed idempotently and changed bytes conflict.

#### Scenario: Incomplete inventory

- **WHEN** a resource or tombstone is missing or repeated across segments
- **THEN** activation fails without advancing the Epoch, Revision or Checkpoint.

#### Scenario: Expired or unauthorized staging

- **WHEN** the staging deadline passes or the issuer loses access
- **THEN** further writes are refused and cleanup cannot remove active history.

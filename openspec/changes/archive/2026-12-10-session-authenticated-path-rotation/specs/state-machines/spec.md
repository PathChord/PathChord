# State-machines delta

## ADDED Requirements

### Requirement: A single owner orders Path joins and terminal transitions

The Session owner SHALL serialize Path commitment with final ready Path loss, shutdown and authorization withdrawal. Ingress SHALL receive readiness confirmation before deliberately closing the last old ready Path during replacement. Terminal cleanup SHALL retire the SessionID, invalidate every ticket, cancel pending joins and release associated business resources immediately.

#### Scenario: Last ready Path fails while a candidate is joining

- **WHEN** final ready Path loss commits before candidate admission
- **THEN** the Session closes immediately, the late completion is rejected and recovery requires a fresh SessionID and full mutual authentication

#### Scenario: Replacement commits first

- **WHEN** the replacement has committed locally before the old ready Path fails
- **THEN** the local owner retains the Session and its business resources on the surviving ready Path

### Requirement: Ticket exhaustion delays only joins

The endpoints SHALL maintain bounded Session-scoped ticket inventories and support replenishment over a ready Path. Exhaustion SHALL preserve the live Session and existing business traffic while delaying further joins.

#### Scenario: Failed joins consume the remaining tickets

- **WHEN** the last ticket is spent and a ready Path survives
- **THEN** Ingress requests replenishment on a ready Path and retries with a fresh ticket when available

#### Scenario: Last Path fails while awaiting refill

- **WHEN** the last ready Path is lost before replenishment completes
- **THEN** terminal cleanup takes precedence and a late refill cannot restore the Session

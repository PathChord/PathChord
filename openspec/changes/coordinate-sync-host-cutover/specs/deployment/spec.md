# Operator-controlled recovery cutover

## ADDED Requirements

### Requirement: Operator-controlled recovery cutover

The operator coordinator SHALL require separate transfer and activation decisions, preserve one active origin per device and refuse an unverified continuation. No server SHALL receive the other server’s credentials. Ordinary cutover SHALL require proof of the previous writer’s seal.

#### Scenario: Destination unavailable after seal

- **WHEN** the operator loses contact with the target after sealing the source
- **THEN** the coordinator holds the source sealed until it can verify the outcome.

#### Scenario: Lost old writer

- **WHEN** the coordinator cannot establish the final history
- **THEN** it blocks ordinary cutover and requires disaster recovery and independent device confirmation.

#### Scenario: Destination activation succeeds

- **WHEN** a client previously consented to archive transfer
- **THEN** the client still withholds its queue until destination review and reconciliation.

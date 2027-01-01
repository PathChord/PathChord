# Whole-continuation approval

## ADDED Requirements

### Requirement: Whole-continuation approval

For signed segmented recovery, both Commit and Checkpoint approvals SHALL bind the complete ordered commitment and reviewed decision. Each device SHALL independently verify continuity, denial coverage and its explicit confirmation before resuming. Restricted proofs SHALL disclose only authorized leaves and necessary commitments.

#### Scenario: Substitution after review

- **WHEN** a segment is reordered or replaced after signing
- **THEN** verification fails even if the substituted segment has a valid individual digest.

#### Scenario: Restricted device

- **WHEN** a reader can see only one carried member
- **THEN** it can verify membership against the signed commitment without hidden resource names or payloads.

#### Scenario: Unsigned continuation

- **WHEN** a device receives an unsigned segmented recovery
- **THEN** it requires manual review and installs no signing authority.

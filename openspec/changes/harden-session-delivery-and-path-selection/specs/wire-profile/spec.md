# Spec delta

## ADDED Requirements

### Requirement: Exclusive TLS wire version and applied control prefix

Peers SHALL use TLS 1.3 and frame version 2 exclusively. SESSION_CONTROL_ACK SHALL acknowledge the applied contiguous prefix only and carry zero selective ranges.

#### Scenario: A peer sends an unsupported frame version

- **WHEN** a protected frame specifies a version other than 2
- **THEN** the receiver rejects the frame before business dispatch without falling back to another profile

# Ingress web editor configuration delta

## ADDED Requirements

### Requirement: Explicit web rule editing

IngressService.spec.web.editRules SHALL be an optional boolean defaulting to false. Enabling it SHALL require both bind and tokenFile. EgressService SHALL NOT enable Ingress rule editing.

#### Scenario: No token configured

- **WHEN** an operator enables editRules without tokenFile
- **THEN** configuration validation rejects the candidate

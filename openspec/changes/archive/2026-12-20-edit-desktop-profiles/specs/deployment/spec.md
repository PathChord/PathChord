# Spec Delta

## ADDED Requirements

### Requirement: Desktop profile editing

The desktop SHALL share a profile draft between structured and YAML views, protect managed identity and credentials, review changes and validate before saving.

#### Scenario: Stale draft

- **WHEN** the selected profile or its revision changes
- **THEN** saving the previous draft fails without overwriting the current profile

#### Scenario: Failed application

- **WHEN** an updated desktop-owned configuration fails startup
- **THEN** the host attempts to restore the prior configuration and process and reports incomplete recovery

# Guided enrollment

## ADDED Requirements

### Requirement: Actionable enrollment guidance

Ingress clients SHALL expose the current public device request and independently verifiable Web and CLI enrollment guidance without disclosing private credentials. The Egress Console SHALL offer a connection card handoff after manual enrollment.

#### Scenario: Missing connection evidence

- **WHEN** a saved Egress has no fresh active Session and ready Path
- **THEN** the desktop distinguishes missing evidence from a rejected invitation and provides checks appropriate to the available observations

#### Scenario: Copy enrollment instructions

- **WHEN** a user copies an enrollment command
- **THEN** it uses the current Ingress ID and complete public fingerprint and does not execute or submit an authorization

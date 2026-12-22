# Web resource permission

## ADDED Requirements

### Requirement: Web resource permission

IngressService.spec.web.editResources SHALL default to false and require bind and tokenFile when enabled.

#### Scenario: Web resource permission review

- **WHEN** only editRules is enabled
- **THEN** the operator cannot add an Egress

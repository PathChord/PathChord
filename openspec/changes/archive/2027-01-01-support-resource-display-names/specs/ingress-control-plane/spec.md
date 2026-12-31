# Web rule names

## ADDED Requirements

### Requirement: Public rule names

The Web rule editor SHALL accept Unicode display names through the `pathchord.io/display-name` annotation while retaining the existing identifier grammar and protecting all other annotations.

#### Scenario: Rename an existing Web rule

- **WHEN** the user saves a new display name on an existing rule
- **THEN** the resource ID, private annotations and labels remain intact

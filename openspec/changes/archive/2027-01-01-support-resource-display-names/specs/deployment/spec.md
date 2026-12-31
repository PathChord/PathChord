# Desktop subscription names

## ADDED Requirements

### Requirement: Localized subscription names

The desktop subscription form SHALL support nonempty Unicode display names of up to 256 UTF-8 bytes without control characters. The desktop SHALL retain the resource ID when a user renames an existing subscription.

#### Scenario: Rename a subscription with a hidden URL

- **WHEN** the user edits only the display name and saves
- **THEN** the new name appears in the subscription view and the saved URL, cache path and node association remain unchanged

### Requirement: Resource display names

Desktop forms SHALL separate Unicode presentation names from resource identifiers for all editable resource kinds. Existing IDs SHALL remain stable during display edits. Named references SHALL store IDs and show corresponding display names.

#### Scenario: Egress alias

- **WHEN** an operator assigns a local name to an Egress
- **THEN** the authenticated ID and saved fingerprint stay unchanged and routing continues to reference that ID

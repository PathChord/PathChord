# Spec delta

## ADDED Requirements

### Requirement: Locally owned direct routes and imported options

Only local policy SHALL authorize direct routing. A downloaded or cached direct entry SHALL NOT become an eligible Transit Proxy. Imported options SHALL meet the same canonical bounds as local options. Adapter preparation deadlines SHALL include construction.

#### Scenario: A provider declares a direct node

- **WHEN** a subscription includes direct and ordinary proxy nodes
- **THEN** the direct entry is excluded from selection and eligible ordinary siblings remain available

#### Scenario: Equal names survive a provider change

- **WHEN** one provider is removed while another has a node with the same long display name
- **THEN** the surviving node retains its own identity and never inherits the removed provider’s administrator metadata

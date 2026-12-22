# Desktop management

## ADDED Requirements

### Requirement: Desktop subscription details and routing

The desktop SHALL default new subscriptions to private caches under the active directory with a maximum age of 86400 seconds, preserve explicit cache settings and associate live nodes by canonical subscription identity. Local routing SHALL open visually with YAML as an optional view.

#### Scenario: Subscription inventory

- **WHEN** subscriptions with equal names in different namespaces supply nodes
- **THEN** each list shows only its own nodes and reports incomplete observations

#### Scenario: Open routing

- **WHEN** a desktop owner opens Routes
- **THEN** the visual rules editor is available immediately without a YAML entry screen

### Requirement: Desktop remote MCP certificate lifecycle

The desktop SHALL support generating a self-signed certificate for a specific listen IP without starting a listener. On explicit remote startup it SHALL generate a pair when both files are absent. Existing credentials SHALL NOT be overwritten. Local MCP SHALL retain default read-only access.

#### Scenario: Export the public certificate

- **WHEN** an operator views, copies or exports a certificate
- **THEN** only the parsed public leaf is exposed and no private key material is included

#### Scenario: Incomplete credentials

- **WHEN** a certificate or key is missing from an existing pair
- **THEN** startup fails and the remaining file is preserved

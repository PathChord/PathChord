# Optional Egress invitation origin

## ADDED Requirements

### Requirement: Explicit invitation origin

EgressService SHALL accept optional `spec.web.pairingExchangeUrl` only alongside an explicit Web bind, private token file and protected transport assertion. It SHALL be a canonical HTTPS origin with no user information, query, fragment, non-root path or zero port. Omission SHALL leave invitation issuance and exchange disabled. IngressService SHALL reject the field.

#### Scenario: Unprotected exchange

- **WHEN** a configuration declares a pairing origin without protected transport
- **THEN** validation rejects the entire configuration before opening a listener

#### Scenario: Existing gateway

- **WHEN** an existing Egress Web Gateway starts without the origin
- **THEN** ordinary administration remains available and invitation routes are absent

# Deployment changes

## MODIFIED Requirements

### Requirement: Local client administration

Desktop settings SHALL show the effective listener address, port, certificate
health, access requirements, connected clients, grants and audit history.
Local administrators SHALL be able to issue, rotate and revoke pre-shared
keys, configure permissions and export credential-free connection settings.
Headless packages SHALL remain independent.

#### Scenario: Loopback access boundary

- **WHEN** the owner starts a desktop listener on loopback
- **THEN** settings indicate that local clients may read status without a key
- **AND** clients need a key for additional permissions

#### Scenario: Configure only local access

- **WHEN** the owner enables stdio and copies the launch configuration
- **THEN** it contains an absolute executable path and no credentials
- **AND** no MCP network listener starts

#### Scenario: Unsafe remote configuration

- **WHEN** the bind address or port is unspecified or TLS or authentication setup fails
- **THEN** the remote service stays unavailable and reports the cause locally
- **AND** it never falls back to plaintext, anonymous access or a broader bind

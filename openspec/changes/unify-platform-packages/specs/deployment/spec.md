# Deployment package changes

## MODIFIED Requirements

### Requirement: Single-role package deployment

Native packages SHALL select exactly one role. Unix service packages SHALL use the local non-login `pathchord` account. Opposite-role service packages SHALL be mutually exclusive. Role replacement SHALL be explicit, and package lifecycle operations SHALL preserve operator-owned configuration, identities, and authorization data.

#### Scenario: Selected role package payload

- **WHEN** an operator installs a native role package
- **THEN** it supplies the selected daemon and CLI, excludes the opposite role and includes the GUI on supported Windows and Linux Ingress targets without a separate desktop package.

#### Scenario: Optional Windows service

- **WHEN** an operator installs Windows Ingress with default options
- **THEN** installation is per user without elevation or machine service registration. Explicit service selection requires elevation and registers a manual-start service.

#### Scenario: Portable archive selection

- **WHEN** a portable archive is published for an OS and CPU architecture
- **THEN** it contains both matching daemons, one shared CLI, the license and the GUI where supported. Extraction registers neither role as a service.

#### Scenario: Opposite role package conflict

- **WHEN** a role package is installed and an operator attempts to install the opposite role
- **THEN** installation is rejected before changing service registration, configuration, private state, or control endpoints; changing roles requires explicit removal and replacement.

#### Scenario: Single-role Unix service identity

- **WHEN** a Unix role package prepares its service identity and private paths
- **THEN** the selected service runs as the local non-login `pathchord` account, only its role directories are created, and private files and control endpoints reject unauthorized local access.

#### Scenario: Role package lifecycle preserves private state

- **WHEN** the selected role package is upgraded, rolled back, or removed
- **THEN** operator configuration, identities and authorization data are retained, the other role is not implicitly enabled, and retained identity data is not automatically reused as another role's identity.

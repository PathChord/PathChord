# Desktop MCP deployment

## ADDED Requirements

### Requirement: Optional desktop MCP integration

Windows and Linux desktop packages SHALL include a local stdio launcher and
a remote MCP host with optional OS service installation. Each transport SHALL default
to disabled and require separate local opt-in.

#### Scenario: Fresh installation

- **WHEN** installation finishes
- **THEN** neither MCP transport accepts requests

### Requirement: Local client administration

Desktop settings SHALL show
effective listener address, port, certificate health, connected clients,
grants, expiry and audit history. Local administrators SHALL be able to
authorize, rotate and revoke clients, configure permissions and export
credential-free connection settings. Headless packages SHALL remain independent.

#### Scenario: Configure only local access

- **WHEN** the owner enables stdio and copies the launch configuration
- **THEN** it contains an absolute executable path and no credentials
- **AND** no MCP network listener starts

#### Scenario: Unsafe remote configuration

- **WHEN** the bind address or port is unspecified or TLS or authentication setup fails
- **THEN** the remote service stays unavailable and reports the cause locally
- **AND** it never falls back to plaintext, anonymous access or a broader bind

### Requirement: Desktop management lifetime and ownership

Remote management and pending recovery SHALL survive closing the desktop
window and restarting managed Ingress. A separate local recovery supervisor
SHALL retain pending deadlines across management restarts. MCP SHALL respect
OS privileges, explicit enrollment and existing desktop ownership restrictions.

#### Scenario: Quit a desktop session

- **WHEN** the user explicitly quits a desktop session without installed services
- **THEN** MCP stops accepting calls, pending changes roll back before exit and desktop-owned Ingress stops
- **AND** hiding the window in the tray does not trigger this sequence

#### Scenario: Installed service

- **WHEN** the user quits with an OS-installed service running
- **THEN** only components managed by the OS service manager may continue in the background
- **AND** a login startup entry or an enabled MCP preference does not confer service ownership

#### Scenario: Independent attachment

- **WHEN** a client with service control permission attaches to a read-only independent service
- **THEN** it cannot replace its profile, stop it or acquire its supervision channel

#### Scenario: Disable during pending commit

- **WHEN** the owner disables remote MCP while confirmation is pending
- **THEN** remote access ends immediately and local recovery remains armed

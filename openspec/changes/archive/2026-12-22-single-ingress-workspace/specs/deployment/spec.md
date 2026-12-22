# Single desktop graph

## ADDED Requirements

### Requirement: Single desktop graph

The desktop SHALL manage one local graph initialized with direct fallback and loopback listening. It SHALL omit profile selection, separate whole-graph replacement from enrollment and preserve identity.

#### Scenario: Save an Egress

- **WHEN** a verified connection card or approved invitation is saved
- **THEN** existing providers, routing rules and listeners remain unchanged and no catch-all is added

#### Scenario: Independent desktop directories

- **WHEN** the operator opens the desktop with --config-dir or -C
- **THEN** the given private root owns its own device ID, key, providers and runtime state and an omitted option uses the last successful UI selection or the application default

#### Scenario: Switch directories

- **WHEN** a user confirms another directory on the Configuration page showing the active root and saved resource counts
- **THEN** the client validates the directory, restarts only a running owned service and attempts to restore the previous service if startup fails

#### Scenario: Target changes during confirmation

- **WHEN** the destination's saved settings, preferences or device key change after directory review
- **THEN** the desktop rejects the stale selection before stopping the current service

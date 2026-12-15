# Desktop and headless operation

## ADDED Requirements

### Requirement: Optional desktop ownership

Windows, Linux and macOS SHALL offer a shared optional Ingress desktop experience. The client SHALL distinguish an independent service from its own per-user process, preserve OS endpoint protections and work without an enabled Web Gateway. Headless Linux and FreeBSD deployments SHALL remain independent of desktop packages.

#### Scenario: Existing service

- **WHEN** a desktop user attaches to an independent service and quits the client
- **THEN** the service remains running and the user is informed of its continued activity

#### Scenario: Endpoint access denied

- **WHEN** the selected endpoint denies access
- **THEN** the client offers recovery guidance without launching another process or redirecting the operation

#### Scenario: First launch

- **WHEN** no service exists and a user chooses local setup
- **THEN** the client validates configuration before starting per-user Ingress and shows the effective listener and routing mode

#### Scenario: No tray available

- **WHEN** the desktop does not provide a tray or menu bar
- **THEN** window controls expose all tray operations and closing cannot strand a hidden window

### Requirement: Accessible navigation and status

Graphical clients SHALL support English and Simplified Chinese, light and dark themes, non-color status cues and accessible action names. Desktop and Console SHALL support keyboard navigation. Human CLI views SHALL distinguish stale, missing and current evidence without changing structured envelopes or automation exit codes.

#### Scenario: Narrow Console

- **WHEN** an operator uses a 390 CSS pixel viewport
- **THEN** all authorized destinations and row actions remain discoverable without horizontal page scrolling

#### Scenario: Tablet reflow

- **WHEN** a tablet changes from two panes to one at larger text sizes
- **THEN** the selected resource and draft remain available with readable actions

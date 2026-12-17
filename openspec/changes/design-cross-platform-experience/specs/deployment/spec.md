# Desktop and headless operation

## ADDED Requirements

### Requirement: Optional desktop ownership

Windows and Linux SHALL offer a shared optional Ingress desktop experience. The client SHALL distinguish an independent service from its own per-user process, preserve OS endpoint protections and work without an enabled Web Gateway. Headless Linux and FreeBSD deployments SHALL remain independent of desktop packages.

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

- **WHEN** the desktop does not provide a tray
- **THEN** window controls expose all tray operations and closing cannot strand a hidden window

### Requirement: Desktop process lifetime

The Ingress daemon SHALL accept `--exit-on-stdin-close` for supervised launches. EOF on the inherited private stdin pipe SHALL request the same coordinated shutdown as a service stop signal. Without the flag, stdin closure SHALL have no effect. An attachment to an existing service SHALL never obtain this ownership channel.

#### Scenario: Desktop owner exits unexpectedly

- **WHEN** the daemon loses its last private stdin writer during a supervised launch
- **THEN** the daemon initiates normal shutdown, including proxy restoration and control endpoint cleanup

### Requirement: Accessible navigation and status

Graphical clients SHALL support English and Simplified Chinese, light and dark themes, non-color status cues and accessible action names. Desktop and Console SHALL support keyboard navigation. Human CLI views SHALL distinguish stale, missing and current evidence without changing structured envelopes or automation exit codes.

#### Scenario: Narrow Console

- **WHEN** an operator uses a 390 CSS pixel viewport
- **THEN** all authorized destinations and row actions remain discoverable without horizontal page scrolling

#### Scenario: Tablet reflow

- **WHEN** a tablet changes from two panes to one at larger text sizes
- **THEN** the selected resource and draft remain available with readable actions

### Requirement: Best-effort macOS support

macOS support is best effort. Releases MAY omit macOS packages and desktop functionality. Missing or failed macOS builds or tests SHALL NOT block acceptance or publication for other platforms.

#### Scenario: Optional macOS validation

- **WHEN** macOS validation is unavailable or fails and all required targets pass
- **THEN** the release can proceed without macOS artifacts or test evidence

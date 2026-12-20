# Spec Delta

## ADDED Requirements

### Requirement: Client feature alignment

Clients SHALL preserve platform ownership, expose measured traffic and support validated local editing.

#### Scenario: External service

- **WHEN** a desktop attaches to an independent service
- **THEN** node actions remain unavailable

### Requirement: Opt-in desktop TUN routes

Desktop Ingress SHALL require a separate explicit choice before installing
host capture routes. Elevated Windows device handling SHALL remain separate
from the renderer and profile owner.

#### Scenario: Capture owner exits

- **WHEN** an opted-in desktop capture stops or loses its controlling process
- **THEN** the temporary adapter and its routes are released without replacing administrator routes

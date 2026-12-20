# Spec Delta

## ADDED Requirements

### Requirement: Local node actions

Local preference and probe operations SHALL require nodes:write and the observed configuration generation. Preferences SHALL only reorder admitted ordinary proxy candidates.

#### Scenario: Probe policy absent

- **WHEN** no probe target has been configured
- **THEN** requesting a probe fails without opening a connection

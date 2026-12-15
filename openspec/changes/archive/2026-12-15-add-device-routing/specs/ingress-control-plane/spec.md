# Device route management delta

## ADDED Requirements

### Requirement: Private Android routing editor

The Android client SHALL support adding, editing, enabling, ordering and removing rules and distinguish saved rules from the active VPN. Diagnostics SHALL expose bounded per-rule match counts and unresolved ownership counts without logging package names or destinations.

#### Scenario: Editing a running profile

- **WHEN** the operator saves a valid rule set during capture
- **THEN** the change applies on a subsequent activation and the running policy stays intact

#### Scenario: Invalid rules

- **WHEN** a new rule set fails validation
- **THEN** the previous saved policy remains available

### Requirement: Authenticated web routing editor

The standalone Ingress Console SHALL provide visual and multi-document YAML views of persisted EgressRule, ProxyRule and FallbackPolicy resources. The editor SHALL expose only rule identity and spec, target names and editor state. Preview and save SHALL validate the full graph. Save SHALL preserve other resources and use the existing configuration transaction and reload mechanism.

#### Scenario: Concurrent edit

- **WHEN** another actor changes any source file after a draft is loaded
- **THEN** saving the stale revision fails and the Console retains the draft

#### Scenario: Invalid YAML

- **WHEN** a draft fails validation during conversion to visual mode
- **THEN** the YAML remains available for correction and storage is unchanged

### Requirement: Rule endpoint permissions

GET /api/v1/rules and POST /api/v1/rules/preview SHALL require bearer authentication and rules:read. PUT /api/v1/rules SHALL additionally require rules:write, enabled editRules and the current source revision.

#### Scenario: Viewing without write permission

- **WHEN** a bearer-authenticated reader opens the Console without editing enabled
- **THEN** both representations are available and a replacement is denied

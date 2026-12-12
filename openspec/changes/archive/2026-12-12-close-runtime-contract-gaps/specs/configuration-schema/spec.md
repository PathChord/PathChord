# Resource-based startup and selectors

## MODIFIED Requirements

### Requirement: Deterministic bounded rule compilation

Rules SHALL use explicit unique order values and deterministic, bounded, I/O-free evaluation. EgressRule output SHALL select only an Egress action and diagnostic rule identity. Each Egress SHALL resolve one TrafficPolicy during complete-bundle validation, independent of runtime candidate cardinality. Retired TransitRule and traffic-class configuration SHALL be rejected explicitly.

#### Scenario: A direct rule declares node requirements

- **WHEN** a rule combines `proxy: direct` with a nonempty `require`
- **THEN** validation SHALL reject the candidate

#### Scenario: Multiple Transit relationships lack a policy

- **WHEN** an Egress with several possible Transit relationships omits `trafficPolicyRef`
- **THEN** complete-bundle validation rejects the missing reference before publication rather than admitting a single-path configuration that fails after nodes are added

#### Scenario: Only one Transit is currently available

- **WHEN** an Egress has only one currently available Transit relationship but omits its policy reference
- **THEN** the same validation failure occurs without creating an implicit single-Transit policy

### Requirement: Role startup settings in the selected source

The selected source SHALL support authoring startup settings for either role.
Private values SHALL remain in separate files. Omitted private paths SHALL
resolve from the role's directory layout.

#### Scenario: Role-specific startup controls

- **WHEN** an observation threshold or Egress rotation fingerprint is supplied
- **THEN** Ingress SHALL accept positive seconds and Egress SHALL validate the 32-byte previous identity fingerprint

#### Scenario: Ingress startup settings are authored with its policy graph

- **WHEN** the selected Ingress bundle declares its service settings
- **THEN** the daemon resolves its identity, state and credential directories,
  control socket, and Web Gateway settings alongside the complete policy graph.

#### Scenario: Minimal Egress resource uses role defaults

- **WHEN** an EgressService declares its name and Path listener and omits
  identity and private paths
- **THEN** the service uses the resource name as its default Egress ID and
  resolves the identity, authorization database, and control socket paths
  from role defaults.

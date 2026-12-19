# Managed Linux packet delivery

## ADDED Requirements

### Requirement: Owned transparent delivery

For managed listeners Ingress SHALL install nftables TPROXY delivery and policy routes automatically, using bundled TC code and managed maps for the eBPF backend. Both modes MUST require nftables TPROXY support and network administration privileges. Ingress MUST report missing prerequisites or ownership conflicts before readiness without silently switching backends.

#### Scenario: Resource cleanup

- **WHEN** Ingress installs managed objects
- **THEN** it MUST journal ownership before mutation and remove only still-matching owned resources during rollback, restart recovery and shutdown.

#### Scenario: Plain gateway

- **WHEN** a managed ordinary TPROXY listener starts on a supported gateway
- **THEN** it delivers intercepted TCP and UDP without administrator packet-filter scripts or BPF tools.

#### Scenario: Failed replacement

- **WHEN** a staged update fails before activation
- **THEN** the previous complete generation remains active and staged objects are reclaimed.

#### Scenario: Foreign modification

- **WHEN** a journaled table or TC attachment has been replaced externally
- **THEN** recovery preserves the replacement and reports a conflict.

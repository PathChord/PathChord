# Android configuration delta

## ADDED Requirements

### Requirement: Private Android profile selection

Android Ingress SHALL validate the entire imported YAML graph in an explicit app-private root under existing schema rules. It SHALL reject escaping paths and unsupported host settings. Only successful activation SHALL replace the selected profile. Identity, credentials and runtime data SHALL stay outside the graph. Secrets SHALL use Keystore-backed encryption and be excluded from backup. App lists and network preferences SHALL remain device-local outside portable resources.

#### Scenario: A replacement profile cannot start

- **WHEN** a candidate fails validation or VPN establishment
- **THEN** the previous profile remains selected, no partial candidate is published and the app reports whether the previous VPN is actually active.

#### Scenario: Identity cannot be decrypted

- **WHEN** the selected identity key becomes inaccessible
- **THEN** activation requiring that identity fails explicitly without generating a replacement identity or accepting an unverified peer.

#### Scenario: Import contains an external credential path

- **WHEN** a resource reference resolves outside allowed private storage
- **THEN** import fails before reading that target and diagnostics omit secret values.

### Requirement: Device-local mobile data policy

Android SHALL persist exactly one mode from system default, cold standby, hot standby and aggregation. Optional modes SHALL require explicit consent for cellular fallback or parallel use. The policy SHALL offer roaming denial, optional cellular copy suppression enabled by default and an optional shared metered byte limit with explicit reset. No new portable YAML fields SHALL be required.

#### Scenario: Upgrade an existing installation

- **WHEN** no explicit mode is saved
- **THEN** the client follows the permitted system default and never starts additional cellular Paths automatically.

#### Scenario: Revoke consent while connected

- **WHEN** the user withdraws optional cellular consent
- **THEN** additional cellular requests and Paths are released immediately and system default observes all remaining cost restrictions.

### Requirement: Shared metered allowance

The limit SHALL cover observed send and receive traffic across all metered networks, Sessions and background work. Ingress SHALL reserve outbound bytes before submission, debit inbound bytes on receipt, refuse unaffordable sends and retire metered transports at exhaustion. Missing required accounting SHALL fail closed. Switching networks, profiles or processes SHALL NOT reset usage.

#### Scenario: Two Sessions compete for remaining bytes

- **WHEN** their combined proposed sends exceed the remaining allowance
- **THEN** atomic reservations prevent overspending it on sends and outstanding receives remain attributable even if they cross the threshold.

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

# Configuration delta

## ADDED Requirements

### Requirement: Explicit enrollment of v2 peer credentials

Each role SHALL explicitly associate the expected peer role and logical ID with enrolled ML-DSA-65 public keys. It SHALL verify possession using the TLS handshake and accept a self-signed certificate only with an authorized key for that peer. Administrators MAY enroll overlapping replacement keys for a bounded rotation interval. Withdrawal SHALL terminate Sessions authenticated with the withdrawn credential and invalidate their tickets.

#### Scenario: A replacement key is pre-enrolled

- **WHEN** an explicitly authorized replacement key authenticates under the same peer ID
- **THEN** a new Session can use that credential without assigning a new logical ID

#### Scenario: An enrolled key is withdrawn

- **WHEN** the withdrawal takes effect while a matching Session holds unused tickets
- **THEN** the Session closes and the outstanding tickets cannot admit another Path

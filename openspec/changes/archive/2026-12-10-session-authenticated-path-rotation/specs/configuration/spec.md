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

### Requirement: Versioned TLS identity file

A v2 identity file SHALL begin with the ASCII line PATHCHORD-IDENTITY-V2 followed by a single PEM CERTIFICATE and a single unencrypted PKCS#8 PEM PRIVATE KEY. It SHALL use ML-DSA-65 and fit within 32 KiB. On Unix the private file SHALL deny group and other access. Enrollment and Egress publicKey SHALL represent the SHA-256 digest of the 1,952 raw public-key bytes as unpadded base64url.

#### Scenario: Identity key does not match its certificate

- **WHEN** a daemon loads a v2 identity whose private key belongs to another certificate
- **THEN** startup rejects the file before accepting or dialing a Path

### Requirement: Explicit credential overlap

Ingress MAY configure one distinct `nextPublicKey` alongside an Egress `publicKey` for v2. Egress MAY stage one distinct replacement Ingress fingerprint under an existing authorization. Promotion SHALL retain the logical identity and authorization state, withdraw the old fingerprint and clean up its Sessions and tickets.

#### Scenario: Promotion withdraws only the superseded credential

- **WHEN** Egress promotes the staged key under an enabled Ingress record
- **THEN** the replacement remains authorized and the old fingerprint can no longer authenticate or resume a Session

#### Scenario: The local Egress identity changes

- **WHEN** Egress starts with a replacement TLS identity and the explicitly supplied previous fingerprint matches its database
- **THEN** Egress rebinds the database to the replacement fingerprint while preserving enrolled Ingress records

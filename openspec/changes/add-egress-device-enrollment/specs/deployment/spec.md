# Device pairing and terminal exchange

## ADDED Requirements

### Requirement: Portable public pairing documents

Ingress and Egress SHALL exchange versioned device requests and connection cards through files and QR symbols with identical decoded bytes. Version 1 SHALL use a UTF-8 JSON object bounded to 16 KiB with integer `v` equal to 1, `kind` and `publicKey` containing the case-sensitive unpadded base64url SHA-256 digest of the raw ML-DSA-65 public key.

#### Scenario: Transfer a public identity

- **WHEN** a user exports a pairing file and QR for the same inputs
- **THEN** both decode to the same public document and neither discloses private key material

### Requirement: Strict pairing fields

A `request` SHALL additionally contain only `ingressId`. A `connection` SHALL additionally contain only `egressId` and a nonempty ordered `endpoints` array of host and port objects. IDs and endpoints SHALL pass existing role validators. Duplicate or unknown fields, malformed values and unsupported versions SHALL fail before any change.

#### Scenario: Headless enrollment

- **WHEN** an administrator imports a request using `pathchordctl enroll add --request-file`
- **THEN** the administrator reviews the exact device ID and independently verified fingerprint against the selected Egress before the existing explicit enrollment transaction

#### Scenario: Untrusted connection card

- **WHEN** a card contains a new fingerprint for an existing Egress ID
- **THEN** import reports the conflict and preserves the saved pin and running policy

### Requirement: Printable CLI QR generation

`pathchordctl identity request` and `pathchordctl enroll export` SHALL generate public documents from the local identity and selected active Egress respectively. Each SHALL support explicit `--file PATH` or `--qr`. QR output SHALL render a complete scannable symbol directly to stdout with four light modules of quiet zone on every edge.

#### Scenario: Export without a gateway

- **WHEN** Web Gateway is disabled and the user selects a public export command
- **THEN** local identity or local control data is sufficient to generate a file or QR without a browser

### Requirement: Printable QR terminal modes

Compact mode SHALL use printable Unicode block characters and spaces. `--ascii` SHALL use only number signs and spaces with two columns per module. Both SHALL support `--invert` and line separators without ANSI sequences, image protocols, labels or diagnostics in the symbol stream.

#### Scenario: SSH session without graphical support

- **WHEN** a user requests either public document with `--qr --ascii` in a sufficiently large terminal
- **THEN** the rectangular output can be scanned offline and decodes to the same document as file export

#### Scenario: Narrow terminal or excessive payload

- **WHEN** known terminal dimensions cannot fit the selected mode or one symbol cannot contain the document
- **THEN** the command fails with empty stdout and actionable stderr including file export and required dimensions when calculable

#### Scenario: Redirected public QR

- **WHEN** stdout is redirected with explicit QR mode
- **THEN** output preserves quiet space and fixed row widths and incompatible structured output or file flags fail before writing

### Requirement: Guided client enrollment

Android and desktop clients SHALL offer request display, file exchange, QR intake and manual entry. They SHALL preserve existing IDs, create stable unique IDs for new guided devices and require independent verification before trusting a new peer. No pairing artifact SHALL contain private identity material.

#### Scenario: Server card arrives first

- **WHEN** a user verifies a server card before Egress approves the device
- **THEN** the client can save a candidate, show its own request and distinguish authentication and Path readiness without implying approval

#### Scenario: Network timeout

- **WHEN** the test connection times out without an authenticated result
- **THEN** the client reports connectivity uncertainty without asserting an authorization denial

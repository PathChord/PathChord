# Ingress control plane changes

## MODIFIED Requirements

### Requirement: Authenticated MCP transports

MCP SHALL support local stdio with OS identity checks and an explicit grant,
and Streamable HTTP over HTTPS only. Only desktop requests with both a
loopback bind and a loopback peer MAY omit `Authorization`, granting only
`status:read`. All other HTTPS requests, including independent service
requests on loopback, SHALL require a per-client pre-shared key.
Proxy headers and session identifiers SHALL NOT grant access.

#### Scenario: Desktop loopback without credentials

- **WHEN** a loopback peer omits `Authorization` on a desktop loopback listener
- **THEN** it can query status and only discover tools permitted by `status:read`
- **AND** a write attempt returns HTTP 403

#### Scenario: Session ID alone

- **WHEN** a caller supplies only a session ID
- **THEN** the endpoint rejects the request

### Requirement: MCP credential validation

A supplied credential SHALL be a single `Authorization: Bearer <key>` header.
The server SHALL validate the key against its current grant before dispatch.
A malformed, duplicate, revoked or unknown credential SHALL fail even on
desktop loopback. Desktop keys SHALL remain valid until rotation, revocation,
listener shutdown or desktop exit. Service grants SHALL expire after one hour.
The endpoint SHALL NOT accept external issuer credentials or advertise
authorization server metadata.

#### Scenario: Invalid key on desktop loopback

- **WHEN** a caller sends an invalid key to the desktop loopback listener
- **THEN** the request returns HTTP 401 without falling back to read-only access

#### Scenario: Desktop listener restarts

- **WHEN** a client presents a desktop key after the listener restarts
- **THEN** the server rejects that key

#### Scenario: Expired automation token

- **WHEN** an independent service grant expires
- **THEN** the key no longer grants access

### Requirement: MCP request limits

The server SHALL reject Origin and session ID headers, and enforce finite
connection, concurrency, request size, request rate and failed authentication
limits before expensive work.

#### Scenario: Anonymous initialization on a trusted network

- **WHEN** a client initializes or lists tools without a key on a non-loopback desktop listener or any independent service listener
- **THEN** HTTP returns 401 with a Bearer challenge
- **AND** no MCP session or tool result is issued

#### Scenario: Wrong resource or revoked access

- **WHEN** a client presents a key from another host or a revoked or expired key
- **THEN** subsequent requests with that key receive 401
- **AND** presenting an earlier session ID cannot restore access

#### Scenario: Cross-client reuse

- **WHEN** a different authenticated client presents a session identifier
- **THEN** the server rejects access without revealing session contents

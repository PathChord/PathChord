# MCP management

## ADDED Requirements

### Requirement: Authenticated MCP transports

MCP SHALL support local stdio under an OS-verified user and explicit local
grant, and remote Streamable HTTP over HTTPS only. Every HTTP request to the
MCP endpoint SHALL require a valid bearer credential in the Authorization
header, including initialization, discovery, stream resumption and deletion.
No address, session identifier, proxy header or configuration switch SHALL
bypass authentication.

#### Scenario: Session ID alone

- **WHEN** a caller supplies only a session ID
- **THEN** the endpoint requires fresh authentication

### Requirement: MCP credential validation

Public OAuth metadata MAY identify the resource without management data.
Interactive clients SHALL use OAuth 2.1 authorization code with PKCE S256
and protected resource discovery. Automation SHALL support separately issued,
expiring, revocable per-client access tokens. The server SHALL validate issuer,
authenticity, resource audience, lifetime, client grant and revocation before
dispatch.

#### Scenario: Expired automation token

- **WHEN** an automation token expires
- **THEN** the token no longer grants access

### Requirement: MCP request limits

The server SHALL reject disallowed Origin values, bind sessions to the
authenticated principal and client, and enforce finite connection, concurrency,
request size, request rate and failed authentication limits before expensive work.

#### Scenario: Anonymous initialization on a trusted network

- **WHEN** a LAN or loopback caller initializes or lists tools without credentials
- **THEN** HTTP returns 401 with a Bearer challenge and protected resource metadata reference
- **AND** no MCP session or tool result is issued

#### Scenario: Wrong resource or revoked access

- **WHEN** a token targets another resource, expires or is revoked
- **THEN** subsequent requests receive 401 and existing streams cease delivering data
- **AND** presenting an earlier session ID cannot restore access

#### Scenario: Cross-client reuse

- **WHEN** a different authenticated client presents an active session identifier
- **THEN** the server rejects access without revealing session contents

### Requirement: Scoped agent operations

Both transports SHALL use shared typed management handlers. Effective access
SHALL intersect client scopes, current actor permissions, target ownership and
available capabilities. Discovery SHALL expose only permitted tools with typed
input and result schemas. Calls SHALL recheck authority at execution, including
after approval. Missing remote scope SHALL return HTTP 403 before execution.

#### Scenario: Permission lost after discovery

- **WHEN** an actor loses permission after discovery
- **THEN** execution fails even with cached tool metadata

### Requirement: MCP scope mapping

MCP SHALL enforce the scope matrix in the scenario below. Each listed
suffix forms a separate scope with the family name and a colon. Writes SHALL
also satisfy underlying command permissions and generation checks.

#### Scenario: Required scope matrix

- **WHEN** a client requests an operation in the following matrix
- **THEN** the service requires its listed scope and any underlying permissions

| Family | Suffixes | Operations |
| --- | --- | --- |
| status, metrics, logs | read | Health, capabilities, Session, Path, connections, traffic and bounded events |
| diagnostics | run | Health checks and repair recommendations |
| profiles | read, write | List, create, edit, clone, select and delete private profiles |
| nodes | read, write | Inspect, import, edit, delete, probe configured targets and set preferences |
| subscriptions | read, write | Inspect, add, edit, refresh and remove sources |
| routing | read, write | Explain decisions and manage ordered rules |
| dns | read, write | Inspect and edit resolver policy |
| geodata | read, write | Inspect versions, download and update datasets |
| enrollment | read, write | Inspect Egress associations and explicitly enroll devices |
| service | control | Start, stop and restart owned Ingress |
| system-proxy | write | Enable, disable and restore the system proxy |
| config | read, apply, rollback | Inspect, validate, preview, snapshot, commit and restore |

### Requirement: Agent approval modes

Read-only grants SHALL be the default. Assisted writes SHALL require one-time
local approval bound to actor, client, target, exact action and base generation.
Autonomous grants SHALL permit only explicitly delegated actions. Custom grants
SHALL specify the mode per operation. Repairs SHALL require the same permissions
as direct changes. No MCP grant SHALL allow editing grants, disabling audit,
executing arbitrary commands or exporting secrets.

#### Scenario: Read-only diagnosis

- **WHEN** a client with routing read access explains a destination
- **THEN** it receives the matched rule and decision without opening a connection
- **AND** an attempted rule edit fails without changing the draft or runtime

#### Scenario: Changed proposal

- **WHEN** an approved draft changes or the target generation advances
- **THEN** the old approval cannot authorize execution and a fresh review is required

### Requirement: Private and accountable management

MCP SHALL redact private keys, tokens, raw subscription URLs, private engine
documents and sensitive options from responses, errors, previews and logs.
Snapshots SHALL remain private and use opaque references. Imported labels and
events SHALL remain untrusted data. The service SHALL audit authentication,
denials, changes, confirmations and recovery with time, verified identity when
available, target, operation and outcome. Audit failure SHALL block new
mutations without preventing recovery.

#### Scenario: Failed subscription refresh

- **WHEN** an upstream error contains a credential-bearing URL
- **THEN** the client and audit history receive a sanitized failure without the URL

### Requirement: Transactional management and confirmed commits

MCP SHALL support isolated multi-edit drafts, full graph validation, redacted
impact previews, atomic version-checked configuration publication, runtime
verification and private snapshot restoration. Commit and restore SHALL require
the corresponding config scope and all affected resource permissions.
Retries with the same actor, request key and payload SHALL return the recorded
operation state without repeating side effects.

#### Scenario: Invalid draft edit

- **WHEN** validation fails for one edit
- **THEN** no edit in the draft is published

### Requirement: Remote recovery prerequisites

Before any remote operation that could interrupt connectivity, including
direct service, proxy, DNS and routing actions, the local supervisor SHALL
persist a recoverable snapshot and arm a 120-second deadline before applying.
The server SHALL reject changes without a safe recovery path and serialize conflicting
writes across adapters.

#### Scenario: Unavailable snapshot

- **WHEN** no safe snapshot is available
- **THEN** the service refuses the action before any side effect

### Requirement: Confirmation deadline

Only the initiating authorized client after successful
verification MAY confirm the exact transaction and resulting generation before
expiry. Failed verification or expiry SHALL trigger local restoration of prior
configuration, runtime and owned OS settings without client participation.
Recovery SHALL preserve unrelated external changes and report unresolved
conflicts locally. Restart SHALL never extend the deadline.

#### Scenario: Network loss after apply

- **WHEN** an agent loses connectivity and the deadline expires without confirmation
- **THEN** local recovery restores the prior state and records the outcome
- **AND** a late confirmation or retried apply cannot reinstate the expired change

#### Scenario: Confirmed change

- **WHEN** the initiating client confirms the verified generation before expiry
- **THEN** the service durably finalizes the change and disarms automatic restoration

#### Scenario: Supervisor restart

- **WHEN** the supervisor starts with an expired pending transaction
- **THEN** it resumes recovery before accepting conflicting mutations

### Requirement: Authenticated MCP node actions

The desktop MAY delegate probe and preference changes for an owned Ingress
to a remote MCP client only after authentication and a current explicit
`nodes:write` grant. The adapter SHALL preserve client attribution, require
the observed configuration generation and keep probes on configured targets.
The Web Gateway and other remote adapters SHALL remain excluded. Neither
a wire actor nor a claimed source SHALL grant access.

#### Scenario: Remote probe without write grant

- **WHEN** a remote read-only client directly calls a cached probe tool
- **THEN** the endpoint returns 403 and no probe starts

#### Scenario: Scoped preference

- **WHEN** an authenticated MCP client with node write access selects an eligible ordinary proxy at the observed generation
- **THEN** only ordering of already admitted candidates can change
- **AND** the same request through the Web Gateway remains denied

# Ingress control plane specification

**English** | [简体中文](spec.zh-CN.md)

## Purpose

Define the authoritative typed management service, local and optional web adapters, resource operations, authorization boundaries, and transactional mutation semantics used to operate PathChord.

## Requirements

### Requirement: Detailed control-plane contract

The control plane SHALL conform to the complete detailed contract below, including its envelope format, resource and operation registries, limits, error codes, and REST/SSE mappings. The requirements and scenarios supplement that contract without replacing its field definitions or failure semantics.

#### Scenario: Oversized local envelope

- **WHEN** a local request declares an envelope longer than 1 MiB
- **THEN** the service rejects it before allocating the JSON object.

### Requirement: Shared service and authenticated adapters

Every management adapter SHALL call the same typed command/query service and SHALL enforce its actor, capability, and redaction rules. Local management SHALL use OS-protected Unix sockets on Linux and FreeBSD or Named Pipes on Windows. The optional Web Gateway SHALL be disabled by default and isolated from Transit and Egress data Paths; a non-loopback bind SHALL satisfy the detailed protected-transport, token, origin, rate-limit, and audit requirements.

#### Scenario: Console assets do not authorize API access

- **WHEN** a client loads the console and then makes a REST or SSE request
- **THEN** that request still passes the actor and capability checks; serving static assets grants no API access.

### Requirement: Scoped atomic and idempotent mutations

Mutations SHALL require an expected generation in their owning scope or an explicitly authorized force capability, SHALL publish no partial change on conflict, and SHALL be idempotent by `(actor.id, request_id)` according to the detailed retention contract.

#### Scenario: Stale mutation generation

- **WHEN** a mutation supplies a stale expected generation without an authorized force capability
- **THEN** the service returns `GENERATION_CONFLICT` and publishes no partial mutation.

#### Scenario: Request identifier replay

- **WHEN** an actor repeats a request with the same request identifier while the original idempotency record is retained
- **THEN** an identical canonical body receives the original response, while a changed canonical body returns `IDEMPOTENCY_CONFLICT`.

### Requirement: Bounded typed resource queries

Queries SHALL expose stable resource identities, typed fields, owning generations or revisions, and bounded pagination, filtering, and deterministic sorting. Unknown query or filter keys, unsupported sort fields, invalid page tokens, and out-of-range page sizes SHALL return `VALIDATION_FAILED`. Label/tag mutations SHALL preserve the ownership of source, observation, quota, and hard-state fields.
Session queries and events SHALL expose the same typed Path-pool planning state.

#### Scenario: Unknown list query field

- **WHEN** a list request includes an unregistered query field
- **THEN** the service rejects the request with `VALIDATION_FAILED` instead of ignoring the field.

#### Scenario: Inspect an idle Session Path pool

- **WHEN** an authorized client reads a Session that has no active business connections
- **THEN** its list/detail representation exposes the common minimum, requested baseline, effective baseline, current demand target, ready and usable counts, and typed baseline shortfall under the observation contract

#### Scenario: A Path baseline changes without a health transition

- **WHEN** the current bounded target, usable count, runtime clamp, or dominant baseline-shortfall reason changes while the Session remains active
- **THEN** the shared observation service makes the new values queryable and emits `session.changed` with the same planning semantics instead of suppressing the change because health is unchanged

#### Scenario: An event client recovers outside the replay window

- **WHEN** an authorized SSE client reconnects with an unavailable `Last-Event-ID`
- **THEN** its complete recovery snapshot includes current Session Path-pool planning fields before later deltas under the existing bounded replay and generation contract

### Requirement: Durable subscription control decisions

Subscription mutations SHALL atomically commit their decision and configuration generation before releasing or draining source visibility. API enable, disable, delete, and explicit re-creation decisions for a declared Subscription SHALL remain authoritative across reload and restart while its declaration is unchanged. Failed refreshes SHALL retain the last successful snapshot, and deletion SHALL drain nodes imported solely from that source.

#### Scenario: Reload preserves an administrative disable

- **WHEN** a declared Subscription is disabled through the API and the unchanged declaration is reloaded
- **THEN** the Subscription remains disabled rather than being re-enabled by that declaration.

### Requirement: Egress-owned authorization and cleanup

Authorization management SHALL remain Egress-local, use its owning durable store, and fail closed when its durable audit write cannot complete. Disable and revoke SHALL reject new handshakes and terminate matching live resources; revoke SHALL be terminal for that record identity, and deletion SHALL wait for cleanup. Authorization and system-proxy mutations SHALL return the detailed non-negative cleanup summary.

#### Scenario: Ingress gateway cannot administer Egress authorization

- **WHEN** the Web Gateway is attached to the Ingress dispatcher
- **THEN** it omits `/api/v1/authorizations*` rather than exposing Egress authorization operations as an Ingress capability.

#### Scenario: Revocation terminates live resources

- **WHEN** an authorization is revoked successfully
- **THEN** new matching handshakes are rejected and matching Paths, Sessions, Streams, UDP Associations, and target connections are terminated with the cleanup outcome reported.

### Requirement: Local request stages are time-bounded

Unix socket and Named Pipe adapters SHALL bound prefix reads, payload reads, dispatch and response writes. A deadline SHALL close the connection, release its permit and emit a sanitized diagnostic. A deadline before durable commit SHALL publish no mutation. A lost response after commit SHALL allow idempotent recovery at the original endpoint.

#### Scenario: A client sends a partial length prefix

- **WHEN** a local client stops sending before a complete canonical length prefix arrives
- **THEN** the adapter times out and releases the concurrency slot without blocking later management requests

#### Scenario: Mutation response is lost after commit

- **WHEN** the service durably commits a mutation and response delivery fails
- **THEN** the client can inspect the resource or replay the same request, including its original generation precondition, to the same endpoint and recover the outcome without applying a second change

### Requirement: Local resource exhaustion is typed

The local control service SHALL report `RESOURCE_LIMIT` for bounded request, pending-work, or concurrency exhaustion. It SHALL include a retry hint where the operation is retryable and SHALL NOT silently queue unbounded requests.

#### Scenario: All control request permits are occupied

- **WHEN** a new client exceeds the global control request limit
- **THEN** the service rejects the request with a typed resource-limit response and preserves the existing requests

### Requirement: Runtime resource limits do not create hidden fallback

Ingress SHALL distinguish resource-limit failures from target failures and policy failures. A resource-limit result SHALL not silently switch a flow to direct routing or an unrelated Proxy rule.

#### Scenario: Egress target connection capacity is exhausted

- **WHEN** a pre-admission Egress open returns `RESOURCE_LIMIT`
- **THEN** Ingress tries another compliant Egress candidate in the captured generation when available, otherwise returns the typed retryable error

### Requirement: Subscription User-Agent persists through control operations

The subscription control API SHALL accept and return the configured User-Agent and persist it across restart. Legacy subscriptions without the field SHALL retain their management decisions and use the default User-Agent.

#### Scenario: A managed subscription is restarted

- **WHEN** a client creates a subscription with a valid User-Agent and Ingress restarts
- **THEN** subsequent control reads and refreshes retain that value

### Requirement: Unix control socket group access

The Unix control server SHALL set its control socket mode to `0660` and keep its lifetime lock owner-only. Packaged Unix services SHALL use `pathchord:pathchord` for the control socket and its runtime directory, and mode `0750` for that directory. Socket access SHALL grant local management privileges through the existing local adapter. Private state directories SHALL remain owner-only.

#### Scenario: A local operator is a service group member

- **WHEN** an operator in the `pathchord` group starts a new login session and runs `pathchordctl` against a packaged Unix service
- **THEN** the operator can connect to the control socket and use local management operations without elevating privileges.

#### Scenario: A local operator is outside the service group

- **WHEN** an unprivileged operator outside the `pathchord` group attempts to connect to the packaged Unix control socket
- **THEN** the operating system denies access.

### Requirement: Independent subscription publication

Ingress SHALL fence deleted or disabled sources immediately, revalidate re-enabled sources, and retain pending publication across unrelated edits. Each ready source SHALL publish independently of other fetches. Removed static nodes SHALL leave the live inventory and release capacity.

#### Scenario: A subscription changes during asynchronous work

- **WHEN** the source is deleted while its cache is loading
- **THEN** the stale result is discarded and the daemon continues serving other traffic

#### Scenario: An edit overlaps publication

- **WHEN** a node edit changes the control generation while an enabled subscription is prepared
- **THEN** the worker revalidates and publishes the current source without requiring a manual refresh

### Requirement: Subscription static node conflicts

Ingress SHALL report non-draining imports rejected because a declared node owns their ID in the source's `static_node_conflict_count`. It SHALL exclude those imports from `imported_node_count` and preserve the declared node's metadata and health.

#### Scenario: A subscription contains a single colliding node

- **WHEN** the subscription publishes one node with the same ID as a declared node
- **THEN** the subscription list reports one static node conflict and zero imported nodes, and the declared node retains its own observation

### Requirement: Durable subscription cache ownership

Ingress SHALL restore cached nodes only with evidence that the current subscription instance owns that publication. Deletion SHALL invalidate the previous instance's receipt.

#### Scenario: Recreation while the provider is offline

- **WHEN** an administrator deletes and recreates a subscription with identical settings and the provider cannot refresh
- **THEN** previously cached nodes cannot admit new traffic

### Requirement: Legacy cache conflict reporting

Ingress SHALL preserve the configured subscription settings and report `cache_metadata.cache_diagnostic` as `cache_path_conflict` in `subscriptions.list` for each persisted conflicting owner.

#### Scenario: The operator resolves a legacy collision

- **WHEN** removal or reconfiguration leaves only one owner of a previously shared cache
- **THEN** the remaining owner resumes normal cache handling subject to receipt verification and no longer reports the conflict

### Requirement: Authorized local runtime queries

The local Ingress service SHALL support the following list and detail operations
through the versioned management envelope. Both operations in each pair SHALL
require the indicated service-assigned capability before lookup. Detail requests
SHALL carry exactly the named identity fields as nonempty strings using the
corresponding list row's spelling.

#### Scenario: Operation and capability registry

- **WHEN** a local client selects a listed resource family
- **THEN** the service enforces the corresponding operation, key and capability mapping.

| List operation | Detail operation | Detail body fields | Capability |
| --- | --- | --- | --- |
| `sessions.list` | `sessions.get` | `session_id` | `status:read` |
| `metrics.paths` | `paths.get` | `session_id`, `path_id` | `metrics:read` |
| `metrics.streams` | `streams.get` | `session_id`, `stream_id` | `metrics:read` |
| `listeners.list` | `listeners.get` | `id` | `listeners:read` |
| `subscriptions.list` | `subscriptions.get` | `id` | `status:read` |

#### Scenario: Capability check precedes disclosure

- **WHEN** an authenticated actor lacks the required capability for a list or detail
  request, even if the client requests that capability
- **THEN** the service returns `CAPABILITY_DENIED` without disclosing existence,
  counts, resource fields or continuation tokens.

#### Scenario: Session scopes a child identity

- **WHEN** two Sessions contain the same Stream ID and an authorized caller supplies
  one Session ID and that Stream ID
- **THEN** the service returns the single matching Stream under that Session.
- **AND** a Path lookup likewise matches both the Session and Path IDs.

#### Scenario: Invalid and missing identities

- **WHEN** an authorized detail request omits a required field or supplies an
  extra, empty or incorrectly typed field
- **THEN** the service returns `VALIDATION_FAILED`.
- **AND** a valid identity absent from the selected snapshot returns `NOT_FOUND`
  without searching another Session or substituting a configured resource.

### Requirement: Bounded runtime resource views

All five local runtime lists SHALL follow the common typed filter, sort, pagination
and validation rules. Each successful detail query SHALL return one resource in
`result` with its list fields, owning generation or revision, and the same
authorization and redaction rules. Path and Stream rows SHALL use the respective
observability views, retaining snapshot freshness and scope.

#### Scenario: Equal sort keys span pages

- **WHEN** an authorized caller pages through an unchanged snapshot with equal
  sort keys
- **THEN** deterministic ties use the full identity, including the owning Session
  for Paths and Streams, and each matching row appears once.
- **AND** the default page has at most 100 items, the last token is null and
  a requested size above 1000 returns `VALIDATION_FAILED`.

#### Scenario: Detail beyond the first page

- **WHEN** a resource exists outside the first list page and the client requests
  its exact identity
- **THEN** the service resolves it independently of page position and returns
  observations from one snapshot, retaining unknown and stale measurements.
- **AND** listener authentication and subscription details expose no credentials,
  raw provider URLs or private engine documents.

### Requirement: Private Android management

Android management SHALL use the shared typed service with actor, capability, generation, idempotency and redaction checks. It SHALL expose profile activation, public identity fingerprint, subscription refresh, eligible node selection, latency checks, connection summaries and traffic counters to the hosting app without opening a management port. Observation queues SHALL be bounded. Explicit peer verification and enrollment SHALL remain mandatory for Egress use.

#### Scenario: Stale selection after subscription refresh

- **WHEN** a refresh removes a node before a pending selection using the old generation
- **THEN** selection fails without changing routing and the UI can retrieve the new eligible set.

#### Scenario: Observe an active connection

- **WHEN** the user views connections, traffic and probe outcomes
- **THEN** current summaries are available without private keys, provider credentials or complete engine documents.

#### Scenario: Operate without Egress

- **WHEN** a valid profile uses only direct and ordinary Transit Proxy routes
- **THEN** the user can start capture and manage subscriptions without enrolling an Egress.

### Requirement: Android physical network usage and policy feedback

The app SHALL expose requested and effective mode, per-network sent and received transport bytes, metering and roaming status, remaining allowance, standby and promotion state, and reasons for restrictions. It SHALL distinguish these counters from TUN payload and carrier billing. Controls SHALL disclose cellular charges before opt-in and permit returning to system default.

#### Scenario: An idle reserve uses maintenance traffic

- **WHEN** only heartbeat and required control bytes cross the cellular reserve
- **THEN** cellular usage increases while application payload remains unchanged and the UI reports the reserve as standby.

#### Scenario: A peer or device lacks required support

- **WHEN** simultaneous networks or bilateral restrictions cannot be provided
- **THEN** the client reports unavailable protection and the effective mode without silently enabling aggregation or opening a forbidden route.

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

### Requirement: Device evidence and actionable enrollment results

Authorized Egress reads SHALL distinguish enrollment state, current activity and rotation. Detail SHALL expose the primary and optional staged public fingerprints with separate authenticated Session and Path counts and freshness. CLI and Console SHALL distinguish duplicate registration, conflicting identity, revoked records and stale generation using sanitized reasons. Existing manual commands and generation checks SHALL remain available.

#### Scenario: Staged identity not observed

- **WHEN** activity is confirmed only for the original key
- **THEN** the replacement is shown without confirmed activity even when aggregate counts are positive

#### Scenario: Missing activity source

- **WHEN** the runtime cannot supply current activity
- **THEN** authorization remains visible to permitted readers and activity is unknown

#### Scenario: Already assigned ID

- **WHEN** a different fingerprint is submitted for an enrolled ID
- **THEN** the operation reports an identity conflict without changing the record or exposing protected request fields

### Requirement: Egress device administration and key review

The Egress Console SHALL support device search, registration, connection card export, enable, disable, revoke, cleanup-aware deletion and key rotation.

#### Scenario: Review a device

- **WHEN** an authorized administrator selects a device
- **THEN** the Console separates authorization, connection evidence and rotation controls and shows cleanup impact before withdrawal

### Requirement: Egress key actions

Egress SHALL support local stage, promote and cancel operations and authenticated POST actions at `/api/v1/authorizations/{ingress_id}/stage-key`, `promote-key` and `cancel-key` under the same record path. Writes SHALL enforce authorization capability, generation, idempotency and durable audit. Ingress SHALL expose none of these administrative operations.

#### Scenario: Promotion without fresh proof

- **WHEN** a staged key has no confirmed current Session
- **THEN** interactive promotion requires explicit offline impact acknowledgment bound to the reviewed key and generation while deliberate local unattended promotion retains its explicit confirmation flag

#### Scenario: Review superseded

- **WHEN** a replacement changes after review
- **THEN** the old confirmation cannot promote or cancel the newer key

### Requirement: Isolated optional invitation exchange

Egress SHALL keep remote pairing disabled by default and separate bounded HTTPS submission and receipt operations from administration. Creation, cancellation and approval SHALL require authorized administrators. Invitations SHALL carry a verified target connection card, HTTPS exchange address and one-time secret. Secrets SHALL stay out of logs, URLs, ordinary exports and process arguments.

#### Scenario: Remote request

- **WHEN** an invited device submits its public request
- **THEN** it receives a scoped status receipt without management access or automatic approval

### Requirement: Private terminal invitation display

`pathchordctl enroll invite --qr` SHALL support the same printable compact, ASCII and inverted modes only on an explicit interactive terminal.

#### Scenario: Redirected invitation

- **WHEN** invitation display is redirected
- **THEN** the CLI refuses before creating an invitation or printing a secret

### Requirement: Independent connection evidence

Clients SHALL distinguish local service or VPN activity, capture scope, target availability and observed flow decisions. They SHALL limit detail to authorized observations and SHALL NOT infer routing from a running service or a ready Path.

#### Scenario: Direct VPN with no Session

- **WHEN** a direct-only profile starts VPN capture without an Egress
- **THEN** Overview shows active capture and direct routing without a remote connection claim or enrollment warning

#### Scenario: Partially available target

- **WHEN** two of three Paths to a target are ready and no flow observation is available
- **THEN** the client shows two ready Paths for that target and leaves actual flow routing unknown

### Requirement: Console capability discovery

GET `/api/v1/capabilities` SHALL apply the same authentication, origin and rate constraints as other management reads. The result SHALL expose the service `role`, opaque gateway instance `context`, and permitted `reads` and `writes`. The server SHALL reauthorize each operation independently. A write grant alone cannot establish platform support or interactive ownership.

#### Scenario: Service or identity changes

- **WHEN** the client changes credentials or receives a different context identifier
- **THEN** old resource values and late responses cannot populate the next view

#### Scenario: Legacy service

- **WHEN** capability discovery is unsupported
- **THEN** the client attempts only status and does not expose mutation controls

### Requirement: Scoped Console observations

The authenticated Console SHALL request resources by role and grant, update each panel independently and expose last success and freshness. It SHALL invalidate inaccessible data on access loss, reject responses from prior contexts and preserve same-context editor drafts during observation refresh.

#### Scenario: Egress administration

- **WHEN** an authorized Egress operator opens Overview
- **THEN** Sessions, Paths, capacity and authorization management are reachable without requesting Ingress resources

#### Scenario: Resource timeout

- **WHEN** a capacity read times out during a successful Session refresh
- **THEN** Sessions update, capacity remains visibly stale with its last success time or unknown without history, and retry is available

#### Scenario: Principal changes

- **WHEN** an earlier request returns after a token change
- **THEN** no protected values from the previous principal appear in the new view

#### Scenario: Realtime channel ends

- **WHEN** the event stream ends normally or with an error
- **THEN** the Console marks updates interrupted, retries with bounded backoff and requires fresh reads before clearing affected stale states

### Requirement: Deliberate administrative changes

The Console SHALL show target and consequences before subscription deletion, authorization disable, revoke or deletion. It SHALL distinguish terminal revocation, show returned cleanup results and enforce server-side permissions and eligibility.

#### Scenario: Incomplete cleanup

- **WHEN** revocation succeeds with outstanding cleanup
- **THEN** the record shows revocation and pending cleanup and deletion remains unavailable until eligible

### Requirement: Android activation review and draft recovery

Android SHALL review all pending changes to a running VPN together from every activation entry point. It SHALL bind confirmation to the reviewed selection, preserve edits across rotation and offer recovery specific to the failed operation.

#### Scenario: Pending profile and application selection

- **WHEN** profile A is running, B is imported and the user applies an application selection
- **THEN** review identifies A and B, scope, rule changes and interruption before restart and cancellation keeps A running

#### Scenario: Consent outlives review

- **WHEN** a reviewed revision changes before consent returns
- **THEN** the app requires another review before using the changed selection

#### Scenario: Rotation and discarded edits

- **WHEN** the user rotates while editing a rule and then navigates back
- **THEN** the draft survives rotation and the user can cancel its discard

#### Scenario: Selected application disappears

- **WHEN** activation fails because a selected package was removed
- **THEN** the app reports actual VPN state and offers a direct action to repair application scope

### Requirement: Local node actions

Local preference and probe operations SHALL require nodes:write and the observed configuration generation. Preferences SHALL only reorder admitted ordinary proxy candidates.

#### Scenario: Probe policy absent

- **WHEN** no probe target has been configured
- **THEN** requesting a probe fails without opening a connection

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
| listeners | write | Edit listeners in the active desktop directory |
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

### Requirement: Runtime ordinary Proxy rule views

The control plane SHALL expose each ordinary Proxy rule that does not select an Egress with a stable identifier, display name, ordered eligible members, current automatic selection, active pin if any, observed configuration generation, and redacted availability state.

#### Scenario: Rule inventory

- **WHEN** an authorized client requests runtime Proxy rule selections
- **THEN** the response includes the rule state and eligible member node IDs without credentials or private subscription data

#### Scenario: Empty or unavailable rule

- **WHEN** a rule has no eligible members or its pinned member becomes unavailable
- **THEN** the rule reports the typed unavailable state and does not route new flows to the invalid pin

### Requirement: Pin and unpin ordinary Proxy rules

The control plane SHALL provide generation-checked operations to pin an ordinary Proxy rule to one eligible member or clear its pin and restore automatic selection.

#### Scenario: Pin an eligible member

- **WHEN** a client with nodes:write submits a rule ID, eligible node ID, observed generation, and idempotency key
- **THEN** the service atomically records the pin, applies it to new flows matched to that rule, emits an audit event, and returns the new generation

#### Scenario: Unpin a rule

- **WHEN** a client with nodes:write submits a rule ID with a null node ID at the observed generation
- **THEN** the service clears the override, resumes automatic selection for subsequent new flows, and leaves existing Sessions and Streams unchanged

#### Scenario: Stale or invalid pin

- **WHEN** the observed generation is stale, the rule is missing, or the node is not an eligible member
- **THEN** the operation fails with a typed conflict or eligibility error and leaves the prior runtime selection unchanged

### Requirement: Runtime override lifetime

A Proxy-rule pin SHALL affect only new flows matched to the rule, SHALL take precedence over ordinary Proxy member choice, and SHALL be cleared when the referenced rule or node is removed, administratively disabled, or no longer admitted.

#### Scenario: Existing flow during pin

- **WHEN** an operator pins a rule while a matching Session or Stream is active
- **THEN** the active traffic keeps its existing assignment and only later flows use the pin

#### Scenario: Service restart

- **WHEN** the service restarts with any temporary rule pin
- **THEN** the pin is discarded before new matching flows are accepted, the rule returns to automatic selection, and the cleared reason is observable to management clients

#### Scenario: Runtime invalidation before restart

- **WHEN** the pinned node is removed, administratively disabled, or no longer admitted while the service remains running
- **THEN** the pin is cleared, the rule returns to automatic selection, and the reason is observable to management clients

### Requirement: Managed adapters and accountability

Local control, the management UI data adapter, and authenticated desktop MCP SHALL use the same typed Proxy-rule list, pin, and unpin handlers with nodes:read or nodes:write authorization, generation checks, idempotency, redaction, and audit behavior.

#### Scenario: Read-only inspection

- **WHEN** a client has nodes:read but not nodes:write
- **THEN** it can inspect rule candidate membership and active pins but a pin or unpin call is denied before mutation

#### Scenario: MCP write scope

- **WHEN** an authenticated MCP client with nodes:write invokes the rule pin or unpin operation
- **THEN** the call is attributed to that client and follows the same approval and recovery policy as other runtime writes

### Requirement: Established-flow path provenance

The control plane SHALL expose bounded provenance for each authorized established connection and Stream, including its Session, active Path identifiers, selected node, matched routing rule, and the rule and runtime reasons that admitted those Paths.

#### Scenario: Inspect an established flow

- **WHEN** a client with connections:read or routing:read requests an active flow
- **THEN** the response identifies the current Session and Path IDs, selected node, matched rule, selection mode, and redacted reason fields without exposing destinations or credentials

#### Scenario: Path changes during a flow

- **WHEN** a Session adds, removes, or replaces a Path while a flow remains active
- **THEN** the observation records the bounded current Path set and a timestamped transition reason, while preserving the flow's existing route assignment semantics

### Requirement: Proxy-rule operation contract

The Proxy-rule API SHALL expose typed list, get, pin, and unpin operations with bounded payloads, generation checks, request-key idempotency, and redacted audit records.

#### Scenario: Operation and response schema

- **WHEN** a client calls `proxy_rules.runtime_list`, `proxy_rules.runtime_get`, `proxy_rules.pin`, or `proxy_rules.unpin` through local control, REST, or authorized MCP
- **THEN** pin requests contain `rule_id`, `node_id`, `observed_generation`, and `request_key`, unpin requests omit the node or set it null, and responses contain `rule_id`, `selected_node_id` or null, `selection_mode` (`automatic` or `pinned`), `generation`, and optional `cleared_reason`

#### Scenario: Rule membership and replay safety

- **WHEN** a pin is requested for Direct, Egress, Transit Proxy, a disabled node, or a node outside the compiled rule candidate set, or a request key is reused with a changed payload
- **THEN** the service returns a typed eligibility or conflict error without changing state, while an identical request key returns the recorded result without repeating side effects

### Requirement: Reviewed Web Egress additions

GET /api/v1/egresses returns the public device request, saved servers and revision. POST /api/v1/egresses accepts the original connection card string, revision and explicit verification. Standalone Ingress SHALL gate Egress additions on bearer authentication and explicit resource permission, check the source revision and validate the resulting graph without exposing private provider data.

#### Scenario: Reviewed Web Egress additions review

- **WHEN** an operator adds an independently verified Egress
- **THEN** existing rules and identity remain unchanged and activation requires applying the configuration

### Requirement: Single desktop management target

Desktop MCP SHALL omit profile creation, cloning, listing, deletion and selection. Listener edits SHALL require listeners:write in addition to transaction permissions.

#### Scenario: Discover desktop tools

- **WHEN** a fully authorized actor requests tool discovery
- **THEN** all configuration operations target the same local graph and no profile management tools are returned

### Requirement: Public rule names

The Web rule editor SHALL accept Unicode display names through the `pathchord.io/display-name` annotation while retaining the existing identifier grammar and protecting all other annotations.

#### Scenario: Rename an existing Web rule

- **WHEN** the user saves a new display name on an existing rule
- **THEN** the resource ID, private annotations and labels remain intact

### Requirement: Shared role-local management

The CLI SHALL provide complete management through role-local controls. Desktop, Android and role Web surfaces SHALL provide applicable daily source management, synchronization, public identity review, diffs and conflict resolution. Android SHALL support these independently. All surfaces SHALL enforce existing local actor, capability, generation, redaction and retry controls. A Web surface SHALL NOT read host private keys or invoke arbitrary Agent operations.

#### Scenario: Independent Android review

- **WHEN** an Android operator joins a source and selects an unsigned Egress public key
- **THEN** the device can inspect its fingerprint, approve locally, review a resource conflict and synchronize without another management client.

#### Scenario: Browser requests a signature

- **WHEN** a role Web operator submits a change needing a signature
- **THEN** the browser can expose a review request to a trusted signing client but receives no host key access or unrestricted signing function.

### Requirement: Explicit invitation and trust bootstrap

Clients SHALL support manual setup, QR codes including printable terminal output, deep links and invitation files. They SHALL exchange short-lived single-use invitations for individually revocable device Tokens subject to issuer dependencies and require independent local confirmation of initial Owner and optional Recovery Key fingerprints. An invitation SHALL NOT enable automatic trust. Without a verified root the client SHALL allow manual review and prohibit automatic trust.

#### Scenario: Valid invite with unconfirmed root

- **WHEN** the client redeems an invitation carrying an unfamiliar Owner and a known checkpoint
- **THEN** it retains the checkpoint as a proposed baseline, requires local verification and grants neither device authorization nor automatic signature acceptance from redemption alone.

### Requirement: Independent local operations

Clients SHALL distinguish Apply, Commit, Sign and Push. They SHALL support offline commits with unique IDs, offline signing of available content, persistent cancellable unsent queues and explicit review of diffs. They SHALL fetch first on reconnect, reconcile before publication and require fresh signatures for changed content. Automatic signing SHALL default off and be opt-in per source and type for explicitly user-edited ordinary configuration only.

#### Scenario: Unsaved remote progress

- **WHEN** a pending local commit survives restart and its remote base has advanced
- **THEN** the client fetches the new state before pushing and resolves conflicts without silently reusing a previous signature.

#### Scenario: Agent refuses a request

- **WHEN** the selected signing Agent declines or is unavailable
- **THEN** the request stays pending without silently publishing a signed result or switching to unsigned publication.

#### Scenario: Background change

- **WHEN** an API, MCP, file watcher, merge or inbound update changes a resource
- **THEN** automatic signing does not run and identity or administrative signing always requires explicit human approval.

### Requirement: Source-local policy and ownership

Each source SHALL persist independent filters, direction, transport, interval, credential classes, signing and trust policies locally. A fetched edit SHALL NOT propagate to another source by default. Detaching SHALL present separate configuration and grant choices with an impact preview and preserve permanent revocations.

#### Scenario: Two writable sources

- **WHEN** a local resource matches two writable sources without a saved destination decision
- **THEN** the operator chooses one or more destinations and can remember the selection locally without granting additional Token permissions.

#### Scenario: Detach defaults

- **WHEN** an operator confirms removal with default choices
- **THEN** exclusive configuration becomes local with its credentials, the source's grants disappear, other sources remain intact and no upload is initiated.

### Requirement: Direction and publication controls

Each source SHALL support pull, push, bidirectional and manual operation. Push-only reconciliation SHALL NOT import remote resources into the active graph. Manual sources SHALL require explicit transfers. Every publication SHALL recheck destination and Token scope. The CLI SHALL distinguish fetching, merging, restoring, committing, signing and pushing.

#### Scenario: Restored remembered destination

- **WHEN** a remembered upload destination no longer allows writes
- **THEN** the client retains the queued change and reports the restriction without redirecting it to another source.

### Requirement: Local synchronization capabilities

Both roles SHALL enforce `sync:read` for redacted inspection, `sync:write` for transfers and queue edits, `sync:admin` for source administration and `sync:trust` for trust roots and approval decisions. Underlying resource permissions SHALL remain mandatory. Egress SHALL expose `authorizations.remove_source` with `authorization:write` to remove one grant without removing the whole source.

#### Scenario: Operator can transfer but cannot delegate trust

- **WHEN** a caller with only synchronization write permission requests automatic peer approval or a new signing root
- **THEN** the role rejects the request without changing policy, even if a remote Admin Token is available.

#### Scenario: Remove one grant

- **WHEN** an authorized Egress operator uses `remove-source` on a grant with current authorization generation
- **THEN** Egress audits the mutation, reports the effective state and cleanup and preserves unrelated grants and the source binding.

### Requirement: Revocation target selection

Egress SHALL require `authorization:write` for `authorizations.revoke` and `authorizations.revoke_key`. The former SHALL target the device record. The latter SHALL require an exact fingerprint associated with that device. Both SHALL verify the reviewed target set against the authorization generation and report durable audit and cleanup outcomes.

#### Scenario: Rotation changed after preview

- **WHEN** the staged fingerprint changes between approval and execution of a device-wide or key-specific revocation
- **THEN** the stale mutation fails without denying the newly staged identity and requires fresh review.

### Requirement: Generation-checked synchronization mutations

Source, trust-policy, review and queue mutations SHALL use a durable `sync` generation and the existing actor-bound idempotency rules. Cross-store operations SHALL carry one `sync` expectation in the existing envelope and an actor-bound `preview_id` in the body referencing the exact action and all affected generations. Clients SHALL persist a recoverable decision across stores and withhold completion until all affected owners durably acknowledge it.

#### Scenario: Grant changed after detach preview

- **WHEN** an affected authorization generation advances before detach starts
- **THEN** the role rejects the stale preview without modifying source ownership, configuration or grants.

#### Scenario: Configuration changed after localization preview

- **WHEN** a localization request has the correct sync generation but a stale captured configuration generation
- **THEN** the role reports `GENERATION_CONFLICT` with HTTP 409 on REST, leaves every store unchanged and requires a fresh preview.

#### Scenario: Retry after a lost response

- **WHEN** an authorized caller repeats an identical committed action with the original preview and request IDs
- **THEN** the role returns the recorded outcome without applying it again or requiring a new preview for the same result.

#### Scenario: Interrupted detach

- **WHEN** a restart interrupts detach after one owner commits
- **THEN** the role isolates affected records until it completes the recorded operation idempotently or enters recovery review without restoring revoked access.

### Requirement: Persisted source preconditions

A preview affecting configuration SHALL bind the persisted source revision, file membership and affected file digests to its `preview_id`. The role SHALL recheck these under the source transaction lock before committing any change, including edits pending reload or restart. A stale preview SHALL fail without partial writes.

#### Scenario: Persisted edit awaiting activation

- **WHEN** an external edit changes a source file after a detach or localization preview but the active generation remains unchanged
- **THEN** the operation reports `GENERATION_CONFLICT` before any write, preserves the edit and requires a fresh preview.

### Requirement: Sync invitation isolation

Sync invitations SHALL carry a versioned kind distinct from Egress enrollment, include the issuer's known trusted checkpoint when available and identify an unverified baseline. Importers SHALL reject the wrong type before exchange. Deep links SHALL carry only non-secret locators, with the one-time secret supplied separately. Terminal QR output SHALL require interactive display before issuance.

#### Scenario: Invitation misrouted or redirected

- **WHEN** the sync importer receives a pairing invitation or CLI output is redirected during creation of a terminal QR invitation
- **THEN** the client rejects the operation before redemption or issuance and discloses no secret.

#### Scenario: Server-only invitation without a verified baseline

- **WHEN** a server-only invitation has no independently verified baseline
- **THEN** the recipient displays that limitation and preserves any higher locally accepted checkpoint.

### Requirement: Independent destination outcomes

Clients SHALL track delivery and review per destination, report partial success as a nonzero CLI result and preserve successful receipts. Cancellation SHALL apply only to unsent work. Uncertain outcomes SHALL require reconciliation before retry or reporting cancellation.

#### Scenario: Mixed delivery outcomes

- **WHEN** one Namespace accepts a commit, one refuses access and a third times out
- **THEN** the client retains the accepted publication, reports each outcome and reconciles only unresolved destinations without cross-server rollback.

### Requirement: Ownership-aware configuration commands

Existing configuration commands SHALL resolve ownership before editing. Clients SHALL reject duplicate creation and direct adoption of sync-owned resources. For sync-owned resources, patch and confirmed delete SHALL create uncommitted edits without implicit publication. `sync.localize` SHALL require `sync:write` and underlying resource permissions to transfer selected resources to local ownership without changing identity trust or deleting remote data.

#### Scenario: Synchronized patch and delete

- **WHEN** the client patches a sync-owned resource and then declines a proposed deletion
- **THEN** the patch remains uncommitted, the resource remains present and neither change has been published.

#### Scenario: Explicit deletion

- **WHEN** a user confirms a validated deletion of a sync-owned resource
- **THEN** the workspace records an uncommitted deletion and no remote tombstone is published by the edit alone.

#### Scenario: Bulk adoption contains a sync-owned entry

- **WHEN** an operator attempts to adopt a sync-owned resource directly or through `config adopt --all-from`
- **THEN** the command refuses before modifying files and directs the user to `sync localize`.

#### Scenario: Localize shared configuration

- **WHEN** an authorized operator explicitly localizes a sync-owned Egress
- **THEN** its content and local credentials survive, its sync links are removed, grants are not converted, permanent denials persist and other resources retain their source bindings.

#### Scenario: User file associated with a remote source

- **WHEN** a user adopts an eligible user-owned declaration that also matches a remote resource
- **THEN** the client preserves its source associations and applies normal adoption rules without requiring localization.

#### Scenario: Managed resource beside a single file

- **WHEN** an operator patches a sync-owned database resource with a single user configuration file selected
- **THEN** the client validates and stages the database edit while leaving the selected file read-only.

### Requirement: Explicit link control

Clients SHALL persist each explicit unlink by Namespace UUID and Resource UUID locally across migration and Epoch changes. A match SHALL suppress automatic association and delivery. Only a manually reviewed `sync.link` with `sync:write` and applicable resource permissions MAY rebind the selected pair. Clients SHALL pause affected unsent Commits intact and limit uncertain deliveries to receipt lookup.

#### Scenario: Localized member of a pending batch

- **WHEN** an operator localizes one member of an unsent atomic Commit and another submission containing it has no confirmed result
- **THEN** the entire unsent Commit pauses and only a receipt lookup may resolve the uncertain submission without resending its content.

#### Scenario: Explicit rebind after migration

- **WHEN** a migrated source in a new Epoch matches a previously unlinked resource
- **THEN** the client retains the unlink until manual comparison and confirmation and does not silently release previously paused work.

### Requirement: Device recovery confirmation

Each device SHALL explicitly confirm any Epoch switch and any unsigned Namespace recovery. The review SHALL show the prior and proposed histories and permanent denials. An unconfirmed device SHALL retain independently valid local operation while suspending the affected synchronization. An Admin Token SHALL NOT approve a device's trust decisions.

#### Scenario: Recovery offered to an unsigned device

- **WHEN** the user defers review of a server recovery initiated with a full-scope Namespace Admin Token
- **THEN** the device keeps its existing valid configuration and local denials, introduces no signing key and keeps synchronization paused.

### Requirement: Destination review before sending data

Clients SHALL block outgoing resource data for a migrating destination until local destination review completes. This includes drafts, review attachments, signatures, retries and manual pushes. Independently authorized archive transfer SHALL confer no ongoing consent. Necessary endpoint checks, history and revocation reads and receipt queries MAY proceed without sending resource content.

#### Scenario: Draft upload pending at cutover

- **WHEN** an automatic upload of a pending subscription Commit would run before the new destination is approved
- **THEN** the client sends no draft or retry body even though draft storage consumes no formal Revision.

### Requirement: Local signing initialization review

The `sync.initialize_signing` operation SHALL require both `sync:admin` and `sync:trust`, full-scope Namespace Admin API authority and the first Owner’s approval of both statements. Clients SHALL display the unsigned head and proposed fingerprints and distinguish server mode from local root confirmation. An unconfirmed device SHALL retain local operation without enabling automatic acceptance or unsigned formal publication to a signed Namespace.

#### Scenario: Device defers Genesis confirmation

- **WHEN** a device observes the transition while its own proposals are queued
- **THEN** it reports pending root confirmation and permits manual review or draft submission under existing policy without treating old proposals as approved.

#### Scenario: Only one local permission

- **WHEN** the caller has only one of `sync:admin` and `sync:trust`, even with valid remote credentials and first Owner approval
- **THEN** the role denies initialization before requesting signatures or sending changes and audits the denial.

### Requirement: Reviewed initialization execution

Initialization SHALL use a generation-checked actor-bound preview covering the Namespace, Epoch, unsigned head, candidate Revision and proposed roots. The role SHALL audit the operation and enforce request idempotency without disclosing secrets. Local permissions SHALL NOT substitute for remote access or either Owner signature.

#### Scenario: Initialization loses local authority

- **WHEN** the actor loses either required local permission after preview
- **THEN** execution fails before publication and requires authorized review.

#### Scenario: Changed initialization preview

- **WHEN** the sync generation or proposed keys differ from the approved preview
- **THEN** the role rejects the stale or mismatched request without submitting the Genesis transaction.

#### Scenario: Initialization response lost

- **WHEN** an authorized caller repeats the same initialization request after an uncertain response
- **THEN** the role reconciles the original receipt and returns a recorded success without allocating a second Revision.

### Requirement: Resumable device recovery review

Local recovery SHALL present the selected source, prior and proposed heads, verification gaps, denials, differences and delivery holds. Each device SHALL bind confirmation to the exact reviewed plan and local generations. A deferred or invalidated decision SHALL leave affected synchronization paused.

#### Scenario: Interrupted review

- **WHEN** a desktop user defers recovery and restarts
- **THEN** the client exposes the pending review and preserves valid local operation and delivery holds.

#### Scenario: Independent Android recovery review

- **WHEN** another device has accepted an Epoch transition
- **THEN** Android requires its own verification and explicit decision without a desktop dependency.

#### Scenario: Changed evidence

- **WHEN** the Epoch, covered heads or local exclusions change after preview
- **THEN** execution rejects the stale decision and requests a fresh preview.

#### Scenario: Replacement Namespace

- **WHEN** the original Genesis cannot be recovered
- **THEN** the client separates fresh enrollment from salvage and inherits no authority or pending uploads.

## Detailed contract

### MCP wire and recovery contract

The only HTTPS resource is `/mcp`. JSON-RPC POST requests use
`application/json` with one message per body. Notifications return 202.
The stateless endpoint issues no session IDs. Origin and session headers
are refused. The request body limit is 65,536 bytes. Each stdio line has
the same limit including its newline. An HTTPS host admits at most 16
concurrent connections and 40 connection attempts per second, including
authentication failures. Unknown tools never reach Ingress.

Loopback means IPv4 `127.0.0.0/8` or IPv6 `::1`. Keyless desktop requests
use a dedicated audit identity independent of the local stdio grant.
A pre-shared key has the form `pc1.<id>.<secret>`. The server keeps a verifier
and rechecks the grant after reading the body. HTTP 401 responses include
`WWW-Authenticate: Bearer realm="PathChord"`.
OS-protected delegation accepts only
`mcp.nodes.probe` and `mcp.nodes.prefer` with a client identifier and
typed arguments. It cannot supply Ingress admin capabilities.

Write keys are 1–64 ASCII letters, digits, underscores or hyphens.
Changing a payload under the same key is a conflict. An uncertain receipt
must not cause automatic reexecution. Up to 16 private drafts live for
15 minutes. Each permits 128 edits. Validation checks the complete graph.
Staging, commit and restore require the affected resource grants. Both
old and new resource kinds count for replacement. Approval expires in
five minutes and binds the reviewed payload and observed base.

A connectivity change transitions from journaled to verified pending
and then confirmed or rolled back. Expiry starts before side effects.
Recovery compares the exact profile revision and preserves unrelated edits.
An unconfirmed journal found on startup triggers immediate recovery.
Audit failure blocks new writes but cannot disarm the recovery timer.

This document defines the local control plane used to operate Ingress and the
optional web gateway used by a frontend. It is separate from the PathChord data
Path. All adapters call the same typed command/query service; they MUST NOT edit
configuration files, subscription caches, or databases directly.

### Android in-process adapter

Android uses a restricted adapter inside the hosting process. It MUST NOT expose
a local socket, Named Pipe, Web Gateway or new public operations. Transport
framing and REST/SSE mappings below govern their respective external adapters.
The service assigns the `android-app` actor. The client cannot supply arbitrary
actors, grants or control envelopes. Identity, profile selection, application
scope and network preferences belong to the host. Subscription and node state
remains in memory for one service generation.

| Operation | Input | Behavior |
|---|---|---|
| `snapshot` | None | Return only authorized redacted runtime, Session, Path count, connection, node and subscription summaries |
| `refresh` | Subscription ID | Request a refresh for the current revision, retaining credential origin and download budget rules |
| `select` | Node ID | Toggle preference for eligible new ordinary Proxy flows without changing Direct or Egress routes |
| `probe` | None | Request a bounded configured probe batch or return `PROBE_UNAVAILABLE` when disabled |

The final three operations also require a request ID and expected generation.
Limit queued requests to eight, input to 2048 bytes, summaries to 256 rows
per resource and replay receipts to 256 per service generation. Return
`RESOURCE_LIMIT` for a full queue and `UNAVAILABLE` when the service is absent
or a response exceeds four seconds. Response loss must not repeat a mutation
for the same retained request.

The network policy view MUST distinguish requested and effective modes and
report transport kind, metering, roaming and observed outer send and receive
bytes for each network generation. A closed socket cannot transfer its usage
to a replacement generation. Include shared usage, remaining allowance,
restriction reasons and per-Egress standby or promotion state. Count observed
outer traffic once, including necessary control, heartbeat, retries and copies.
Report unavailable accounting explicitly. TUN payload cannot substitute for
these counters, which provide no guarantee of the carrier bill.

### Architecture and envelope

```text
pathchord CLI --------------------+
Android in-process adapter --------+
                                   |
optional authenticated web gateway +--> typed Ingress command/query service
                                   |             |
Unix socket / named pipe ----------+             +--> atomic snapshots
                                                 +--> subscription workers
                                                 +--> authorization/policy store
                                                 +--> metrics registry
```

The required privileged local adapter is a Unix domain socket on Linux and
FreeBSD and a Named Pipe on Windows. The operating-system owner/ACL is the first
authorization boundary. The optional Web Gateway is a separate process/task
boundary, disabled by default, and MUST NOT be reachable through a Transit
Proxy or Egress data Path. A non-loopback bind additionally requires explicit
configuration, a protected channel, strong authentication, an origin allowlist,
rate limits, redaction, and an administrator-visible audit record.
The selected gateway binds loopback by default. A non-loopback bind MUST require
an explicit protected-transport assertion, a bearer token of at least 32 bytes,
and a non-empty exact origin allowlist. Static console assets do not grant API
access; every REST and SSE request passes the same actor/capability checks as the
local adapter.

The local socket and pipe protocol uses a length-prefixed UTF-8 JSON envelope. The length is one
canonical unsigned QUIC-style varint and counts the UTF-8 bytes of exactly one
JSON object. The maximum envelope is 1 MiB; a zero length, truncated prefix,
non-canonical varint, trailing bytes, or a larger object is rejected before
JSON allocation.

Every request has this shape:

```json
{
  "api_version": "1",
  "operation": "nodes.patch_labels",
  "request_id": "01JEXAMPLE",
  "actor": {"id": "local-admin", "capabilities": ["nodes:write"]},
  "expected_generation": {"scope": "configuration", "value": 12},
  "body": {"node_id": "provider-a-node-01", "set": {"admin.region": "jp"}, "remove": []}
}
```

Every response has `api_version`, the echoed `request_id`, a boolean `ok`, and
`observed_generation`. Success responses contain `result`; failures contain a
typed `error` object with `code`, safe `message`, and typed `details`:

```json
{
  "api_version": "1",
  "request_id": "01JEXAMPLE",
  "ok": false,
  "observed_generation": {"scope": "configuration", "value": 12},
  "error": {"code": "GENERATION_CONFLICT", "message": "generation mismatch", "details": {"expected": 11, "current": 12}}
}
```

`observed_generation` is the observation-provider generation captured for the
response. Resources expose their owning `generation` or `revision` as well.
Mutation preconditions use the explicit scope/value object and never infer a
scope from an integer.

### Subscription lifecycle and inventory

The worker MUST check source identity and lifecycle after asynchronous cache
reads and preparation. Equal configuration values alone do not establish
continuity after disable and enable or deletion and recreation. Discard stale
results without terminating Ingress. A re-enabled source MUST be scheduled
for validation without waiting for its former periodic deadline. An unrelated
metadata edit MUST NOT lose pending publication. A successful cache receipt
records durable refresh progress. Only prepared current adapters may admit flows.

Reconcile the declared inventory as a set. Removed declarations release
capacity before additions are checked. Preserve unrelated dynamic node
metadata. Commit each batch of inventory changes with its per-node audit records.

The compacted private cache MUST retain the random publication receipt
committed in SQLite. Check this receipt as well as the source fingerprint,
age and adapter validity. An absent or mismatched receipt cannot authorize
restoration. Deletion and replacement invalidate the old receipt. Restart
with the same durable subscription preserves it.

### Resource model and queries

Stable opaque IDs are used for resources. List endpoints support bounded
`page_size` (default 100, maximum 1000), opaque `page_token`, a typed `filter`,
and a bounded `sort` field with an explicit ascending/descending direction.
Unknown filters, sort fields, and query parameters are rejected. A list result
contains `items`, `next_page_token` (null at end), and the response metadata.

The common list query grammar is:

```text
page_size   unsigned integer, 1..=1000; default 100
page_token  opaque token returned by the previous response
filter      registered typed filter object
sort        registered field name
direction   asc | desc; default asc
```

Unknown query keys, filter keys, sort fields, invalid tokens, and out-of-range
page sizes MUST return `VALIDATION_FAILED`. Resource responses MUST use typed
fields and include the owning generation or revision. The registered resource
fields are:

```text
status:         ingress.state, control_plane.state, runtime_snapshot.state,
                data_path_summary, configuration_generation, observation_generation
listeners:      id, kind, platform, bind, allowed_sources, authentication,
                state, generation, status.reason
sessions:       session_id, egress_id, state, ready_path_count, usable_path_count,
                minimum_usable_paths, requested_target_usable_paths,
                effective_target_usable_paths, target_path_count,
                active_transit_count, target_shortfall, target_shortfall_reason,
                admission_generation, close_reason, created_at, last_change_at
connections:    connection_id, session_id, stream_id, listener_id, protocol,
                target_kind, state, bytes_sent, bytes_received, close_reason
subscriptions:  id, source_type, enabled, revision, state, last_refresh_at,
                next_refresh_at, imported_node_count, static_node_conflict_count, last_error
authorizations: ingress_id, egress_id, public_key, state, generation,
                active_path_count, active_session_count
system-proxy:   enabled, listener_id, platform_effect, environment_applied,
                operating_system_applied, restoration_state, error
```

Redacted values MUST be represented as `null` with a typed redaction reason.

Session Path-pool planning fields are read-only and come from the same bounded
observation snapshot:

| Field | Meaning |
| --- | --- |
| `minimum_usable_paths` | configured common admission minimum |
| `requested_target_usable_paths` | unsigned 64-bit requested baseline before runtime clamping |
| `effective_target_usable_paths` | requested baseline bounded by the hard runtime Path ceiling |
| `target_path_count` | current demand-derived physical Path target, not a historical peak |
| `ready_path_count` | authenticated ready Path count under lifecycle semantics |
| `usable_path_count` | eligible authenticated non-draining `ACTIVE` or `DEGRADED` Paths |
| `active_transit_count` | distinct Transit Proxy IDs on active or degraded non-draining Paths, null if attribution is incomplete |
| `target_shortfall` | nonnegative difference between requested baseline and usable count |
| `target_shortfall_reason` | null at zero shortfall, otherwise the registered dominant reason |

The requested baseline is the explicit target or the minimum-plus-one default
and may reach `4294967296`; the effective baseline is clamped without changing
the configured request. The shortfall is `max(requested_target_usable_paths -
usable_path_count, 0)`, never the difference from an expanded demand target.
Reason meanings and precedence are defined by the
[observability contract](../observability/spec.md).
Baseline shortfall alone MUST NOT change health or admission. The reason is a
bounded identifier and never contains raw transport errors.

Session list/detail queries, snapshot-backed drill-down, `session.changed`
events, and SSE recovery snapshots SHALL use the same typed planning values and
observation generation. Planning-only changes remain observable even when
health and business-connection counts do not change. Configured Egress
resources without a live Session MUST NOT produce fabricated authenticated
Session rows. These fields are read-only and MUST NOT create a Path-target
mutation operation or an authenticated Egress wire field.

Registered filter keys are bounded and resource-specific:

```text
nodes:          namespace, state, label.<key>, source.subscription
listeners:      kind, platform, state
sessions:       egress_id, state, admission_generation
connections:    listener_id, protocol, state, session_id
subscriptions:  enabled, state, source_type
authorizations: ingress_id, egress_id, state
paths/streams:  state, session_id, egress_id
```

Filter values use exact string, boolean, numeric equality, or registered
prefix matching; arbitrary expressions and unbounded regular expressions are
not part of the API. Sort fields are the stable fields shown for the resource
and MUST have a deterministic tie-break by opaque resource ID.

The REST query resources are:

```text
GET /api/v1/status
GET /api/v1/capabilities
GET /api/v1/nodes
GET /api/v1/nodes/{node_id}
GET /api/v1/sessions
GET /api/v1/sessions/{session_id}
GET /api/v1/connections
GET /api/v1/listeners
GET /api/v1/subscriptions
GET /api/v1/authorizations
GET /api/v1/authorizations/{ingress_id}
GET /api/v1/invitations
GET /api/v1/system-proxy
GET /api/v1/metrics/snapshot
GET /api/v1/metrics/paths
GET /api/v1/metrics/streams
GET /api/v1/rules
GET /api/v1/events (SSE)
```

Node responses preserve ownership namespaces:

```text
node.*       static identity and protocol attributes
source.*     imported subscription attributes
admin.*      local administrator labels/tags
observed.*   runtime-owned health and quality values
quota.*      provider quota metadata
```

Clients MUST NOT write `source.*`, `observed.*`, `quota.*`, or hard state
fields through label/tag operations. Hard states are typed values, not
overridable preference tags.

### Operation registry

The following operation names are normative; REST adapters map their resources
to the same operations:

```text
status.get
nodes.list             nodes.get
nodes.patch_labels     nodes.patch_tags
nodes.prefer           nodes.probe
payload.get
sessions.list          sessions.get
connections.list
listeners.list         listeners.get
paths.get              streams.get
subscriptions.get
subscriptions.list     subscriptions.create
subscriptions.delete   subscriptions.enable
subscriptions.disable  subscriptions.refresh
authorizations.list    authorizations.get
authorizations.enroll  authorizations.enable
authorizations.stage_key  authorizations.promote_key  authorizations.cancel_key
invite.create  invite.list  invite.approve  invite.reject  invite.cancel
authorizations.disable authorizations.revoke
authorizations.revoke_key authorizations.remove_source
authorizations.delete
metrics.snapshot       metrics.paths
metrics.streams         events.subscribe
system_proxy.get        system_proxy.enable
system_proxy.disable
```

Local payload.get requires metrics:read. It returns successful TCP and UDP
payload bytes since startup, bounded live route evidence and decision counts,
omitting destinations and credentials. nodes.prefer takes node_id or
null to clear. nodes.probe accepts an empty object and reuses the configured
target and batch limits. Both mutations require local dispatch or authenticated desktop MCP delegation, are generation checked and
process scoped. Preference cannot bypass routing or capability constraints.

Node patch bodies are complete operations, not arbitrary JSON merge patches:

```json
{
  "node_id": "provider-a-node-01",
  "set": {"admin.region": "jp"},
  "remove": ["admin.temporary"]
}
```

Subscription create/refresh bodies contain a source reference, validation
policy, enabled state, and current revision. A successful refresh publishes one
dynamic configuration generation; a failed refresh retains the last successful
snapshot and returns a typed failure. Delete drains nodes imported solely from
the source.

For a Subscription declared in the resource bundle, an enable, disable,
delete, or explicit re-creation through this API remains authoritative across
reload and restart while the declaration is unchanged. A changed declaration
replaces the declared spec; removing it removes only that declared resource.
The decision and its configuration generation are committed atomically before
the data plane releases or drains source visibility.

The canonical `subscriptions.create` body is:

```json
{
  "id": "provider-a",
  "display_name": "Provider A",
  "enabled": true,
  "source": {
    "type": "clash",
    "url": "https://example.invalid/subscription",
    "credentials_ref": "provider-a-token",
    "user_agent": "clash.meta"
  },
  "refresh": {
    "interval_seconds": 3600,
    "timeout_seconds": 30,
    "max_attempts": 3,
    "backoff_seconds": 5
  },
  "cache": {
    "path": "provider-a.snapshot",
    "max_age_seconds": 86400
  }
}
```

`source.type` MUST be a canonical [subscription type](../transit-proxies/spec.md#subscription-document-families)
or a documented input alias; `source.url` MUST be an
HTTP(S) URL without embedded credentials; and `credentials_ref` MUST be an
opaque reference rather than a secret value. `source.user_agent` is optional
and follows the User-Agent bounds and default in the configuration schema.
Refresh and cache fields use the
same bounds as the configuration schema. `cache` MAY be null. The list read
model returns the source type and credential reference without resolving the
secret. Since URL paths, queries, and fragments can contain credentials,
`source.url` is returned as `null` with `source.url_redaction_reason` set to
`sensitive_source`; `source.origin` contains only the scheme, host, and port.
The complete URL is retained privately for refresh operations.

The system-proxy switch is a runtime control-plane mutation, not a YAML
resource. `system_proxy.enable` MUST include `listener_id`, which MUST resolve
to an HTTP, SOCKS, or Mixed Listener. Windows applies that listener to environment and
operating-system proxy settings; `system_proxy.disable` restores the previous
values. Linux and FreeBSD return `UNSUPPORTED_OPERATION` for both activation
and disable and continue to expose ordinary listeners through `nodes` and status.

```text
GET  /api/v1/system-proxy
POST /api/v1/system-proxy/enable
     {"listener_id":"local-http"}
POST /api/v1/system-proxy/disable
```

The response and `system_proxy.changed` event include `enabled`, the selected
`listener_id` when present, platform effect, and restoration/error state. On
Linux and FreeBSD, `GET` returns `enabled: false` with `platform_effect: unsupported`.

Mutation success responses use this shape:

```json
{
  "api_version": "1",
  "request_id": "01JEXAMPLE",
  "ok": true,
  "observed_generation": {"scope": "observation", "value": 42},
  "result": {
    "applied_generation": {"scope": "configuration", "value": 13},
    "resource": {"id": "local-http", "state": "active"},
    "cleanup": {"paths": 0, "sessions": 0, "streams": 0, "target_connections": 0}
  }
}
```

Authorization and system-proxy mutations MUST include `cleanup` with non-negative
counts, including zeroes when no resources were affected.

Authorization operations use the Egress-owned store:

```text
POST   /api/v1/authorizations
POST   /api/v1/authorizations/{ingress_id}/enable
POST   /api/v1/authorizations/{ingress_id}/disable
POST   /api/v1/authorizations/{ingress_id}/revoke
DELETE /api/v1/authorizations/{ingress_id}
POST   /api/v1/authorizations/{ingress_id}/stage-key
POST   /api/v1/authorizations/{ingress_id}/promote-key
POST   /api/v1/authorizations/{ingress_id}/cancel-key
POST   /api/v1/enrollment/preview
POST   /api/v1/enrollment/connection-card
POST   /api/v1/invitations/{id}/approve
POST   /api/v1/invitations/{id}/reject
POST   /api/v1/invitations/{id}/cancel
```

These REST routes are mounted only when the Web Gateway is attached to the
Egress authorization dispatcher. An Ingress Web Gateway deliberately omits
`/api/v1/authorizations*`; authorization remains an Egress-local operation and
must not be presented as an Ingress capability.

An enrollment body contains `ingress_id`, the canonical `egress_id`,
`public_key` and optional `administrator_labels`. The `public_key` value is
the 32-byte SHA-256 digest of the raw Ingress ML-DSA-65 public key, encoded
as case-sensitive unpadded base64url. The authorization generation belongs
in the request envelope's `expected_generation` or the REST
`X-PathChord-Generation` header.

`authorizations.stage_key` uses both IDs and `public_key` to stage one
additional fingerprint. `authorizations.promote_key` retires the previous
primary and `authorizations.cancel_key` retires only the staged key. Both
preserve authorization state, terminate the retired identity's Sessions and
invalidate its tickets. Reviewed requests bind `ingress_id`,
`staged_public_key` and the authorization generation. Promotion without fresh
Session evidence requires `offline_acknowledged` set to true. Legacy local
unattended promotion retains explicit `--yes`. This exception is unavailable
over the Web. Preview and connection card export do not mutate authorization.

Enable permits new Paths. Disable
and revoke both immediately reject new handshakes and terminate matching live
Paths, Sessions, Streams, UDP Associations, and Egress target connections.
Revoke is terminal for that record identity; delete removes the record only
after its live-resource cleanup has completed. Every authorization mutation
returns the applied generation, effective state, and a cleanup summary.

### Generation, idempotency, and errors

Mutable generation scopes include `configuration` for static and
dynamic policy snapshots, `observation` for runtime snapshots,
`authorization` for the Egress authorization store and `sync` for the local workspace. A mutation MUST carry an
`expected_generation` for its owning scope, or an explicitly authorized
`force` capability. A conflict publishes no partial change.

All mutations are idempotent by `(actor.id, request_id)`. Replaying the same
request returns the original response. Reusing a request ID with a different
canonical request body returns `IDEMPOTENCY_CONFLICT`. Idempotency records are
retained until the owning generation is superseded and for at least 24 hours,
whichever is longer.

Stable error codes are:

```text
MALFORMED_REQUEST       invalid envelope or JSON
AUTHENTICATION_REQUIRED missing or invalid actor authentication
CAPABILITY_DENIED       actor lacks the required capability
VALIDATION_FAILED       typed field or policy validation failed
NOT_FOUND               resource does not exist
GENERATION_CONFLICT     expected generation is stale
IDEMPOTENCY_CONFLICT    request ID was reused with a different body
RESOURCE_LIMIT          a bounded service resource was exhausted
PERSISTENCE_UNAVAILABLE durable store or audit sink is unavailable
UNSUPPORTED_OPERATION   operation or API version is not supported
```

REST maps these to `400`, `401/403`, `404`, `409`, `429`, and `500/503` as
appropriate. Local callers receive the same typed code. Error messages are
diagnostic only and never contain secrets, filesystem paths, peer-provided
arbitrary text, or complete request bodies.

### Authentication and audit

The local socket/pipe uses OS ownership and ACLs as the primary boundary. The
service assigns an actor and capabilities for every request. Standard
capabilities are `status:read`, `metrics:read`, `nodes:read`, `nodes:write`,
`listeners:read`, `subscriptions:write`, `authorization:write`, `rules:read`, `rules:write`, `sync:read`, `sync:write`, `sync:admin`, `sync:trust` and
`system_proxy:write`. An explicitly assigned `force` capability may satisfy a
mutation's generation precondition when the caller cannot provide an expected
generation; it is never granted to the default web actor.

Every mutation and authentication failure emits an audit event containing:

```text
event_id, timestamp, actor_id, source, operation, request_id,
target_resource, expected_generation, applied_generation, result, reason
```

Audit records contain identifiers and outcome metadata, not secrets or complete
request bodies. Authorization mutations fail closed if a durable audit write
cannot be completed; non-sensitive metadata operations report degraded status.

### Resource limits

The local service and Web Gateway MUST bound concurrent requests per actor and
globally, envelope/request/response sizes, refresh frequency and worker count,
SSE connections and replay backlog, page size, and label/tag cardinality and
key/value lengths. A limit breach returns `RESOURCE_LIMIT`/HTTP `429`, includes
a retry hint, and publishes no mutation.

Unix socket and Named Pipe request handling MUST apply independent bounded
deadlines to length-prefix read, envelope/payload read, dispatcher execution,
and response write. A deadline closes the connection, releases its concurrency
permit and emits a sanitized diagnostic. Mutation visibility follows the durable
commit boundary. Clients recovering an uncertain result use the original endpoint,
actor, request ID, body, and generation precondition.

### REST and SSE contract

REST uses JSON only for control-plane payloads. Status mapping is:

```text
200/201  successful query or mutation
400      malformed request or validation failure
401/403  authentication or capability failure
404      unknown resource
409      generation or idempotency conflict
429      rate/resource limit
500/503  unavailable persistence, audit, or service dependency
```

The canonical SSE event registry is shared with the observability
specification:

```text
metrics.snapshot
node.changed
path.changed
session.changed
stream.changed
connection.changed
subscription.changed
authorization.changed
system_proxy.changed
audit.notice
```

Each event contains `id`, `type`, `generation`, `emitted_at`, `resource_type`,
`resource_id`, and a typed `payload`. `generation` uses the same
`{scope,value}` form as response metadata; a resource payload MAY additionally
carry its own `revision`. Events are ordered per Ingress process.
`Last-Event-ID` either replays from the bounded buffer or causes a complete
snapshot event before new deltas. Query and event payloads use the same actor
authorization and redaction policy.
SSE connections use a separate bounded client budget. Producers MUST apply
backpressure rather than enqueue an unbounded per-client event stream, and MUST
send periodic comment heartbeats so dead clients release their budget.

### Explicit boundaries

The control plane does not replace data-Path `STATUS_REPORT`. That message is
used for Path/Session admission and remote health; local status and metrics are
structured views owned by the control service. Clients never edit a database,
configuration file, or subscription cache directly.

This document's operation registry is the authoritative management operation
set. The protocol specification defines only the transport boundary and
envelope; it does not define a second, smaller operation set.

### Standalone rule transactions

The standalone Ingress rule API accepts JSON containing exactly one of `rules` (resource array) or `yaml` (multi-document string) for preview and replacement. Replacement also requires `revision`, checked against the complete persisted source under the transaction lock. A stale write returns HTTP 409. The request limit is 64 KiB. A save may change at most two files. Rule documents cannot use aliases. Labels and annotations survive for unchanged identities. Persistence precedes asynchronous activation.

### Role discovery and invitation exchange

`GET /api/v1/capabilities` returns `role`, `context`, `reads` and `writes`.
Resource results belong to an endpoint, principal, gateway context and
request sequence. Discard superseded replies. Event stream recovery requires
new authorized snapshot reads before clearing stale indicators.

Invitation administration belongs only to an Egress with exchange enabled.
A version 1 invitation contains `v`, `kind` equal to `invitation`,
`connection`, `exchangeUrl` and `token`. `POST /api/v1/pairing/submit`
accepts only `token` and the public `request`. `POST /api/v1/pairing/receipt`
accepts only `receipt`. Successful submission returns a separate status receipt.
Token and receipt are independently generated 32-byte random values in
unpadded base64url. The server persists only their SHA-256 digests.

Both exchange endpoints require `application/json`, a body of at most
16 KiB and a five-second body read limit. Reject query strings and
`Authorization`, `Origin` or `Cookie` headers. The endpoints share an
isolated budget of at most 120 requests per minute and eight concurrent
requests, subject to lower configured gateway limits. A receipt authorizes
status for its request alone. Approval must match the pending `ingress_id`
and `public_key`. Neither submission nor receipt confers administrative rights.

### Local sync operation registry

Use the v1 envelope, actor identity and redaction rules. A preview requires
the intended operation and body. Bind its `preview_id` to the actor, exact
parameters and affected generations. A cross-store action supplies one
`expected_generation` with scope `sync`. Verify all owners under lock before
writing. Return `GENERATION_CONFLICT` on stale input. No replay may reveal a
secret again. Perform signing on a trusted client and pass only public evidence.
Peer changes also require the owning role's enrollment or authorization rights.

| Operation | Required capabilities |
| --- | --- |
| `sync.status` | `sync:read` |
| `sync.diff` | `sync:read` |
| `sync.history` | `sync:read` |
| `sync.preview` | `sync:read` |
| `sync.fetch` | `sync:write` |
| `sync.pull` | `sync:write`, `config:apply` |
| `sync.commit` | `sync:write`, `config:read` |
| `sync.merge` | `sync:write`, `config:apply` |
| `sync.restore` | `sync:write`, `config:apply` |
| `sync.cancel` | `sync:write` |
| `sync.push` | `sync:write` |
| `sync.export` | `sync:write`, `config:read` |
| `sync.localize` | `sync:write`, `config:apply` |
| `sync.link` | `sync:write`, `config:apply` |
| `sync.configure` | `sync:admin` |
| `sync.invite` | `sync:admin` |
| `sync.join` | `sync:admin` |
| `sync.detach` | `sync:admin`, `config:apply` |
| `sync.migrate` | `sync:admin` |
| `sync.recover` | `sync:admin`, `sync:trust`, `config:apply` |
| `sync.trust` | `sync:trust` |
| `sync.review` | `sync:trust` |
| `sync.sign` | `sync:trust`, `sync:write` |
| `sync.initialize_signing` | `sync:admin`, `sync:trust` |

For a TransitProxy with `requires` equal to `["spec.credentialsRef"]`, a local
Ingress `sync.review` may supply `credentials` mapping resource UUIDs to existing
private slots. Both preview and execution require `sync:trust`, `sync:write` and
`config:apply`. Reject Web requests and missing or extraneous bindings.
Bind the approval to the entire group, target and slot. Never return slot
names or credential values in the preview, receipt or synchronized payload.

### Recovery decisions

Local `sync.recover` accepts inspect, resume, defer and confirm actions.
Inspect and resume request previews only. Return up to 32 change identities
per page. Bind execution to actor, action, profile, local generations and
fresh evidence. Keep prior Epoch outboxes isolated. A signed transition
requires an independently verified device anchor.

# PathChord deployment and local operation

**English** | [简体中文](spec.zh-CN.md)

## Purpose

Define service startup, configuration selection, platform prerequisites, explicit identity enrollment, private credentials, protected management, and shutdown behavior for Ingress and Egress.

For setup commands and examples, see the [deployment usage guide](../../../docs/guides/deployment.md).

The daemon package, filesystem layout, service account, management endpoint and CLI
startup rules below govern standalone deployments. The Android application uses
foreground VPN ownership with the same explicit trust and enrollment requirements.

## Requirements

### Requirement: Independent service processes and explicit proxy operation

Standalone Ingress and Egress SHALL each run a dedicated role executable in its own process with its own local management endpoint. `pathchordctl` SHALL be the management client for both endpoints. Ordinary explicit HTTP/SOCKS proxy operation SHALL NOT require packet interception or TUN privileges. Listener protocol behavior SHALL follow the [platform contract](../platform-and-dns/spec.md#http-and-socks-listeners).

#### Scenario: Dedicated service executable selection

- **WHEN** a packaged Ingress or Egress service starts
- **THEN** it invokes `pathchord-ingressd` or `pathchord-egressd` directly and does not select the role through a shared service subcommand.

#### Scenario: Ordinary local proxy setup

- **WHEN** the supplied direct-routing Mixed listener example is used
- **THEN** the listener serves HTTP and SOCKS on `127.0.0.1:7890`, restricted to loopback, without requiring packet interception or TUN privileges.

#### Scenario: Unix local control endpoint defaults

- **WHEN** a regular Unix account starts Ingress without an explicit control socket
- **THEN** the endpoint is `$XDG_RUNTIME_DIR/pathchord/ingress.sock` when that runtime directory is available, otherwise `~/.config/pathchord/ingress.sock`; root and packaged service accounts use `/run/pathchord/ingress.sock` with the runtime directory created before startup. Ingress resources default to `~/.config/pathchord/ingress` or `/etc/pathchord/ingress`.

#### Scenario: Explicit enrollment socket selection

- **WHEN** the enrollment client selects a control endpoint
- **THEN** `pathchordctl enroll` defaults to the corresponding local `egress.sock` endpoint and an explicitly supplied socket takes precedence; the endpoint belongs to the Egress service machine. Egress resources default to `~/.config/pathchord/egress` or `/etc/pathchord/egress`.

### Requirement: Role-specific service artifact boundaries

The Ingress service executable SHALL contain the local listener, Transit Proxy,
subscription, DNS, and transparent/TUN platform behavior it advertises. The
Egress service executable SHALL provide authenticated Path/Session forwarding,
TCP/UDP target connections, authorization, and global resource protection
without requiring Ingress listener, Transit Proxy, subscription, TUN, or eBPF
runtime components.

#### Scenario: Egress starts without Ingress platform privileges

- **WHEN** Egress starts on a host without TUN access and without
  `CAP_NET_ADMIN` or `CAP_NET_RAW`
- **THEN** it can bind its configured Path listener, open its authorization
  store, and admit an explicitly enrolled Ingress Session when ordinary target
  forwarding prerequisites are available.

#### Scenario: Dedicated management client

- **WHEN** an operator invokes `pathchordctl` for status or enrollment
- **THEN** the client connects to the selected local control endpoint without
  starting either service executable and preserves the versioned control
  envelope and generation checks.

### Requirement: Single-role package deployment

Native packages SHALL select exactly one role. Unix service packages SHALL use the local non-login `pathchord` account. Opposite-role service packages SHALL be mutually exclusive. Role replacement SHALL be explicit, and package lifecycle operations SHALL preserve operator-owned configuration, identities, and authorization data.

#### Scenario: Selected role package payload

- **WHEN** an operator installs a native role package
- **THEN** it supplies the selected daemon and CLI, excludes the opposite role and includes the GUI on supported Windows and Linux Ingress targets without a separate desktop package.

#### Scenario: Optional Windows service

- **WHEN** an operator installs Windows Ingress with default options
- **THEN** installation is per user without elevation or machine service registration. Explicit service selection requires elevation and registers a manual-start service.

#### Scenario: Portable archive selection

- **WHEN** a portable archive is published for an OS and CPU architecture
- **THEN** it contains both matching daemons, one shared CLI, the license and the GUI where supported. Extraction registers neither role as a service.

#### Scenario: Opposite role package conflict

- **WHEN** a role package is installed and an operator attempts to install the opposite role
- **THEN** installation is rejected before changing service registration, configuration, private state, or control endpoints; changing roles requires explicit removal and replacement.

#### Scenario: Single-role Unix service identity

- **WHEN** a Unix role package prepares its service identity and private paths
- **THEN** the selected service runs as the local non-login `pathchord` account, only its role directories are created, and private files and control endpoints reject unauthorized local access.

#### Scenario: Role package lifecycle preserves private state

- **WHEN** the selected role package is upgraded, rolled back, or removed
- **THEN** operator configuration, identities and authorization data are retained, the other role is not implicitly enabled, and retained identity data is not automatically reused as another role's identity.

### Requirement: Single-role container operation

Each official Linux image SHALL supply its selected daemon and `pathchordctl`, exclude the opposite daemon and operator secrets, and start the daemon by default. Standard Egress and explicit proxy Ingress profiles SHALL run as the non-login `pathchord` account with all Linux capabilities dropped, without host devices or privileged mode.

#### Scenario: Separate roles share a Docker host

- **WHEN** both standard profiles run on one host with distinct storage
- **THEN** each accepts local management through its own Unix socket under `/run/pathchord` and neither publishes a management endpoint by default.

#### Scenario: Egress serves both target transports

- **WHEN** an enrolled Ingress connects through the published TCP Path listener
- **THEN** Egress can forward both TCP and UDP target traffic without a published UDP Path port.

### Requirement: Persistent container identity and state

Official profiles SHALL accept read-only resources at `/etc/pathchord/<role>`, persist private role state under `/var/lib/pathchord/<role>`, and recreate transient control sockets on startup. Identity creation SHALL require explicit operator action. Private material SHALL stay outside the resource graph.

#### Scenario: Replace a container with retained mounts

- **WHEN** an operator recreates either role with compatible resources and retained state
- **THEN** its identity fingerprint remains unchanged, Egress retains grants and revocations, and Ingress can reuse its credentials and persisted subscription data.

#### Scenario: Required key is unavailable

- **WHEN** a configured identity is missing, unreadable or invalid
- **THEN** startup fails with a diagnostic that omits private material and the daemon neither generates a replacement key nor trusts an unknown peer.

### Requirement: Container network profiles

Official Ingress profiles SHALL distinguish bridge TCP publication, Linux host networking for SOCKS5 UDP and opt-in transparent capture. Profiles SHALL preserve listener access controls, protected endpoint bypass and administrator ownership of packet filters.

#### Scenario: Explicit proxy over a bridge

- **WHEN** a client uses the default published HTTP, SOCKS5 or mixed TCP listener
- **THEN** the host binding is loopback-only and the container listener restricts permitted sources or requires authentication.

#### Scenario: Reachable SOCKS5 datagram relay

- **WHEN** a permitted local client negotiates UDP ASSOCIATE with the Linux host profile
- **THEN** the returned relay endpoint accepts datagrams from that client for the lifetime of the association without a fixed UDP port mapping.

#### Scenario: Selected application shares the Ingress network namespace

- **WHEN** a selected application uses the TUN profile
- **THEN** capture is confined to that namespace, protected connections bypass interception and unrelated containers and the host retain their routes.

#### Scenario: Gateway setup or cleanup

- **WHEN** a host gateway profile lacks required privileges or stops after installing owned routes
- **THEN** missing prerequisites cause an explicit setup failure and cleanup removes only matching journaled objects, preserving administrator rules and routes.

### Requirement: Multi-platform image release channels

Each role SHALL have an independently pullable GHCR image supporting `linux/amd64` and `linux/arm64`. Published version tags SHALL retain their original content. Rolling tags SHALL select only validated builds.

#### Scenario: Stable release promotion

- **WHEN** a stable version passes release checks for both roles and platforms
- **THEN** each exact version tag selects the corresponding multi-platform image, the minor tag selects the newest stable patch in its line and `latest` selects the newest stable release overall.

#### Scenario: Development or failed build

- **WHEN** a main branch build, prerelease or incomplete release is processed
- **THEN** stable aliases remain unchanged and only a successful main branch build may advance `edge`.

### Requirement: Explicit configuration-source precedence

Standalone Ingress SHALL follow the [configuration source contract](../configuration-schema/spec.md#configuration-sources), selecting command line before environment variables and account defaults. Recursive YAML/YML/JSON files SHALL form one validated resource graph; reload SHALL replace the complete valid graph atomically and retain the old graph on failure. Private credentials, key JSON, and service data SHALL remain outside that resource tree.

#### Scenario: Command line overrides the environment

- **WHEN** `PATHCHORD_CONFIG_DIR` is set and Ingress is started with an explicit `--config` file
- **THEN** the command-line file is the selected configuration source.

#### Scenario: Account configuration defaults

- **WHEN** neither a command-line source nor a configuration environment variable is selected
- **THEN** Ingress loads `~/.config/pathchord/ingress` for a regular account or `/etc/pathchord/ingress` for packaged service accounts, while Egress uses the corresponding `egress` directory.

#### Scenario: Source options conflict

- **WHEN** both `--config`/`-c` and `--config-dir`/`-C` are supplied, or more than one non-empty configuration environment variable is set without a command-line source
- **THEN** source selection fails rather than merging competing configuration sources.

#### Scenario: Reload candidate is invalid

- **WHEN** a changed resource tree does not form a valid complete resource graph
- **THEN** the running service retains the previous graph.

### Requirement: Privileged setup preserves routing ownership

Standalone transparent and TUN operation SHALL follow the [platform contract](../platform-and-dns/spec.md), requiring privileges to create sockets/devices and manage owned routes. Administrator packet-filter rules and host routes SHALL remain distinct from PathChord's journaled policy routes; cleanup SHALL remove only objects still matching the journal. Protected endpoints SHALL bypass interception, and FreeBSD SHALL reject transparent and TUN listeners.

#### Scenario: Transparent route no longer matches its journal

- **WHEN** a policy-routing object no longer matches PathChord's ownership journal during cleanup
- **THEN** PathChord does not remove that object.

#### Scenario: Administrator configures transparent packet delivery

- **WHEN** administrator-owned packet-filter rules send traffic to a Linux TPROXY listener
- **THEN** those rules use the listener's bind address, mark, and policy-routing table; the service requires root or equivalent transparent-socket and network-administration capabilities such as `CAP_NET_ADMIN` and `CAP_NET_RAW`.

#### Scenario: Optional eBPF backend prerequisites

- **WHEN** a Linux listener selects `backend: ebpf`
- **THEN** the build requires `clang`, and operation requires `bpftool`, `tc`, BPF/BTF kernel support, network-administration privileges, an explicitly selected ingress interface, and `allowedSources`; the ordinary TPROXY backend remains an explicit alternative for hosts without those capabilities.

### Requirement: Explicit identities and Egress enrollment

Each service SHALL retain its private identity locally, and key generation SHALL print only the public-key fingerprint. Egress enrollment SHALL bind the Ingress public-key fingerprint, canonical Egress identity, and expected authorization generation. Cross-machine operation SHALL use a reachable Egress address with the explicitly verified key and canonical Egress ID. Changing the Transit transport SHALL preserve end-to-end TLS and enrollment semantics.

#### Scenario: Enrollment after the initial authorization generation

- **WHEN** an operator mutates an authorization database after its initial generation
- **THEN** enrollment uses the observed generation rather than assuming generation 0.

#### Scenario: UDP capability follows the selected route

- **WHEN** UDP uses an authenticated Egress route
- **THEN** it requires the Egress UDP capability and a TCP Transit Path; ordinary third-party UDP routing additionally requires native UDP support from the selected node, as defined by the [Transit adapter contract](../transit-proxies/spec.md#udp-routing-boundaries).

### Requirement: Private credentials and protected service lifecycle

Listener and node secrets SHALL be private JSON documents in `IngressService.spec.credentialsDir`, named by opaque `credentialsRef` values, and SHALL NOT be committed. Local control SHALL use Unix ownership/permissions or Windows Named Pipe ACLs. The opt-in Web Gateway SHALL share the [control service](../ingress-control-plane/spec.md) authentication and capability boundary. Services SHALL own task/connection cleanup and report restart-required startup-only changes during reload.

#### Scenario: Required listener credentials meet SOCKS4

- **WHEN** a listener requires a Basic or SOCKS5 credential document containing `username` and `password`, and a client attempts SOCKS4 or SOCKS4a
- **THEN** the listener refuses the connection rather than bypassing required credentials.

#### Scenario: Prometheus retains management authorization

- **WHEN** `/metrics` is requested through the explicitly enabled Web Gateway
- **THEN** the request uses the same bearer authentication, Origin checks, and `metrics:read` capability as management metric queries; a configured `spec.web.tokenFile` supplies the bearer token.

#### Scenario: Service shutdown

- **WHEN** a service receives Ctrl-C or, on Unix, SIGTERM
- **THEN** it shuts down its owned tasks and connections.

#### Scenario: Startup-only configuration change

- **WHEN** reload reports that an identity, listener topology, or other startup-only change requires a restart
- **THEN** a service restart is required to apply that change; persistent configuration changes otherwise follow the reload contract.

### Requirement: Dedicated management client

`pathchordctl` SHALL provide a role-aware, resource-oriented local management
interface for Ingress and Egress. Canonical read commands SHALL use `get` and
`describe` forms, enrollment mutations SHALL remain grouped under `enroll`,
and existing documented status and enrollment spellings SHALL remain accepted
as compatibility aliases while the redesigned interface is introduced. The
client SHALL preserve the versioned local control envelope, actor capabilities,
and generation checks.

#### Scenario: Canonical status command

- **WHEN** an operator runs `pathchordctl get status` without a role or socket override
- **THEN** the client sends the existing status request to the Ingress endpoint
  selected by socket discovery and renders the result
  using the selected output mode.

#### Scenario: Compatibility status command

- **WHEN** an operator runs `pathchordctl status`
- **THEN** the client performs the same operation and endpoint selection as
  `pathchordctl get status`.

#### Scenario: Enrollment resource commands

- **WHEN** an operator reads an enrollment or runs an `enroll` mutation
- **THEN** the client addresses the local Egress authorization endpoint,
  preserves the existing authorization operation and generation precondition, and renders
  the response using the selected output mode.

#### Scenario: Enrollment resolves omitted arguments

- **WHEN** an Egress authorization mutation omits its expected generation or
  `enroll add` omits the Egress ID
- **THEN** the client reads the omitted values from the selected Egress
  endpoint and sends the mutation to that endpoint. A generation conflict
  reports the current generation and requires a fresh operator invocation.

#### Scenario: Confirm destructive authorization changes

- **WHEN** an operator requests enrollment revoke or delete
- **THEN** the client requires interactive confirmation or explicit `--yes`
  before sending the mutation.

#### Scenario: Configure an enrolled peer on Ingress

- **WHEN** an Ingress operator uses `config create` or `config patch` to
  configure a peer with a verified Egress ID, public-key fingerprint, and reachable endpoints
- **THEN** the client validates the complete Ingress resource graph, updates
  the local managed `Egress` YAML, and reports restart required for a topology
  change. Egress authorizations remain writable only through Egress management.

#### Scenario: Select the other local service

- **WHEN** an operator supplies global `--role egress` before or after a status,
  diagnostics or diagnostic export command
- **THEN** discovery targets Egress and status aliases use the same selection.
  An explicit socket still bypasses discovery and an explicit role mismatch fails.

### Requirement: Actionable terminal views

The client SHALL group help by purpose, document commands and options with
defaults, applicable roles and examples, and offer offline `version` and
`completion bash|zsh|fish|powershell`. Human views SHALL render authorized
fields with bounded, terminal-safe text and distinguish missing, stale and
redacted data. JSON and YAML SHALL retain existing response envelopes.

#### Scenario: Inspect a degraded service

- **WHEN** a running service reports degraded observations and a failed reload
- **THEN** status distinguishes process state, data connectivity, uptime,
  generation, Session and Path counts where available, and describe status
  shows nested health, freshness and reload reason without object placeholders.

#### Scenario: Inspect diagnostics and enrollment

- **WHEN** a user reads diagnostics or enrollment data
- **THEN** diagnostics show the latest Path termination and reason counters
  or an explicit absence, enrollment lists align identity, state, generation
  and labels, and details include authorized nested fields and truncation notices.

#### Scenario: Recover from failure

- **WHEN** a socket is missing, denied or timed out, validation fails, a resource
  is missing or a generation conflicts
- **THEN** stderr identifies the relevant endpoint or source, role, available
  resource, field or generation context and a safe corrective command or action.
  Sensitive values stay hidden and structured stdout remains parseable when emitted.

### Requirement: Consistent targeting and diagnostic export

The client SHALL accept global `--role ingress|egress`, retain existing config
role and initialization rules, default ordinary runtime discovery to Ingress and
enrollment to Egress, and preserve explicit socket access to either role for
shared reads. Both daemons SHALL accept `--socket` and Egress SHALL retain
`--control-socket` as an alias. Conflicting targets SHALL fail before mutation.

#### Scenario: Reject incompatible operations

- **WHEN** an enrollment mutation specifies Ingress or an Ingress-only query specifies Egress
- **THEN** the command reports the supported role without sending that operation.

#### Scenario: Export with independent destination and format

- **WHEN** `export-diagnostics --file FILE` uses `-o json` or `--output yaml`
- **THEN** the file contains the bounded JSON snapshot and stdout contains one
  selected-format document with the destination path on success.

#### Scenario: Preserve existing file arguments

- **WHEN** the legacy export command uses command-local `--output FILE` without `--file`
- **THEN** the token remains a filename even for a name like `json`, legacy
  path output and error formatting remain compatible and stderr recommends
  `--file`. Missing destinations and conflicting formats fail before writing.

### Requirement: Predictable resource selection

The client SHALL support `get TYPE`, `get TYPE NAME`, `get TYPE/NAME` and
named `describe` for enrollments on Egress and Sessions, Paths, Streams,
listeners and subscriptions on Ingress. `config get` SHALL support the same
list and named selectors for authored kinds. Types accept registered singular
and plural aliases case-insensitively. Names preserve exact spelling.

#### Scenario: Resolve a named resource

- **WHEN** the operator selects `enrollment foo`, `enrollments/foo` or
  `enroll get --ingress-id foo`
- **THEN** each reads the same Egress record and reports a missing record distinctly
  from an empty list.

#### Scenario: Inspect runtime resources

- **WHEN** a user lists or describes runtime resources
- **THEN** rows expose stable selectable identities and state, details include
  authorized observations and freshness, and Path and Stream identities use
  `SESSION_ID:PATH_ID` and `SESSION_ID:STREAM_ID` respectively. Ambiguous
  selectors and unsupported peer operations produce actionable errors.

#### Scenario: Select authored resources

- **WHEN** a user selects `config get egress` with `-A` or `--all-namespaces`
- **THEN** rows include namespace and source across namespaces. Without that
  flag the default namespace or `-n` applies. Combining all namespaces with
  a name or explicit namespace fails before lookup.

### Requirement: Scriptable service checks

The client SHALL provide `is-active` for a running role, `is-ready` for a
running role with fresh operational required listeners and control service,
and `is-connected` for a running role with fresh evidence of a ready Ingress
Path or active Egress Path in a live Session. Readiness SHALL permit idle
service. These checks SHALL leave admission policy unchanged.

#### Scenario: Check an idle service

- **WHEN** a healthy listening service has no Sessions
- **THEN** active and ready exit 0 and connected exits 1. Each predicate
  accepts `--quiet` to suppress normal output. Invalid usage exits 2 and
  unavailable, stale required evidence or query failures exit 3 with diagnostics.

#### Scenario: Extract a property

- **WHEN** `show` selects `--property=ReadyPaths --value` on Ingress
- **THEN** stdout contains the decimal count and newline alone. Unfiltered
  human output uses stable property names and values, and unknown or unavailable
  properties fail without fabricating zero.

#### Scenario: Wait for an observed condition

- **WHEN** `wait --for=active|ready|connected` polls with a positive
  `--timeout` duration (default 30 seconds)
- **THEN** it exits 0 on fresh satisfaction, 1 on deadline without satisfaction,
  2 on invalid usage or 3 on query failure. The deadline includes discovery
  and in-flight reads. Cancellation stops polling.

### Requirement: Extended resource views and discovery

The client SHALL offer `-o wide`, `-o name` and table-only `--no-headers`
for lists, human `-w` or `--watch` for runtime get and status, and offline
`api-resources` and `explain` based on supported types and schema fields.

#### Scenario: Select output and follow changes

- **WHEN** a user requests wide, name or watch output
- **THEN** wide adds role-specific columns, name emits one reusable selector
  per row in its namespace, and watch displays an initial snapshot then bounded
  serial refreshes until cancellation or error. Watch with JSON or YAML fails
  before reads to preserve single-document output.

#### Scenario: Discover a field offline

- **WHEN** a user runs `api-resources` or `explain egress.spec` without a daemon
- **THEN** discovery lists types, aliases, scope, roles and verbs, and explanation
  reports schema types, required fields and defaults without reading credentials.
  Unknown fields fail with valid alternatives.

### Requirement: Transactional declarative configuration

`config diff` and `config apply` SHALL accept `-f FILE` or `-f -` for bounded
YAML documents and compare complete desired resources by kind, namespace and
name. Apply SHALL create or replace specified managed documents only, preserve
unmentioned resources and require explicit adoption of hand-authored identities.
Both SHALL enforce the existing full graph, source and role constraints.

#### Scenario: Preview and repeat a change

- **WHEN** a valid desired bundle differs
- **THEN** diff exits 1 with a redacted preview and apply with `--dry-run`
  previews without writing. Apply commits atomically and reports activation
  separately. Repeating it makes no file change and diff exits 0. Diff errors exit 2.

#### Scenario: Reject unsafe publication

- **WHEN** input duplicates an identity, targets an unmanaged document or
  single-file source, violates the EgressService boundary, fails validation
  or races a source change
- **THEN** no partial edits, implicit adoption, authorization changes or daemon
  restarts occur and the error identifies the corrective action.

### Requirement: Local control endpoint discovery

When `--socket` is absent, `pathchordctl` SHALL try a deterministic,
role-specific list starting with the configured `controlSocket` when available,
followed by standard endpoints. The client SHALL select an endpoint before
sending a mutation. Candidates SHALL be
de-duplicated, Windows named-pipe defaults SHALL remain supported, and an
explicit `--socket` SHALL bypass discovery.

#### Scenario: Packaged runtime socket is found automatically

- **WHEN** the packaged daemon listens at `/run/pathchord/ingress.sock` and no
  explicit socket is supplied
- **THEN** `pathchordctl get status` connects to that endpoint without emitting
  a raw missing-file transport error.

#### Scenario: Standard Unix candidates are searched

- **WHEN** no explicit socket is supplied on Unix
- **THEN** the client checks, in deterministic order, the applicable
  `$XDG_RUNTIME_DIR/pathchord/<role>.sock`, `$HOME/.config/pathchord/<role>.sock`,
  `/run/pathchord/<role>.sock`, and `/var/run/pathchord/<role>.sock` paths,
  removing duplicate paths before attempting connections.

#### Scenario: FreeBSD runtime alias is found automatically

- **WHEN** the daemon listens at `/var/run/pathchord/egress.sock` and no
  explicit socket is supplied
- **THEN** an enrollment command tries that candidate after earlier candidates
  and connects successfully.

#### Scenario: Candidate failure continues discovery

- **WHEN** a candidate cannot connect or pass the read-only discovery probe
- **THEN** the client records the failure and tries the next distinct candidate.

#### Scenario: Mutation response is lost

- **WHEN** a mutation may have been sent and the response cannot be read
- **THEN** the client reports an uncertain outcome without sending that
  mutation to another candidate.

#### Scenario: Discovery failure is actionable

- **WHEN** no candidate completes the request
- **THEN** the client exits unsuccessfully and reports the selected role, every
  candidate checked, and the relevant transport failures on stderr.

### Requirement: Human and structured output modes

`pathchordctl` SHALL accept global `--output <mode>` and `-o <mode>` options
with modes `human`, `json`, and `yaml`. The default mode SHALL be `human`.
Structured JSON and YAML output SHALL be emitted only when explicitly selected,
shall represent the same response data, and SHALL remain valid as a single
machine-readable document on stdout. Human output SHALL be readable in a
terminal and SHALL include the principal status or enrollment fields without
requiring JSON parsing.

#### Scenario: Status defaults to human output

- **WHEN** an operator runs `pathchordctl get status` without `-o`
- **THEN** stdout contains the human-readable status view and is not a JSON or
  YAML serialization of the response envelope.

#### Scenario: JSON output is explicit

- **WHEN** an operator runs `pathchordctl get status -o json`
- **THEN** stdout contains one valid pretty-printed JSON document representing
  the response, and diagnostics remain on stderr.

#### Scenario: YAML output is explicit

- **WHEN** an operator runs `pathchordctl get enrollments --output yaml`
- **THEN** stdout contains one valid YAML document representing the response.

#### Scenario: Structured response error

- **WHEN** the local service returns a typed error and a structured output mode
  was selected
- **THEN** the client exits unsuccessfully and emits a stable structured error
  document in the selected format without mixing human status text into stdout.

### Requirement: Unified role configuration layout

Ingress, Egress, and `pathchordctl` SHALL use one role-aware path model for
configuration resources, runtime sockets, state, and private credentials.

#### Scenario: Regular-user paths

- **WHEN** a regular Unix account uses defaults
- **THEN** resources use `~/.config/pathchord/{ingress,egress}`, sockets use
  `$XDG_RUNTIME_DIR/pathchord`, and role state uses
  `~/.local/state/pathchord/{ingress,egress}`.

#### Scenario: Packaged service paths

- **WHEN** a packaged service account uses defaults
- **THEN** resources use `/etc/pathchord/{ingress,egress}`, sockets use
  `/run/pathchord`, and role state uses `/var/lib/pathchord/{ingress,egress}`.

#### Scenario: No working-directory state fallback

- **WHEN** no explicit state path is supplied
- **THEN** the daemon resolves state from the role path model and does not
  create default state relative to the current working directory.

### Requirement: Configuration lifecycle commands

`pathchordctl` SHALL provide role-aware `config init`, `validate`, `paths`, and
`view` commands for creating, checking, and explaining effective configuration.

#### Scenario: Role initialization

- **WHEN** an operator runs `config init --role ingress` or `--role egress`
- **THEN** the client creates missing role directories and templates, asks
  whether to generate a missing identity, and performs no remote enrollment.

#### Scenario: Development initialization

- **WHEN** an operator runs `config init --both`
- **THEN** the client creates both role layouts for same-host development and
  clearly identifies the result as a development setup.

#### Scenario: Configuration validation

- **WHEN** an operator runs `config validate`
- **THEN** the client validates the complete selected resource graph and
  reports source, resource, path, and field diagnostics without starting a
  daemon.

#### Scenario: Effective paths are inspectable

- **WHEN** an operator runs `config paths`
- **THEN** the client reports each effective path, its source or precedence
  layer, role, and relevant filesystem permission state.

### Requirement: Configuration-first startup overrides

Resources SHALL be the primary startup configuration source. CLI overrides SHALL
be limited to source selection, socket selection, logging/debugging, and
explicitly temporary identity overrides.

#### Scenario: Resource values are effective defaults

- **WHEN** a resource and a matching default are both present
- **THEN** the resource value is used and the effective view identifies its
  resource provenance.

#### Scenario: Temporary identity override

- **WHEN** an operator supplies an explicit temporary identity override
- **THEN** it takes precedence for that invocation and the authored resource is
  not modified.

### Requirement: Effective configuration secret handling

`config view` SHALL redact secrets by default and SHALL restrict secret reveal
to an explicit interactive-terminal operation.

#### Scenario: Default configuration view is redacted

- **WHEN** an operator runs `config view` without a reveal option
- **THEN** secret values and private identity material are omitted or redacted.

#### Scenario: Secret reveal requires an interactive terminal

- **WHEN** an operator requests `config view --reveal-secrets`
- **THEN** the client permits it only when stdout is an interactive terminal,
  rejects JSON/YAML output and redirection, and never emits private identity
  material.

### Requirement: Declarative resource editing

Resource edit commands SHALL resolve ownership and validate the complete graph before writing. Local file-backed managed edits SHALL update the managed YAML file. Sync-owned edits SHALL use the synchronization workspace without implicit signing or publication. Local database edits SHALL use the owning local transaction without adoption. No edit SHALL directly mutate runtime state.

#### Scenario: Create a managed resource

- **WHEN** an operator runs `config create` for a valid resource against a
  directory source
- **THEN** the client validates the complete candidate, atomically updates
  `managed.yaml`, and reports the file change and restart or reload requirement.

#### Scenario: Patch or delete a resource

- **WHEN** an operator runs `config patch` or `config delete` for a resource managed in
  the local YAML file
- **THEN** the client applies the identity-based change to `managed.yaml`,
  rejects unresolved references or duplicates, and leaves all files unchanged
  when validation fails.

#### Scenario: Edit a sync-owned resource

- **WHEN** an operator patches a sync-owned resource or explicitly confirms its deletion
- **THEN** the client stages an uncommitted change in its owning workspace, reports activation separately and does not create a duplicate entry in `managed.yaml`.

#### Scenario: Single-file source is read-only for resource editing

- **WHEN** an operator requests an edit to a declaration in the selected
  single configuration file
- **THEN** the client refuses the edit and instructs the operator to migrate to
  a directory source first.

#### Scenario: Database resource beside a single user file

- **WHEN** a sync-owned resource is held in managed storage alongside a single selected user file
- **THEN** validated workspace edits remain available without changing that file or creating a managed YAML duplicate.

#### Scenario: Editing after localization

- **WHEN** an operator patches or confirms deletion of a localized database resource
- **THEN** the local transaction preserves unlink decisions and updates any materialized copy consistently without writing a selected single user file, requiring adoption or queuing synchronization.

### Requirement: User-resource adoption

The client SHALL support explicit adoption of user-authored resources into the
managed YAML file while preserving unrelated source content. It SHALL reject direct adoption of sync-owned entries until explicit `sync localize` transfers ownership.

#### Scenario: File contains a sync-owned resource

- **WHEN** a single or bulk adoption includes a sync-owned declaration
- **THEN** the entire adoption stops before changing files and identifies the resource requiring localization.

#### Scenario: User-owned declaration with sync associations

- **WHEN** an otherwise eligible user file also carries content shared with a remote source
- **THEN** adoption follows the normal local file procedure, preserves the associations and emits no second declaration.

#### Scenario: Adopt one resource

- **WHEN** an operator runs `config adopt <kind>/<name>` for an eligible local declaration
- **THEN** the client previews the managed addition and source removal, requires
  a second confirmation, then commits both sides only after full validation.

#### Scenario: Adopt all resources from one file

- **WHEN** an operator runs `config adopt --all-from <file>` on eligible local declarations
- **THEN** the client previews every selected resource and requires explicit
  confirmation before moving them into `managed.yaml`.

#### Scenario: Adoption preserves source organization

- **WHEN** selected resources are adopted from a user-authored file
- **THEN** only those resource documents are removed, while unrelated
  documents, comments, and an empty source file remain present.

#### Scenario: Adoption failure is atomic

- **WHEN** validation, permission, fingerprint, or replacement checks fail
- **THEN** neither the managed file nor source files are changed and the client
  reports the failed check.

#### Scenario: Interrupted adoption is recovered

- **WHEN** adoption is interrupted while replacing files
- **THEN** the next PathChord configuration load or edit recovers a complete
  pre-adoption or post-adoption bundle before consuming it.

### Requirement: Static configuration activation reporting

Configuration edits SHALL report desired-file changes separately from active
runtime activation and SHALL never restart a daemon implicitly.

#### Scenario: Static Egress edit

- **WHEN** an Egress startup field is changed through a managed resource edit
- **THEN** the file is updated after validation, the active runtime is left
  unchanged, and the result reports `restart required`.

#### Scenario: Ingress dynamic edit

- **WHEN** an eligible dynamic Ingress resource is edited
- **THEN** the existing Ingress reload path may publish it, while static edits
  retain their restart requirement.

#### Scenario: Egress watcher observes an edit

- **WHEN** an Egress source file changes while Egress is running
- **THEN** its watcher marks restart required and does not apply the candidate
  to the active runtime.

### Requirement: Egress resource editing boundary

Egress configuration editing SHALL operate only on the single `EgressService`
resource and SHALL remain separate from Egress authorization control operations.

#### Scenario: Minimal EgressService edit

- **WHEN** an operator creates or patches an Egress source with one
  `EgressService` containing `bind` or `binds`
- **THEN** the client accepts the resource graph, resolves omitted service
  identity and private paths from the role defaults, and reports restart status.

#### Scenario: Second EgressService is rejected

- **WHEN** an operator attempts to create an `EgressService` while the selected
  source already contains one
- **THEN** the edit is rejected and the managed file remains unchanged.

#### Scenario: Last EgressService cannot be deleted

- **WHEN** an operator attempts to delete the only `EgressService` in an Egress
  source
- **THEN** the edit is rejected because the resulting source would be invalid.

#### Scenario: Egress edit does not use control protocol

- **WHEN** an operator edits Egress binds, identity paths, resource limits,
  DNS behavior, or Web settings
- **THEN** the client updates YAML locally without connecting to the Egress
  control socket and reports `restart required`.

#### Scenario: Authorization remains a control operation

- **WHEN** an operator enrolls, enables, disables, revokes, or deletes an
  Ingress authorization
- **THEN** `pathchordctl` uses the existing Egress control operation and does not
  encode the authorization database contents in `EgressService` YAML.

### Requirement: Retained package state paths

Packaged Ingress upgrades SHALL retain the package state and credential paths when previous resource files omit their startup fields. Explicit resource fields SHALL take precedence.

#### Scenario: An operator retains a customized package configuration

- **WHEN** a package upgrade removes legacy daemon directory arguments and the retained resources omit those paths
- **THEN** the daemon and local path inspection resolve the existing package directories

### Requirement: TLS identity provisioning

Key generation SHALL create a private PATHCHORD-IDENTITY-V2 file containing an ML-DSA-65 certificate and matching PKCS#8 key, and publish only its public-key fingerprint. Daemons SHALL reject other identity formats.

#### Scenario: Initialization creates a missing identity

- **WHEN** `config init` generates a missing role identity
- **THEN** that role's result includes its fingerprint in `public_key` and omits the field when reusing an existing file

#### Scenario: A service receives an obsolete identity

- **WHEN** the configured identity lacks the required v2 tag
- **THEN** startup fails without generating or trusting a replacement

### Requirement: Android foreground VPN ownership

The Android application SHALL support Android API 28 and later on arm64-v8a and x86_64. It SHALL host only Ingress in a foreground VPN service with private in-process management, without root, separate daemon installation, CLI or host route manipulation. Only the system-authorized service SHALL establish capture. It SHALL expose active status and a stop action independently of UI lifetime.

#### Scenario: Consent is unavailable

- **WHEN** VPN preparation is denied or establishment fails
- **THEN** the app reports inactive capture, releases partial resources and starts no substitute listener.

#### Scenario: Activity recreation during forwarding

- **WHEN** the activity is recreated during forwarding
- **THEN** it reconnects to the existing service without starting another reactor or replacing the Session.

#### Scenario: Revocation races with stop

- **WHEN** Android revokes VPN access while the user stops the service
- **THEN** admission stops, pending I/O is cancelled, owned descriptors are closed once, workers terminate and stale callbacks cannot reactivate capture.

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

### Requirement: Optional desktop ownership

Windows and Linux SHALL offer a shared optional Ingress desktop experience. The client SHALL distinguish an independent service from its own per-user process, preserve OS endpoint protections and work without an enabled Web Gateway. Headless Linux and FreeBSD deployments SHALL remain independent of desktop packages.

#### Scenario: Existing service

- **WHEN** a desktop user attaches to an independent service and quits the client
- **THEN** the service remains running and the user is informed of its continued activity

#### Scenario: Endpoint access denied

- **WHEN** the selected endpoint denies access
- **THEN** the client offers recovery guidance without launching another process or redirecting the operation

#### Scenario: First launch

- **WHEN** no service exists and a user chooses local setup
- **THEN** the client validates configuration before starting per-user Ingress and shows the effective listener and routing mode

#### Scenario: No tray available

- **WHEN** the desktop does not provide a tray
- **THEN** window controls expose all tray operations and closing cannot strand a hidden window

### Requirement: Desktop profile editing

The desktop SHALL share a profile draft between structured and YAML views, protect managed identity and credentials, review changes and validate before saving.

#### Scenario: Stale draft

- **WHEN** the selected profile or its revision changes
- **THEN** saving the previous draft fails without overwriting the current profile

#### Scenario: Failed application

- **WHEN** an updated desktop-owned configuration fails startup
- **THEN** the host attempts to restore the prior configuration and process and reports incomplete recovery

### Requirement: Desktop process lifetime

The Ingress daemon SHALL accept `--exit-on-stdin-close` for supervised launches. EOF on the inherited private stdin pipe SHALL request the same coordinated shutdown as a service stop signal. Without the flag, stdin closure SHALL have no effect. An attachment to an existing service SHALL never obtain this ownership channel.

#### Scenario: Desktop owner exits unexpectedly

- **WHEN** the daemon loses its last private stdin writer during a supervised launch
- **THEN** the daemon initiates normal shutdown, including proxy restoration and control endpoint cleanup

### Requirement: Accessible navigation and status

Graphical clients SHALL support English and Simplified Chinese, light and dark themes, non-color status cues and accessible action names. Desktop and Console SHALL support keyboard navigation. Human CLI views SHALL distinguish stale, missing and current evidence without changing structured envelopes or automation exit codes.

#### Scenario: Narrow Console

- **WHEN** an operator uses a 390 CSS pixel viewport
- **THEN** all authorized destinations and row actions remain discoverable without horizontal page scrolling

#### Scenario: Tablet reflow

- **WHEN** a tablet changes from two panes to one at larger text sizes
- **THEN** the selected resource and draft remain available with readable actions

### Requirement: Best-effort macOS support

macOS support is best effort. Releases MAY omit macOS packages and desktop functionality. Missing or failed macOS builds or tests SHALL NOT block acceptance or publication for other platforms.

#### Scenario: Optional macOS validation

- **WHEN** macOS validation is unavailable or fails and all required targets pass
- **THEN** the release can proceed without macOS artifacts or test evidence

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

### Requirement: Client feature alignment

Clients SHALL preserve platform ownership, expose measured traffic and support validated local editing.

#### Scenario: External service

- **WHEN** a desktop attaches to an independent service
- **THEN** node actions remain unavailable

### Requirement: Opt-in desktop TUN routes

Desktop Ingress SHALL require a separate explicit choice before installing
host capture routes. Elevated Windows device handling SHALL remain separate
from the renderer and profile owner.

#### Scenario: Capture owner exits

- **WHEN** an opted-in desktop capture stops or loses its controlling process
- **THEN** the temporary adapter and its routes are released without replacing administrator routes

### Requirement: Optional desktop MCP integration

Windows and Linux desktop packages SHALL include a local stdio launcher and
a remote MCP host with optional OS service installation. Each transport SHALL default
to disabled and require separate local opt-in.

#### Scenario: Fresh installation

- **WHEN** installation finishes
- **THEN** neither MCP transport accepts requests

### Requirement: Local client administration

Desktop settings SHALL show the effective listener address, port, certificate
health, access requirements, connected clients, grants and audit history.
Local administrators SHALL be able to issue, rotate and revoke pre-shared
keys, configure permissions and export credential-free connection settings.
Headless packages SHALL remain independent.

#### Scenario: Loopback access boundary

- **WHEN** the owner starts a desktop listener on loopback
- **THEN** settings indicate that local clients may read status without a key
- **AND** clients need a key for additional permissions

#### Scenario: Configure only local access

- **WHEN** the owner enables stdio and copies the launch configuration
- **THEN** it contains an absolute executable path and no credentials
- **AND** no MCP network listener starts

#### Scenario: Unsafe remote configuration

- **WHEN** the bind address or port is unspecified or TLS or authentication setup fails
- **THEN** the remote service stays unavailable and reports the cause locally
- **AND** it never falls back to plaintext, anonymous access or a broader bind

### Requirement: Desktop management lifetime and ownership

Remote management and pending recovery SHALL survive closing the desktop
window and restarting managed Ingress. A separate local recovery supervisor
SHALL retain pending deadlines across management restarts. MCP SHALL respect
OS privileges, explicit enrollment and existing desktop ownership restrictions.

#### Scenario: Quit a desktop session

- **WHEN** the user explicitly quits a desktop session without installed services
- **THEN** MCP stops accepting calls, pending changes roll back before exit and desktop-owned Ingress stops
- **AND** hiding the window in the tray does not trigger this sequence

#### Scenario: Installed service

- **WHEN** the user quits with an OS-installed service running
- **THEN** only components managed by the OS service manager may continue in the background
- **AND** a login startup entry or an enabled MCP preference does not confer service ownership

#### Scenario: Independent attachment

- **WHEN** a client with service control permission attaches to a read-only independent service
- **THEN** it cannot replace its profile, stop it or acquire its supervision channel

#### Scenario: Disable during pending commit

- **WHEN** the owner disables remote MCP while confirmation is pending
- **THEN** remote access ends immediately and local recovery remains armed

### Requirement: Desktop geodata imports

The desktop SHALL offer explicit local and public HTTPS imports for GeoSite and GeoIP, including GitHub and CDN choices. It MUST validate the selected V2Fly format before staging a private local copy and MUST keep the URL out of the configuration. Downloading MUST NOT apply a profile.

#### Scenario: User downloads a database

- **WHEN** the user requests a valid database for the current profile revision
- **THEN** the draft references a local copy for review and the saved profile remains unchanged

#### Scenario: Import fails

- **WHEN** a destination or redirect is unsafe, the download exceeds 64 MiB or 90 seconds, the selected decoder fails, or the profile revision changes
- **THEN** the operation fails without replacing the previous database reference or exposing the URL in errors

### Requirement: Single desktop graph

The desktop SHALL manage one local graph initialized with direct fallback and loopback listening. It SHALL omit profile selection, separate whole-graph replacement from enrollment and preserve identity.

#### Scenario: Save an Egress

- **WHEN** a verified connection card or approved invitation is saved
- **THEN** existing providers, routing rules and listeners remain unchanged and no catch-all is added

#### Scenario: Independent desktop directories

- **WHEN** the operator opens the desktop with --config-dir or -C
- **THEN** the given private root owns its own device ID, key, providers and runtime state and an omitted option uses the last successful UI selection or the application default

#### Scenario: Switch directories

- **WHEN** a user confirms another directory on the Configuration page showing the active root and saved resource counts
- **THEN** the client validates the directory, restarts only a running owned service and attempts to restore the previous service if startup fails

#### Scenario: Target changes during confirmation

- **WHEN** the destination's saved settings, preferences or device key change after directory review
- **THEN** the desktop rejects the stale selection before stopping the current service

### Requirement: Desktop subscription details and routing

The desktop SHALL default new subscriptions to private caches under the active directory with a maximum age of 86400 seconds, preserve explicit cache settings and associate live nodes by canonical subscription identity. Local routing SHALL open visually with YAML as an optional view.

#### Scenario: Subscription inventory

- **WHEN** subscriptions with equal names in different namespaces supply nodes
- **THEN** each list shows only its own nodes and reports incomplete observations

#### Scenario: Open routing

- **WHEN** a desktop owner opens Routes
- **THEN** the visual rules editor is available immediately without a YAML entry screen

### Requirement: Desktop remote MCP certificate lifecycle

The desktop SHALL support generating a self-signed certificate for a specific listen IP without starting a listener. On explicit remote startup it SHALL generate a pair when both files are absent. Existing credentials SHALL NOT be overwritten. Local MCP SHALL retain default read-only access.

#### Scenario: Export the public certificate

- **WHEN** an operator views, copies or exports a certificate
- **THEN** only the parsed public leaf is exposed and no private key material is included

#### Scenario: Incomplete credentials

- **WHEN** a certificate or key is missing from an existing pair
- **THEN** startup fails and the remaining file is preserved

### Requirement: Stopped desktop subscription management

The desktop SHALL allow refreshing a saved, enabled remote subscription with a private cache while stopped and fetch after a user adds one in the subscription form. Both Subscriptions and Nodes SHALL show verified, unexpired cached nodes without opening listeners, enabling capture or claiming live health. Only the active local directory may be used.

#### Scenario: Reopen without service

- **WHEN** the user reopens a directory containing a valid committed snapshot
- **THEN** nodes appear under the matching subscription with unknown health without network access or disclosure of credentials

#### Scenario: Failed refresh

- **WHEN** a stopped refresh fails or the source changes during the fetch
- **THEN** the client reports failure and does not replace the committed snapshot with the failed or stale result

### Requirement: Actionable enrollment guidance

Ingress clients SHALL expose the current public device request and independently verifiable Web and CLI enrollment guidance without disclosing private credentials. The Egress Console SHALL offer a connection card handoff after manual enrollment.

#### Scenario: Missing connection evidence

- **WHEN** a saved Egress has no fresh active Session and ready Path
- **THEN** the desktop distinguishes missing evidence from a rejected invitation and provides checks appropriate to the available observations

#### Scenario: Copy enrollment instructions

- **WHEN** a user copies an enrollment command
- **THEN** it uses the current Ingress ID and complete public fingerprint and does not execute or submit an authorization

### Requirement: Localized subscription names

The desktop subscription form SHALL support nonempty Unicode display names of up to 256 UTF-8 bytes without control characters. The desktop SHALL retain the resource ID when a user renames an existing subscription.

#### Scenario: Rename a subscription with a hidden URL

- **WHEN** the user edits only the display name and saves
- **THEN** the new name appears in the subscription view and the saved URL, cache path and node association remain unchanged

### Requirement: Resource display names

Desktop forms SHALL separate Unicode presentation names from resource identifiers for all editable resource kinds. Existing IDs SHALL remain stable during display edits. Named references SHALL store IDs and show corresponding display names.

#### Scenario: Egress alias

- **WHEN** an operator assigns a local name to an Egress
- **THEN** the authenticated ID and saved fingerprint stay unchanged and routing continues to reference that ID

### Requirement: Optional synchronization and independent delivery

PathChord SHALL support standalone roles with no Sync Server dependency, discovery or mandatory lease. The separately versioned TypeScript and Hono service `pathchord-sync` SHALL ship shared API behavior and Web assets on Node.js with SQLite in Docker and on Cloudflare Workers with D1. Rust daemon builds SHALL remain independent of server build tooling. Releases SHALL provide GHCR images for linux/amd64 and linux/arm64, a Workers package and one-click deployment entry, migrations and OpenAPI.

#### Scenario: No reachable Sync Server

- **WHEN** a device starts or restarts with its sources offline
- **THEN** independently valid local configuration and authorizations still permit forwarding, new Paths and Sessions without renewal or an online management check.

#### Scenario: Equivalent deployments

- **WHEN** identical authorized clients use either supported deployment
- **THEN** registration by invitation, incremental reads, conflict outcomes and recovery use the same protocol without deployment-specific client settings.

### Requirement: Per-source reachability and scheduling

Each source SHALL default to direct HTTPS and allow manual checks. Automatic sources SHALL default to five-minute polling with immediate startup and network recovery checks and jittered exponential retry. Clients SHALL support system and explicit HTTP or SOCKS5 proxies and Ingress SHALL also support its active routing policy. Clients SHALL prevent loops, avoid silently falling back to direct access and keep connectivity settings local.

#### Scenario: Configured proxy unavailable

- **WHEN** a source needs an unavailable proxy or a route that recursively depends on the same sync request
- **THEN** the client reports that source unavailable, retries with backoff and sends no direct fallback request.

#### Scenario: Multiple sources after reconnection

- **WHEN** the network returns with two enabled automatic sources and an offline queue
- **THEN** each source checks its own current state before processing its queue and one failure does not block the other.

### Requirement: Single active binding and portable migration

Clients SHALL bind each stable Namespace UUID to one active server. Clients SHALL support platform-neutral export, import and reconstruction from multiple device copies. Migration SHALL preserve verifiable history, signatures, trust continuity and permanent revocations, require new Tokens and explicit local endpoint confirmation, and report incomplete or conflicting evidence. Automatic failover and implicit trust in restored state SHALL be prohibited.

#### Scenario: Divergent old server

- **WHEN** an old instance offers later independent changes after a manual cutover
- **THEN** the client handles them through recovery review without silently changing the active endpoint or accepting a fork.

#### Scenario: Partial device reconstruction

- **WHEN** recovered devices hold different subsets of the Namespace
- **THEN** absence never deletes a resource, unverifiable content waits for review and uncertain identity authority stays disabled.

### Requirement: Local recovery mode

Clients SHALL persist and back up trust decisions separately from ordinary synchronization data. On database corruption they SHALL preserve original files, suspend automatic synchronization and signing, retain independently verifiable configuration, deny uncertain grants and offer recovery of pending work. They SHALL NOT bootstrap trust or erase revocations automatically.

#### Scenario: Corruption at restart

- **WHEN** the workspace database is unreadable and some local configuration is independently valid
- **THEN** the role retains that configuration where its graph validates, reports recovery mode and refuses to infer missing trust from a remote snapshot.

### Requirement: Destination-specific migration consent

On verified migration clients SHALL retain Namespace trust history, authorizations, denials, resource mappings, local policies and pending work. They SHALL pause delivery and require local confirmation of the endpoint, network mode, sensitive upload permissions, automatic commit, push and signing. A fresh Token SHALL be required. Clients SHALL NOT silently reuse proxy credentials.

#### Scenario: Same Namespace on a different host

- **WHEN** the client confirms the same Namespace and trusted history on a new server
- **THEN** existing grants, local trust and filters remain effective but no outbound client content, including drafts and retries, reaches the target before destination review, independently of prior archive transfer consent.

#### Scenario: Sensitive uploads declined after migration

- **WHEN** the user resumes ordinary delivery but declines subscription sharing or automatic signing
- **THEN** queued work is checked against current access and consent before sending, disallowed content stays pending and no declined automation runs.

#### Scenario: Unrelated target still reachable

- **WHEN** a pending multi-target change includes a migrating Namespace
- **THEN** only that destination pauses, acknowledged deliveries remain acknowledged and other destinations retain their own settings.

### Requirement: Complete transfer and independent device approval

Normal migration SHALL preserve the complete retained Namespace, Epoch and highest allocated Revision. The operator SHALL confirm sensitive-data warnings before backup export and again before any transfer to the import target. Clients SHALL treat subsequent device publishing consent independently. Filtered exports SHALL NOT qualify for migration. Reconstruction of incomplete evidence SHALL be isolated from ordinary archive import.

#### Scenario: Archive includes a former credential

- **WHEN** a current configuration contains no credentials but a retained historical or pending change contains one
- **THEN** the operator still receives both warnings and declining import prevents any archive transfer to the target.

#### Scenario: Publication after migration

- **WHEN** a full archive has been accepted and local delivery is still paused
- **THEN** the server preserves the existing Revision floor and the device does not send queued changes until destination review and reconciliation complete.

### Requirement: Original Genesis restoration

Only the identical original signed initialization Commit and Genesis Checkpoint from a trusted retained copy SHALL be eligible to repair damaged Genesis storage. Clients SHALL verify both initial Owner approvals and the original publication identity independently. Repair SHALL preserve evidence, audit, authority, Epoch, Revision and later history. A newly signed substitute SHALL NOT be accepted.

#### Scenario: Verified original recovered

- **WHEN** an independent backup supplies the exact original signed statements and publication references
- **THEN** storage repair consumes no Revision and clients verify continuity and local root confirmation before resuming.

#### Scenario: Same Owner submits a replacement

- **WHEN** a full-scope Admin offers a regenerated Genesis signed by the original Owner
- **THEN** the replacement is refused even if its keys and proposed settings match.

### Requirement: Recovery without an original trust root

When an identical valid Genesis cannot be recovered after review, the old Namespace SHALL be frozen. Recovery SHALL use a new Namespace UUID, fresh initialization, independent device confirmation and renewed review of salvaged data. Clients SHALL retain valid local configuration, permanent denials and explicit unlink decisions. No Token, Epoch switch or restoration SHALL reset the original root.

#### Scenario: Reconstruct under a fresh identity

- **WHEN** the original signed initialization cannot be verified from any trusted copy
- **THEN** the previous history stays frozen, the new Namespace receives no inherited trust or queued uploads, and recovered resources remain subject to review and local exclusions.

### Requirement: Recovery Epoch confirmation

Only incomplete-history recovery MAY replace an existing Epoch. Signed recovery SHALL require a verifiable original root. Every device SHALL explicitly confirm a change before resuming the source. Clients SHALL preserve the Namespace UUID, trust decisions, grants, permanent denials, resource mappings, unlink markers and pending work. Old-Epoch writes SHALL NOT transfer automatically.

#### Scenario: Complete migration

- **WHEN** an operator moves the quiesced Namespace to another host with a verified complete history
- **THEN** its Epoch stays unchanged and the next successful publication continues above the preserved head.

#### Scenario: Missing final history

- **WHEN** a recovery device has the selected history but cannot establish the old final Revision
- **THEN** it requires explicit local approval of the new Epoch even with valid recovery signatures, preserving current valid operation while paused.

### Requirement: Epoch-aware reconstruction

Reconstruction SHALL distinguish formal publications by Namespace UUID, Epoch and Revision, and resource occurrences by that version plus Resource UUID. Digest equality MAY permit payload reuse but SHALL NOT coalesce distinct history, parentage, receipts, signatures or Checkpoints. Conflicting evidence under the same identity SHALL remain available for review.

#### Scenario: Same content in different Epochs

- **WHEN** two devices supply the same Resource UUID and digest at A/101 and B/101 for one Namespace
- **THEN** both history entries retain their separate parents, receipts and verification evidence.

#### Scenario: Competing evidence under one version

- **WHEN** two copies identify the same Namespace, Epoch, Revision and Resource UUID with different payloads or conflicting ancestry
- **THEN** reconstruction retains both for review without choosing by arrival order.

### Requirement: Operator-controlled recovery cutover

The operator coordinator SHALL require separate transfer and activation decisions, preserve one active origin per device and refuse an unverified continuation. No server SHALL receive the other server’s credentials. Ordinary cutover SHALL require proof of the previous writer’s seal.

#### Scenario: Destination unavailable after seal

- **WHEN** the operator loses contact with the target after sealing the source
- **THEN** the coordinator holds the source sealed until it can verify the outcome.

#### Scenario: Lost old writer

- **WHEN** the coordinator cannot establish the final history
- **THEN** it blocks ordinary cutover and requires disaster recovery and independent device confirmation.

#### Scenario: Destination activation succeeds

- **WHEN** a client previously consented to archive transfer
- **THEN** the client still withholds its queue until destination review and reconciliation.

## Detailed contract

### MCP process boundaries

The stdio adapter is `pathchordctl mcp-stdio <endpoint>`. It MUST use the
explicit desktop endpoint only. Each desktop session owns its listener,
pre-shared key grants and child processes. Local permission extensions expire
on disable or exit. The OS service entry is `--mcp-service <root> <address>`.
Each host MUST exclusively lock a separate private state directory. A service
MUST NOT inherit an interactive grant, request elevation or assume ownership
of independently launched Ingress. Service shutdown first closes admission
and recovers pending changes. Enabling login startup grants no service rights.

Desktop remote MCP uses `mcp-cert.pem` and `mcp-key.pem` in the private
directory. Generated certificates cover the selected IP for one year. Startup
MUST validate the certificate lifetime, IP and key pairing. The independent
service requires provisioned credentials. Export MUST use the active leaf
while listening and MUST NOT overwrite an existing destination.

### Managed Linux delivery

With `kernelRouting`, hosts MUST support nftables, TPROXY, FIB, connection tracking and UDP timeout objects. Ingress MUST journal and verify a dormant table before activating capture in an atomic transaction. Administrators retain ownership of forwarding, NAT and general firewall rules.

### Android service ownership

Android `VpnService` MUST obtain system authorization and validate the resource
graph before establishing the system interface. One service generation owns
one TUN reactor. A repeated start for the current selection cannot create a
second owner. The host retains the system descriptor during handoff and the
native runtime owns an independent nonblocking duplicate. The host closes the
original when handoff returns. Only a ready runtime can publish active capture.
Every failure path MUST close the descriptors acquired by that attempt and
terminate its workers.

Stop and revocation take precedence over pending startup and handoff callbacks.
The service owns capture state. A recreated activity reads the live generation.
A persisted selection alone cannot report an active VPN after process death.
Physical handoffs follow the [platform rules](../platform-and-dns/spec.md#android-vpn-and-physical-networks).

### Pairing payloads and terminal geometry

Public JSON uses exactly `v`, `kind`, `publicKey` and the fields for that kind.
For `request`, `ingressId` identifies the device. For `connection`, `egressId`
identifies the server and `endpoints` contains 1 to 32 ordered objects with
only `host` and integer `port` (1 to 65535). Reject unspecified IP addresses,
duplicate normalized host and port pairs, and all-zero fingerprints.
The 43-character fingerprint binds the advertised identity. Import cannot
replace a stored pin or assign labels, privileges or routing policy.

A guided device persists its platform prefix and 128 random bits encoded
as lowercase hexadecimal. Reopening a request or renaming a profile MUST
preserve that identity. Camera failure leaves file and manual entry available.
Saving alone MUST NOT activate a reviewed candidate. An explicit save and restart can apply it to running desktop-owned Ingress. Offline cards can precede
approval. An invitation requires approval before saving.

Encode the exact file bytes in QR Model 2 byte mode with correction M and
the smallest fitting version. For a symbol width N, let S = N + 8 including
the quiet zone. ASCII rows have 2S columns and S lines. Compact rows use
S columns and ceil(S/2) lines, with a light unused half-cell. Preserve
trailing spaces. Inversion exchanges light and dark modules. Known terminal
dimensions require one extra column and one extra line. Check capacity and
size before emitting any bytes. Public documents can use file export if
the symbol does not fit. Invitations cannot use this public fallback.

### Sync deployment boundary

The optional service has its own package version. Stable `sync-vX.Y.Z` tags
must match it. Publish exact, minor and latest stable image tags separately
from `nightly` and its commit-qualified tag. Docker persists SQLite outside
the image. Worker deployments bind D1 as `DB`. Both apply the same ordered
migrations and serve the same [archive contract](../sync-server/spec.md#detailed-contract).
Never substitute a new store during upgrade. Restore compatible code and
state together, then verify continuity before resuming writes.

### Handoff ordering

Prepare both hosts, seal the source, stage the confirmed archive, verify both reservations and explicitly activate once. A durable target cancellation permits release of the matching source. A partition or a successful activation never permits release.

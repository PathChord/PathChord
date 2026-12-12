# Spec Delta

## MODIFIED Requirements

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

## ADDED Requirements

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

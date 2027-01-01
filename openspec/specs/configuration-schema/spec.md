# PathChord configuration schema

**English** | [简体中文](spec.zh-CN.md)

## Purpose

Define the versioned human-authored configuration schema, complete-bundle validation, source selection, resource ownership, and atomic publication/reload contract.

## Requirements

### Requirement: Versioned schema conformance

The v1 schema SHALL expose Egress aggregate wire capacity and global inbound target-connection limits while keeping per-Ingress stream quotas and Path safety ceilings runtime-owned. Each Ingress-side Egress SHALL declare one Transit binding, one TrafficPolicy reference, a common Path admission minimum, and a best-effort Path baseline. Native resource keys SHALL follow the canonical names and retired-key rules in this contract.

#### Scenario: Removed desired-Path fields are authored

- **WHEN** an EgressService contains `recommendedPathCount`, `maxConcurrentPaths`, or `maxStreamsPerIngress`
- **THEN** schema validation rejects the server-owned or retired field instead of treating it as an Ingress Path target

#### Scenario: Author runtime status in a resource

- **WHEN** an administrator supplies a resource containing an authored `status` field
- **THEN** validation rejects the resource and leaves the previously published snapshot active

#### Canonical native naming and field migration

PathChord-owned resource keys MUST use lower camelCase. Resource references
MUST use the `Ref` suffix and retain namespace resolution; `egressId` remains
a protocol identity rather than a resource reference. Numeric time, rate, and
byte limits MUST identify their units. Collection names MUST identify a
collection, subject to established protocol terms such as `alpn`. A scalar
remote endpoint host MUST use `host`; a list of HTTP Host overrides MUST use
`hosts`. User label keys, HTTP header names, foreign source documents, enum
values, private credential fields, environment variables, and CLI flags are
outside this native-key spelling rule.

The following table is exhaustive for retired native paths in this change.
Paths are relative to the named resource's `spec`.

| Resource | Retired native path | Canonical native path | Preserved meaning |
|---|---|---|---|
| Egress | `statusRequirements.minUsablePaths` | `pathPool.minUsablePaths` | common usable-Path admission minimum |
| Egress | `statusRequirements.capabilities` | `admission.requiredCapabilities` | common Egress capability requirement |
| Egress | `address` | `host` | single-endpoint shorthand host |
| Egress | `endpoints[].address` | `endpoints[].host` | ordered endpoint candidate host |
| TransitProxy | `address` | `host` | remote proxy endpoint host |
| EgressService | `webBind` | `web.bind` | optional management bind |
| EgressService | `webTokenFile` | `web.tokenFile` | private bearer-token file path |
| EgressService | `webOrigins` | `web.allowedOrigins` | allowed Web origins |
| EgressService | `webProtectedTransport` | `web.protectedTransport` | existing protected-transport assertion |
| TransitProxy | `options.transport.host` | `options.transport.hosts` | ordered HTTP Host override list |
| TransitProxy | `options.transport.maxEarlyData` | `options.transport.maxEarlyDataBytes` | byte limit with the existing bound |
| TransitProxy | `options.tls.certificate` | `options.tls.certificates` | inline additional trust anchors |
| TransitProxy | `options.tls.clientCertificate` | `options.tls.clientCertificates` | inline client certificate chain |
| TransitProxy | `options.tls.fingerprint` | `options.tls.clientHelloFingerprint` | ClientHello impersonation profile |
| TransitProxy | `options.udpOverTcp` | `options.udpOverTcpVersion` | explicit supported wire version |

The resource API version remains `pathchord.io/v1`. The `statusRequirements`
object is retired in its entirety, including an empty object. Each retired
native key MUST fail complete-bundle validation, including empty/default
values and documents containing both old and new forms. It MUST NOT act as
an alias, fallback, or merge input. A bounded `CONFIG_RETIRED_FIELD`
diagnostic MUST identify the resource, exact authored field path, and
canonical replacement path or paths without returning field values.
Unrecognized fields remain invalid; no recursive spelling conversion applies
to arbitrary data.

The Egress `host`/`port` shorthand and `endpoints: [{host, port}]` form remain
mutually exclusive. Existing hostname/IP, IPv6, ordering, duplicate detection,
namespace, public-key, and 1..=32 endpoint limits remain in force. TransitProxy
`host`/`port` retain the existing direct-adapter exception. NodeProbe targets
and object-form Listener binds already use `host`/`port`. Listener interface
`address`, CIDRs, socket-address strings, and literal HTTP `Host` headers have
different meanings and MUST NOT be renamed as remote endpoint hosts.

EgressService `web` is optional and accepts only `bind`, `tokenFile`,
`allowedOrigins`, `protectedTransport`, `manageSync` and `pairingExchangeUrl`. Omission retains the existing
disabled-by-default Web Gateway behavior; child defaults, validation limits,
origin/token checks, and protected-transport requirements are unchanged.
Relative `web.tokenFile` paths resolve from the selected configuration source
under the existing private-path rules. The Web Gateway uses the existing secret
storage and protected-transport boundary.

The published schema MUST document `catchAll` on EgressRule and ProxyRule and
`require` on ProxyRule, retaining their existing validation and selection
semantics. This naming contract does not change the routing action model or
expand `transit.reject` beyond its documented tag conditions.

### Requirement: Whole-bundle identities and references

Ingress SHALL validate the complete resource graph across all source files,
resolve references by namespace, kind, and name, and reject duplicate
identities without last-file-wins semantics. A complete Ingress configuration
SHALL contain exactly one DNSPolicy and one FallbackPolicy. Egress SHALL use
the role-specific Egress source contract defined below rather than requiring the
Ingress resource graph.

#### Scenario: Duplicate resources are split between files

- **WHEN** two files in a configuration directory declare the same `(namespace, kind, metadata.name)` identity
- **THEN** the complete candidate bundle is rejected rather than selecting the later filename

#### Scenario: Egress does not require Ingress-only resources

- **WHEN** an Egress source contains one valid `EgressService` and no
  `DNSPolicy`, `FallbackPolicy`, Listener, or routing resources
- **THEN** Egress validates and starts from that service source without
  fabricating or requiring Ingress policy resources.

### Requirement: Explicit source precedence and bounded discovery

Ingress SHALL select command-line configuration before environment configuration and account defaults, applying the source conflicts and bounded directory-discovery rules in the detailed contract. It SHALL NOT use filename order as an override mechanism.

#### Scenario: Command line overrides conflicting environment variables

- **WHEN** an explicit valid command-line source is supplied while both configuration environment variables are non-empty
- **THEN** the explicit source takes precedence, including over the environment-tier conflict

### Requirement: Role-specific Egress configuration source

An Egress configuration source SHALL contain exactly one `EgressService` in a
single resource file or directory tree and SHALL reject Ingress-only resource
kinds instead of loading the complete Ingress policy graph. The source SHALL
retain the existing `EgressService` field validation, private-path rules, and
namespace identity semantics.

#### Scenario: Egress loads a service-only source

- **WHEN** an Egress source contains exactly one valid `EgressService`
- **THEN** Egress accepts its bind, identity, authorization database, control
  socket, resource limits, DNS mode, and optional Web Gateway settings without
  requiring any Ingress resource.

#### Scenario: Egress source contains an Ingress resource

- **WHEN** an Egress source contains a Listener, TransitProxy, Subscription,
  EgressRule, ProxyRule, DNSPolicy, FallbackPolicy, or geodata resource
- **THEN** source validation fails with a typed diagnostic identifying that the
  resource is outside the Egress configuration contract.

#### Scenario: Egress source contains zero or multiple services

- **WHEN** an Egress source contains no `EgressService`, or contains more than
  one `EgressService` identity in the selected source
- **THEN** Egress refuses startup and does not open its Path listener or mutate
  its authorization database.

#### Scenario: Egress private paths remain outside the resource tree

- **WHEN** an `EgressService` references identity, authorization database,
  control socket, or bearer-token paths
- **THEN** relative paths resolve from the selected Egress source directory,
  private files remain outside the resource documents, and the service applies
  its existing ownership and permission checks before startup.

### Requirement: Egress source precedence and restart boundary

Egress SHALL select an explicit command-line resource source before
`PATHCHORD_CONFIG` or `PATHCHORD_CONFIG_DIR`, then the account default. `EgressService` fields SHALL take precedence over role defaults. Explicit
control socket and temporary identity overrides SHALL take precedence over
resource values. Changes to identity, listener bind, authorization storage, control endpoint, or
other startup-only service fields SHALL require an Egress restart.

#### Scenario: Egress command-line source overrides the environment

- **WHEN** both an Egress configuration environment variable and an explicit
  `--config` or `--config-dir` source are supplied
- **THEN** Egress loads only the explicit source and does not merge the
  environment source into it.

#### Scenario: Egress source fails validation

- **WHEN** the selected Egress source is unreadable, malformed, or violates
  the role-specific resource contract
- **THEN** Egress reports a typed configuration failure before binding its
  public Path listener and retains any existing service state.

#### Scenario: Egress startup configuration changes

- **WHEN** a subsequent Egress source changes identity, bind address,
  authorization database, control socket, or another startup-only field
- **THEN** the service reports restart required and does not partially apply the
  changed service configuration to an active runtime.

### Requirement: Atomic publication and resilient watching

The complete candidate SHALL pass parsing, validation, normalization, compilation, and required persistence before one immutable generation is published. Invalid candidates SHALL retain the last good bundle; atomic file and root-directory replacement SHALL preserve watching. Changes to Egress endpoints, admission requirements, either resolved Path-pool count, referenced policy, resolved policy contents, or EgressService startup settings SHALL report restart required and retain the active bundle.

#### Scenario: Atomic replacement contains an invalid candidate

- **WHEN** a watched configuration file is atomically replaced by an invalid resource candidate
- **THEN** the last good bundle remains active and watching continues for subsequent valid replacements

#### Scenario: A referenced policy changes without changing its name

- **WHEN** a reload changes the contents of a TrafficPolicy referenced by an Egress while retaining the same reference name
- **THEN** Ingress reports restart required and retains the active configuration and Session policy snapshots

#### Scenario: Only Transit membership changes

- **WHEN** a subscription or authorized administrator-metadata update changes nodes under an unchanged Egress binding
- **THEN** Ingress publishes the valid dynamic generation and drains removed candidates without requiring a new Egress policy snapshot

#### Scenario: Egress endpoint topology changes

- **WHEN** a candidate adds, removes, reorders, or changes an Egress endpoint or EgressService bind
- **THEN** the candidate is validated as a complete snapshot, the active runtime remains unchanged, and the reload result reports restart required

#### Scenario: Normalization preserves an Egress policy

- **WHEN** a reload changes only file or mapping order or writes equivalent explicit defaults
- **THEN** the normalized Egress policy fingerprint is unchanged and does not require a restart

#### Scenario: Only an unreferenced policy changes

- **WHEN** a reload changes a TrafficPolicy that no configured Egress references
- **THEN** that change alone does not trigger the Egress startup boundary or alter any live Session policy

#### Scenario: Only the configured Path baseline changes

- **WHEN** a valid candidate changes `pathPool.targetUsablePaths` to a different resolved requested baseline
- **THEN** reload reports restart required and retains the entire active bundle, including otherwise valid dynamic changes

#### Scenario: An omitted target becomes an equivalent explicit value

- **WHEN** the minimum is one and a valid candidate changes an omitted target to `targetUsablePaths: 2` without changing other normalized values
- **THEN** the resolved Path-pool fingerprint is unchanged and this edit alone does not require a restart

### Requirement: Deterministic bounded rule compilation

Rules SHALL use explicit unique order values and deterministic, bounded, I/O-free evaluation. EgressRule output SHALL select only an Egress action and diagnostic rule identity. Each Egress SHALL resolve one TrafficPolicy during complete-bundle validation, independent of runtime candidate cardinality. Retired TransitRule and traffic-class configuration SHALL be rejected explicitly.

#### Scenario: A direct rule declares node requirements

- **WHEN** a rule combines `proxy: direct` with a nonempty `require`
- **THEN** validation SHALL reject the candidate

#### Scenario: Multiple Transit relationships lack a policy

- **WHEN** an Egress with several possible Transit relationships omits `trafficPolicyRef`
- **THEN** complete-bundle validation rejects the missing reference before publication rather than admitting a single-path configuration that fails after nodes are added

#### Scenario: Only one Transit is currently available

- **WHEN** an Egress has only one currently available Transit relationship but omits its policy reference
- **THEN** the same validation failure occurs without creating an implicit single-Transit policy

### Requirement: Persistent subscription ownership

Management enable, disable, deletion, and explicit re-creation of declared Subscriptions SHALL remain effective across reload and restart while their declarations are unchanged. Changed or removed declarations SHALL apply their corresponding new desired state, independently of management-only subscriptions.

#### Scenario: Reload an unchanged disabled declaration

- **WHEN** a declared Subscription was disabled through management and its unchanged declaration is reloaded after restart
- **THEN** the disabled management state remains effective

### Requirement: Exclusive subscription cache files

Each Subscription SHALL have exclusive use of its configured cache file.

#### Scenario: Two subscriptions select equivalent cache paths

- **WHEN** a declaration or management edit introduces duplicate cache paths after removing redundant separators and dot components
- **THEN** validation rejects the candidate and preserves the prior configuration

#### Scenario: CLI and Ingress resolve the same cache file

- **WHEN** two declarations select a relative cache path and its absolute equivalent under the effective Ingress `dataDir/subscriptions`, even before the cache exists
- **THEN** CLI validation, configuration edits, Ingress startup and reload reject the conflicting declarations and leave any prior configuration intact

#### Scenario: Refresh discovers a cache alias

- **WHEN** refresh finds that the selected file belongs to another active Subscription
- **THEN** refresh fails without replacing the other Subscription's cache

#### Scenario: A legacy control database contains duplicate cache paths

- **WHEN** stored management subscriptions already share a cache path at startup
- **THEN** Ingress preserves management access and suspends cache reads and writes for all claimants until ownership is unique

### Requirement: Validated adapter options

Transit Proxy configuration SHALL preserve typed connection options and validate their selected adapter support. TLS-capable adapters SHALL load system roots by default, accept an ordered local PEM/DER truststore source list, and fail the candidate atomically when any configured truststore source is invalid; unknown YAML option fields SHALL be rejected.

#### Scenario: Custom truststore sources are configured

- **WHEN** a TLS node sets truststore sources to `system` and local PEM/DER files
- **THEN** the adapter uses the union of those sources, resolves relative paths from the selected configuration source, and rejects the candidate if any source is unreadable or invalid

#### Scenario: Adapter cannot consume a connection option

- **WHEN** a configured node requires a connection option that its selected adapter does not support
- **THEN** the node is rejected or exposes an explicit diagnostic under the Transit Proxy contract instead of silently discarding the option

### Requirement: Egress resource limits are global

An EgressService SHALL define a global maximum inbound target-connection count and a configured aggregate wire bandwidth cap. The runtime SHALL enforce these as global resource ceilings across all authorized Ingress Sessions.

#### Scenario: Global connection cap is reached

- **WHEN** active target connections plus pending reservations reach the global limit
- **THEN** new target opens return `RESOURCE_LIMIT` while existing target connections remain active

### Requirement: Egress service supports one identity across multiple binds

An EgressService SHALL accept a bounded non-empty normalized list of public Path listener binds. Every bind in one service SHALL use the same Egress ID, private identity, authorization store, and global resource limits.

#### Scenario: Multiple address families use one Egress identity

- **WHEN** an EgressService declares valid IPv4 and IPv6 binds, including different ports
- **THEN** one Egress runtime exposes both listeners and authenticates Paths under the same Egress identity and authorization generation

#### Scenario: Duplicate listener binds are declared

- **WHEN** an EgressService declares the same address and port more than once after normalization
- **THEN** validation rejects the candidate with a field-specific duplicate-bind error

#### Scenario: One listener cannot be bound

- **WHEN** any configured bind cannot be opened during Egress startup or restart
- **THEN** the service does not publish a partial listener set and reports a typed startup failure

### Requirement: Egress service bind forms normalize deterministically

The EgressService schema SHALL accept the existing singular `bind` as a one-element shorthand and a plural `binds` list for multiple listeners. Supplying both forms SHALL be rejected; the normalized form SHALL preserve declared order and contain no duplicate SocketAddr values.

#### Scenario: Existing singular bind is loaded

- **WHEN** an EgressService supplies only `bind`
- **THEN** validation produces the equivalent one-element normalized bind list

#### Scenario: Singular and plural binds conflict

- **WHEN** an EgressService supplies both `bind` and `binds`
- **THEN** validation rejects the resource instead of choosing one form by precedence

### Requirement: Ingress Egress supports bounded endpoint candidates

An Ingress-side Egress SHALL contain a bounded non-empty ordered endpoint list. Each endpoint SHALL contain a valid hostname or IP literal and a port in `1..=65535`; endpoints may use different address families, hostnames, and ports.

#### Scenario: IPv4, IPv6, and named endpoints are configured

- **WHEN** one Egress declares valid candidates for an IPv4 address, an IPv6 address, and a hostname with independently configured ports
- **THEN** the normalized policy retains all candidates under the same Egress resource identity and public key

#### Scenario: An endpoint has an invalid host or port

- **WHEN** an endpoint has an empty/invalid host or a zero/out-of-range port
- **THEN** complete-bundle validation rejects the Egress and retains the previous published snapshot

#### Scenario: Endpoint candidates are duplicated

- **WHEN** two candidates normalize to the same host and port
- **THEN** validation rejects the Egress with a duplicate-endpoint diagnostic

### Requirement: Ingress Egress endpoint forms normalize without changing identity

The Egress schema SHALL accept `host` and `port` as a one-element endpoint shorthand and a plural `endpoints` list whose entries contain `host` and `port`. Supplying both forms SHALL be rejected, and endpoint normalization SHALL not change the Egress resource name, Egress ID, or public-key binding. Retired native `address` fields SHALL fail with the canonical replacement diagnostic.

#### Scenario: Existing address and port are loaded

- **WHEN** an Egress supplies only `address` and `port`
- **THEN** validation rejects the complete candidate and identifies `host` as the replacement for `address`

#### Scenario: Singular and plural endpoint forms conflict

- **WHEN** an Egress supplies `host`/`port` together with `endpoints`
- **THEN** validation rejects the resource instead of silently merging or selecting one form

#### Scenario: Canonical single-endpoint shorthand is loaded

- **WHEN** an Egress supplies only valid `host` and `port` endpoint fields
- **THEN** validation produces the equivalent one-element normalized endpoint list and preserves its routing identity

### Requirement: Egress Path-pool configuration

Each Ingress-side Egress SHALL accept optional `pathPool.minUsablePaths` and `pathPool.targetUsablePaths`. The minimum SHALL default to one; an omitted target SHALL request the minimum plus one, while an explicit target SHALL receive no implicit reserve. Values SHALL follow the detailed count, admission, and ceiling contract below.

#### Scenario: Path-pool configuration is omitted

- **WHEN** an Egress omits `pathPool`
- **THEN** its minimum is one and its requested usable-Path baseline is two, subject to runtime ceilings

#### Scenario: A larger minimum has no explicit target

- **WHEN** an Egress sets `minUsablePaths: 3` and omits the target
- **THEN** its requested baseline is four before runtime ceiling application

#### Scenario: An explicit target equals the minimum

- **WHEN** an Egress sets both counts to two
- **THEN** its requested baseline is exactly two and no additional spare is implied

#### Scenario: A Path-pool count is invalid

- **WHEN** a count is zero, negative, non-integral, null, outside its unsigned 32-bit range, or an explicit target is below the minimum
- **THEN** complete-bundle validation rejects the candidate with the resource and offending field path

#### Scenario: A target exceeds the current runtime ceiling

- **WHEN** a valid requested baseline exceeds a lower runtime or negotiated Path ceiling
- **THEN** configuration retains the requested baseline, runtime planning uses the bounded effective baseline, and the ceiling shortfall remains observable without rejecting otherwise valid configuration

#### Scenario: The default target requires wider arithmetic

- **WHEN** the minimum is the largest unsigned 32-bit integer and the target is omitted
- **THEN** default resolution uses a wider unsigned value for minimum plus one and does not wrap or turn the request into zero

#### Scenario: Capability requirements move with their meaning intact

- **WHEN** an Egress authors `admission.requiredCapabilities: [tcp, udp]`
- **THEN** the same common Egress capability eligibility checks apply as the retired capability requirement, without adding per-flow or native-UDP Transit restrictions

#### Path pool fields, defaults, and limits

| Field relative to Egress `spec` | Type | Default and meaning |
|---|---|---|
| `pathPool` | object | omitted or `{}` resolves its child defaults |
| `pathPool.minUsablePaths` | integer `1..=4294967295` | `1`; minimum authenticated usable non-draining Paths for new business admission |
| `pathPool.targetUsablePaths` | integer `1..=4294967295`, at least the minimum | omitted requests `minUsablePaths + 1`; explicit value is the requested baseline |
| `admission` | object | omitted or `{}` supplies no extra capability requirements |
| `admission.requiredCapabilities` | bounded unique `tcp`/`udp` set | `[]`; common Egress capability eligibility requirement |

Null is not an omitted count. Unknown child fields are invalid. The existing
common string, set, identity, namespace, and schema numeric rules remain in
force. Default arithmetic MUST use an unsigned representation wide enough to
hold `4294967296`. Normalized equality MUST compare the resolved requested
baseline, not merely whether the target was explicit, and MUST NOT depend on
the runtime ceiling or current eligible Transit relationships.

Only authenticated `ACTIVE` or `DEGRADED`, otherwise eligible, non-draining
Paths count toward either count. Connecting, failed, closed, draining, and
policy-excluded Paths MUST NOT satisfy them. A single eligible Transit may
carry multiple independent Paths under the existing relationship weighting.
The target is a maintenance baseline, not a copy count, a new admission gate,
an exact pool size, or a public maximum. The state-machine contract defines
capacity-driven expansion and gradual contraction.

Both Path-pool counts and `admission.requiredCapabilities` are Egress startup
configuration. EgressService MUST NOT accept these Ingress-side fields or
gain a recommended Path count. No native routing rule may override them.

### Requirement: Endpoint collections have bounded canonical values

Normalized `binds` and `endpoints` SHALL contain 1..=32 values, preserve declared order, reject duplicate values, and derive no new identity from an endpoint. Binds use SocketAddr IPv6 brackets; Egress endpoint hosts store IPv6 literals without URI brackets. Endpoint topology is startup-only.

#### Scenario: Endpoint collection exceeds its bound

- **WHEN** `binds` or `endpoints` contains more than 32 entries
- **THEN** complete-bundle validation rejects the candidate with a bounded-size diagnostic

#### Scenario: Endpoint order changes

- **WHEN** a valid endpoint list is reordered without changing its members
- **THEN** the normalized topology changes and the reload result reports restart required

### Requirement: Truststore sources are explicit and bounded

TLS truststore sources SHALL default to `["system"]`. Each additional source SHALL be a local PEM/DER file path; relative paths resolve from the selected configuration source, absolute paths are allowed, symlink targets SHALL be regular files, and an empty list SHALL mean no trust anchors.

#### Scenario: Empty truststore is selected

- **WHEN** a node explicitly configures an empty truststore source list without insecure verification
- **THEN** ordinary certificate validation fails closed and the adapter does not restore system roots implicitly

### Requirement: Egress capacity fields have distinct meanings

The schema SHALL distinguish the configured aggregate wire hard cap from runtime effective capacity and current load. Runtime capacity state SHALL be represented separately from the authored configured cap and SHALL support unknown/provisional/measured/stale values.

#### Scenario: Capacity is not yet measured

- **WHEN** Egress starts without enough fresh measurements
- **THEN** the configured cap remains the hard upper bound, while effective capacity is exposed as provisional or unknown rather than authored as a measured value

### Requirement: Subscription User-Agent is bounded

A Subscription source SHALL accept an optional `userAgent` field. Its value SHALL be a nonblank printable ASCII HTTP header value of at most 1024 bytes. An omitted field SHALL use the default specified by the Transit contract.

#### Scenario: User-Agent contains a line break

- **WHEN** a Subscription declares a User-Agent containing a line break
- **THEN** configuration validation rejects the candidate bundle

### Requirement: Geodata resources and references

The configuration schema SHALL support namespace-scoped geosite and geoip database resources and typed named-set references in flow matches. Validation SHALL resolve every reference against the complete resource graph and reject invalid or ambiguous data before publication.

#### Scenario: Reference an absent database

- **WHEN** a rule refers to a geodata resource or named set absent from its namespace
- **THEN** the candidate configuration is rejected with a diagnostic identifying the field and resource rather than publishing a partial rule

#### Scenario: Existing exact host matches remain valid

- **WHEN** an existing configuration uses only `targetHosts`
- **THEN** it retains its existing exact hostname or IP-literal matching semantics without requiring geodata resources

### Requirement: Geodata updates publish atomically

The loader SHALL read and validate each referenced database as part of the complete candidate and publish geodata and rules in one immutable generation. Replacing a configured database file SHALL trigger a bounded reload, and a failed candidate SHALL retain the previous generation.

#### Scenario: Replace a referenced database

- **WHEN** an operator atomically replaces a referenced geodata file with valid content
- **THEN** Ingress validates the complete candidate and publishes the changed data and rules together as a new generation

#### Scenario: Start with missing geodata

- **WHEN** initial configuration references a missing or unreadable geodata database
- **THEN** startup reports a typed configuration failure and does not silently disable that predicate

### Requirement: Detailed geodata contract

Geodata configuration SHALL follow the complete [detailed contract](#geodata-databases).

#### Scenario: Apply the detailed contract

- **WHEN** geodata configuration or matching is processed
- **THEN** the schema, limits, and failure semantics in the detailed contract are enforced

### Requirement: Role startup settings in the selected source

The selected source SHALL support authoring startup settings for either role.
Private values SHALL remain in separate files. Omitted private paths SHALL
resolve from the role's directory layout.

#### Scenario: Role-specific startup controls

- **WHEN** an observation threshold or Egress rotation fingerprint is supplied
- **THEN** Ingress SHALL accept positive seconds and Egress SHALL validate the 32-byte previous identity fingerprint

#### Scenario: Ingress startup settings are authored with its policy graph

- **WHEN** the selected Ingress bundle declares its service settings
- **THEN** the daemon resolves its identity, state and credential directories,
  control socket, and Web Gateway settings alongside the complete policy graph.

#### Scenario: Minimal Egress resource uses role defaults

- **WHEN** an EgressService declares its name and Path listener and omits
  identity and private paths
- **THEN** the service uses the resource name as its default Egress ID and
  resolves the identity, authorization database, and control socket paths
  from role defaults.

### Requirement: Explicit TLS peer fingerprints

Egress publicKey and nextPublicKey SHALL contain unpadded base64url SHA-256 fingerprints of the raw ML-DSA-65 public key.

#### Scenario: A second pin is staged

- **WHEN** both distinct pins are configured
- **THEN** only a peer proving possession of one of the corresponding private keys can authenticate

### Requirement: Explicit web rule editing

IngressService.spec.web.editRules SHALL be an optional boolean defaulting to false. Enabling it SHALL require both bind and tokenFile. EgressService SHALL NOT enable Ingress rule editing.

#### Scenario: No token configured

- **WHEN** an operator enables editRules without tokenFile
- **THEN** configuration validation rejects the candidate

### Requirement: Explicit invitation origin

EgressService SHALL accept optional `spec.web.pairingExchangeUrl` only alongside an explicit Web bind, private token file and protected transport assertion. It SHALL be a canonical HTTPS origin with no user information, query, fragment, non-root path or zero port. Omission SHALL leave invitation issuance and exchange disabled. IngressService SHALL reject the field.

#### Scenario: Unprotected exchange

- **WHEN** a configuration declares a pairing origin without protected transport
- **THEN** validation rejects the entire configuration before opening a listener

#### Scenario: Existing gateway

- **WHEN** an existing Egress Web Gateway starts without the origin
- **THEN** ordinary administration remains available and invitation routes are absent

### Requirement: Managed kernel routing opt-in

Listener `spec.kernelRouting` SHALL be a boolean defaulting to false, accepted only for Linux `type: tproxy` with backend `tproxy` or `ebpf`. True MUST require a nonempty `interface`, nonempty `allowedSources` CIDRs and a nonzero interception mark. Validation MUST reject overlapping managed capture scopes on the same interface, family, source range and protocol.

#### Scenario: Existing deployment

- **WHEN** a listener omits the field or sets it to false on Linux TPROXY
- **THEN** packet filters remain administrator-managed and existing backend behavior is preserved.

#### Scenario: Unbounded capture

- **WHEN** managed routing lacks a source bound or interface
- **THEN** validation rejects the listener before host mutation.

### Requirement: Destination network matching

Rule matches SHALL accept `targetNetworks` as a list of up to 10000 IPv4 or IPv6 CIDRs. An empty or omitted list imposes no constraint. Populated lists MUST match any listed prefix against a literal destination IP and combine with other fields by conjunction. Hostnames MUST NOT trigger DNS resolution for this predicate.

#### Scenario: Literal address inside the network

- **WHEN** a TCP rule specifies `targetNetworks: [192.0.2.0/24]` and port 443
- **THEN** it matches 192.0.2.1 on port 443 and excludes that address on port 80 and unresolved hostnames.

### Requirement: Host prefixes for single addresses

Ingress SHALL interpret a bare IPv4 or IPv6 literal in `allowedSources`, `sourceNetworks`, `targetNetworks` or `targetHosts` as a /32 or /128 network respectively. Within `targetHosts`, domain names and IP prefixes MUST remain alternatives. Invalid explicit prefixes MUST fail validation. Socket endpoints and TUN interface prefixes retain their existing formats.

#### Scenario: Mixed host alternatives

- **WHEN** a rule lists a domain and a bare IPv6 address in `targetHosts`
- **THEN** either matches independently and a neighboring IPv6 address does not.

### Requirement: Web resource permission

IngressService.spec.web.editResources SHALL default to false and require bind and tokenFile when enabled.

#### Scenario: Web resource permission review

- **WHEN** only editRules is enabled
- **THEN** the operator cannot add an Egress

### Requirement: Role Web synchronization management

Both role service specifications SHALL accept the optional local boolean
`spec.web.manageSync`, defaulting to false. Enabling it SHALL require
`web.bind` and `web.tokenFile`. A change requires restart. The field SHALL
remain local and SHALL NOT appear in a synchronized resource projection.

#### Scenario: Existing bearer-authenticated gateway

- **WHEN** the option is omitted
- **THEN** the gateway allows redacted synchronization inspection only.

#### Scenario: Explicit management access

- **WHEN** an authenticated Web operator uses a gateway with management enabled
- **THEN** the role permits reviewed source, configuration, queue and peer operations with the corresponding local capabilities, while keeping private keys, Agent access and secret-bearing setup on trusted clients.

### Requirement: Portable field allowlist

Clients SHALL classify fields and feature-specific minimum versions together. Only selected portable declarative fields and explicitly permitted sensitive values MAY cross the synchronization boundary. Unknown fields SHALL default to denied in both directions. Local settings, secrets, runtime state and user preferences SHALL remain on their owner. Sync envelopes SHALL leave the authored YAML schema unchanged.

#### Scenario: Subscription with imported nodes

- **WHEN** Ingress publishes an explicitly permitted subscription and a separately authored manual node
- **THEN** it projects the subscription definition and manual node under the field policy, excluding the raw response, parsed nodes, caches, pins, runtime choices and observations.

#### Scenario: Incoming local settings

- **WHEN** a signed update includes listener settings, TUN or interface bindings, host paths, system DNS interception, forced disables, sync options or local trust policy
- **THEN** it cannot change those local fields or cause a partial invalid graph to run.

#### Scenario: Missing field classification

- **WHEN** a new schema field has no classification
- **THEN** coverage validation reports the omission and the field is ineligible for sync.

### Requirement: Whole subscription consent

Clients SHALL classify each Subscription as one sensitive resource, defaulting to `skip` without a `reference` alternative. Only explicit per-source consent SHALL permit synchronization of its complete portable definition and required authentication data. Existing URL validation, private storage, host-local fields and forbidden-secret exclusions SHALL remain in force.

#### Scenario: Subscription excluded despite reference mode

- **WHEN** credential references are enabled for other resources but Subscription sharing is off
- **THEN** no Subscription entry, name, URL, policy, placeholder or tombstone is published and dependent resources follow the configured dependency policy.

#### Scenario: Subscription accepted in directory mode

- **WHEN** an approved definition can be materialized under the current schema
- **THEN** Ingress uses the existing URL and private credential model without a new URL reference field and fetches its own subscription content.

### Requirement: Credential sharing and reuse boundaries

Sharing SHALL default off per source and credential type with a first-use risk warning. Device and administrator private keys, sync Tokens and local management credentials SHALL stay private. Other sensitive resources SHALL support default `reference` and optional `skip`. Use scopes and confirmations SHALL stay local. A host, port, protocol, authentication or TLS verification change SHALL require local reconfirmation before reuse even if signed.

#### Scenario: Reference without a local value

- **WHEN** a resource omits a sensitive value in reference mode
- **THEN** the client preserves a compatible local binding or marks the candidate incomplete and inactive pending local input without automatically uploading that input.

#### Scenario: Excluded credentials

- **WHEN** a denied credential occurs in skip mode or cannot reliably be separated in either mode
- **THEN** the entire resource is skipped without publishing credentials, weakening authentication or generating a deletion.

#### Scenario: Signed endpoint change

- **WHEN** a trusted revision changes the TLS verification conditions for a local credential
- **THEN** the old valid configuration remains active and the client waits for local approval before using that credential with the changed target.

### Requirement: Egress descriptor provenance

Clients SHALL preserve the origin of each synchronized Egress key outside YAML across reload, localization, detach and restart. An unknown origin in a synchronized workspace SHALL prevent inferring local enrollment. Existing explicit user-authored declarations SHALL retain their local meaning subject to permanent denials and forced disable.

#### Scenario: Missing workspace provenance

- **WHEN** a materialized Egress descriptor remains on disk but its source metadata cannot be recovered
- **THEN** the client keeps the descriptor available for review without treating its presence as a manual grant.

### Requirement: Stable resource identity and independent sources

Each synchronized resource SHALL retain its UUID through acknowledged renames and moves. Runtime identity SHALL remain the configuration namespace, kind and name. Related references SHALL change atomically. Eligible linked sources with identical content at a common key SHALL share one effective declaration with distinct source UUIDs and provenance. Different definitions SHALL require resolution without last-file-wins replacement.

#### Scenario: Ambiguous external rename

- **WHEN** external edits remove one declaration and add another without a reliable identity match
- **THEN** the client asks before connecting their histories and checks all dependent references before publication.

#### Scenario: Source divergence

- **WHEN** previously identical definitions diverge without a remembered local choice
- **THEN** the client preserves the active graph and offers keeping local content, choosing a source or saving a separate resource, with optional local binding to the chosen source.

### Requirement: Compatible revision selection

Clients SHALL derive role-specific minimum SemVer requirements from used fields and features, conservatively restrict uncertain cases and permit users only to narrow known bounds. Clients SHALL select the newest compatible atomic group without splitting it, falling below any member’s applied Revision within the confirmed Epoch or bypassing deletion or revocation. Missing ranges SHALL add no extra restriction. Local validation remains mandatory.

#### Scenario: Revision number reused in a recovered Epoch

- **WHEN** the same Namespace offers a different Epoch with a previously seen numeric Revision
- **THEN** the client defers switching until explicit local confirmation and reconciliation, preserves permanent denials and compares applied floors only within the confirmed Epoch.

#### Scenario: Older client with an eligible history

- **WHEN** the newest revision requires a later client and an earlier trusted compatible revision is above the local floor
- **THEN** the client selects the latter subject to graph validation and rechecks eligibility after upgrade.

#### Scenario: Mixed compatibility in one commit

- **WHEN** an atomic group contains A2 and B2 but only A2 is compatible and another group in the same commit is eligible
- **THEN** the client can use an eligible A1 and B1 group together, never A2 with B1, and updates the independent group separately.

#### Scenario: History below the floor

- **WHEN** every compatible candidate predates the applied revision or an effective deletion
- **THEN** the client reports no eligible revision, preserves any still-valid active configuration and never restores deleted content.

### Requirement: Scoped dependency resolution and atomic activation

Source-specific selectors SHALL support kind, name, configuration namespace and labels within Token permissions. Dependencies SHALL use suitable existing local resources first. Missing dependencies SHALL follow the source policy of `prompt` by default, `strict` or `include`. Automatic inclusion SHALL respect explicit exclusions and never fetch from another source. Related changes SHALL activate together under complete graph, ownership and restart rules.

#### Scenario: Missing dependency while unattended

- **WHEN** a selected resource lacks a local dependency under prompt mode
- **THEN** the group waits for a decision while unrelated groups can proceed through normal validation.

#### Scenario: Excluded dependency

- **WHEN** include mode encounters an explicitly excluded missing dependency
- **THEN** it leaves the group pending without overriding selection or revealing restricted metadata.

#### Scenario: Strict dependency policy

- **WHEN** strict mode cannot resolve a dependency from the selected data and valid local graph
- **THEN** it refuses that group without extending the selection.

#### Scenario: Mixed restart requirements

- **WHEN** an accepted candidate combines a dynamic rule with changed referenced TrafficPolicy contents
- **THEN** it reports restart required and keeps the entire prior active generation until successful restart.

### Requirement: Three-way reconciliation and deletion

Automatic three-way merge SHALL be limited to demonstrably compatible ordinary changes with a shared base. Clients SHALL revalidate and produce an unsigned new result. Identity, authorization and administrator conflicts SHALL require manual review. Ordinary deletion SHALL require an explicit tombstone, with separate per-source automatic acceptance of trusted signed deletions off by default. Unsigned deletions SHALL require manual confirmation.

#### Scenario: Ambiguous concurrent changes

- **WHEN** the base was pruned, ordered rule changes are ambiguous or deletion races a local modification
- **THEN** the client retains the competing versions for manual resolution without overwriting local changes.

#### Scenario: Independent edits

- **WHEN** a verified common base permits a safe merge of compatible independent mapping edits
- **THEN** the client validates the complete result and creates an unsigned candidate with a fresh Commit ID without inheriting either signature.

#### Scenario: Source-specific deletion

- **WHEN** an accepted deletion affects a resource also provided identically by another source
- **THEN** only the departing association is removed and the resource remains available.

#### Scenario: Restoring ordinary data

- **WHEN** a user restores a deleted configuration or explicitly recreates it
- **THEN** restoration uses a new forward revision requiring fresh signing for trust, or recreation uses a new identity, without undoing permanent revocations.

### Requirement: Directory and managed storage

Clients SHALL default to directory mode with a writable configuration directory and provide managed mode for Android and other managed environments. Both SHALL use common validation and synchronization logic with a dedicated sync database in the data directory. Existing user files SHALL retain their ownership. Accepted sync-owned directory resources SHALL be materialized as YAML and loaded by normal discovery. Managed resources SHALL join local declarations in one validated graph.

#### Scenario: Managed startup

- **WHEN** Android starts offline with accepted managed resources
- **THEN** graph construction combines the database resources and local declarations once and validates the result before activation.

### Requirement: Resource files in the sync workspace

Directory clients SHALL materialize one YAML file per sync-owned resource under `synced/<metadata.namespace>/<kind>/<metadata.name>.yaml`, using lowercase kebab-case kinds and retaining `default`. The database SHALL map the single shared file to every contributing UUID. A dirty file SHALL block only its resource and associated atomic groups. User-owned publication files MAY contain multiple resources.

#### Scenario: Two sources share a default Egress

- **WHEN** two Namespaces deliver identical Egress definitions named `hongkong` in the default configuration namespace with no pre-existing user declaration
- **THEN** the workspace contains only `synced/default/egress/hongkong.yaml` with both source associations stored outside YAML.

#### Scenario: Interrupted directory update

- **WHEN** publication stops after only part of a related file set was written
- **THEN** no partial generation activates and restart reconciles the batch before loading it.

### Requirement: Source detachment and permission loss

Clients SHALL distinguish intentional detachment from permission loss. They SHALL allow independent grant and configuration choices and preserve local credential bindings when retaining resources. Source loss alone SHALL NOT trigger cleanup.

#### Scenario: Explicit localization

- **WHEN** a user removes a source using default choices
- **THEN** the client preserves configuration and credential bindings as locally owned resources backed by local storage, drops that source's authorization, keeps permanent revocations and offers separate YAML export without automatic forwarding.

#### Scenario: Lost access

- **WHEN** a Token expires or loses permission
- **THEN** the client retains existing local data, pauses affected transfers, reports the condition and checks current revisions before resuming after access returns.

### Requirement: Ownership-aware publication

User-owned YAML SHALL support one-way manual publication and optional automatic commit and push after validation, both automatic actions off by default. Remote changes SHALL NOT rewrite those files. External edits SHALL follow actual ownership regardless of path. Sync-owned edits SHALL require explicit commit before push. Neither file path SHALL automatically sign edits or propagate file deletion. Apply, Commit, Sign and Push SHALL be independent operations.

#### Scenario: Edited workspace file

- **WHEN** an external edit of a sync-owned declaration passes local validation
- **THEN** normal reload rules apply and the changed content remains uncommitted without inherited signatures.

#### Scenario: Background fetch during editing

- **WHEN** remote updates arrive for a dirty file and unrelated clean resources
- **THEN** the client stores the updates in its database, protects the dirty file until explicit merge, commit or discard and continues independent updates and permanent revocations.

#### Scenario: Publishing device with several destinations

- **WHEN** a local resource matches multiple writable sources
- **THEN** the client requires explicit target selection unless a remembered choice applies, supports multiple destinations and prevents automatic forwarding of remote edits by default.

#### Scenario: Automated publication of user YAML

- **WHEN** opt-in automation observes a validated local update and an external file removal
- **THEN** publication filters the update through field and credential policies, leaves it unsigned and waits for explicit deletion confirmation.

### Requirement: Local declaration ownership

A matching user YAML declaration SHALL remain the sole carrier of an identical resource. Clients SHALL retain eligible source associations separately, leave user files untouched by sync and require explicit ownership transfer before materializing the resource in the workspace. Loss of the local declaration SHALL require a choice between transfer and unlinking without automatic recreation or remote deletion.

#### Scenario: Local and remote declarations match

- **WHEN** user YAML and two remote sources define the same Egress identically
- **THEN** the client records both remote associations without writing a second declaration and reports later divergence as a conflict.

#### Scenario: User removes the original declaration

- **WHEN** a local declaration disappears while remote associations remain
- **THEN** the client prompts for workspace transfer or unlinking, rechecks dependencies and grants and neither recreates the file nor uploads a tombstone automatically.

### Requirement: Directory publication limits

Before writing live files the client SHALL validate the complete projected tree against the existing discovery limits, including unchanged files. On overflow it SHALL reject the candidate, preserve active files and report current usage, projected usage and limits.

#### Scenario: One additional file exceeds the directory budget

- **WHEN** the combined candidate exceeds 1024 resource files, 4 MiB or 16 levels of subdirectories
- **THEN** no live files or active generation change and the diagnostic identifies the exceeded limit.

### Requirement: Editing by ownership

Configuration commands SHALL resolve resource ownership before mutation. They SHALL reject duplicate creation, show synchronization status and validate the complete graph. A patch to a sync-owned resource SHALL be an uncommitted edit. Deletion SHALL require confirmation and stage a local change. Clients SHALL reject direct adoption of sync-owned resources, including batch adoption. Source associations alone SHALL NOT bar adoption.

#### Scenario: Patch then delete

- **WHEN** an operator patches a sync-owned resource and declines the subsequent delete confirmation
- **THEN** the workspace retains the uncommitted patch with no tombstone, inherited signature or push.

#### Scenario: Localize before adoption

- **WHEN** an operator requests adoption of a sync-owned file
- **THEN** the operation refuses without moving any declaration and offers explicit localization before normal adoption.

#### Scenario: User YAML with a matching source

- **WHEN** an eligible user-owned directory declaration with remote associations is adopted
- **THEN** adoption preserves the associations and provenance while retaining one effective declaration.

#### Scenario: Managed edits alongside a read-only file

- **WHEN** the selected configuration is a single user file and the operator patches a sync-owned database resource
- **THEN** the client validates the combined graph and stages the managed edit while refusing edits to the selected file itself.

### Requirement: Explicit resource localization

`sync localize` SHALL preserve the selected content and private bindings under local database ownership and unlink its configuration sources. It SHALL NOT delete remote resources, create local grants, clear permanent denials or initiate forwarding. Directory mode SHALL maintain a single local declaration across conversion and subsequent adoption.

#### Scenario: Localizing a shared Egress

- **WHEN** an operator localizes an Egress with two contributing sources
- **THEN** configuration associations are removed while independent identity policies remain in force and neither server receives a deletion.

### Requirement: Editing localized database resources

Clients SHALL apply `config patch` and confirmed `config delete` to local database-owned resources without requiring adoption. They SHALL validate the complete graph and commit a recoverable local transaction preserving provenance and unlink decisions. These edits SHALL NOT write a selected single user file, create grants, enqueue synchronization changes or release held work.

#### Scenario: Local database edit after localization

- **WHEN** an operator localizes a resource beside a read-only user file and patches it
- **THEN** the validated edit persists in the local database across restart without changing the file, granting trust or creating a pending Commit.

#### Scenario: Directory deletion after localization

- **WHEN** a confirmed deletion of a localized database resource passes full directory validation
- **THEN** the database record and its sole materialized declaration are removed as one recoverable operation without a remote tombstone, and existing unlink decisions remain effective.

#### Scenario: External edit of a localized YAML file

- **WHEN** a user edits the materialized YAML of a localized database resource under `synced/` and the complete graph validates
- **THEN** the local transaction preserves the edit across restart with no uncommitted sync change, queued transfer or automatic association.

### Requirement: Persistent unlink decisions

Clients SHALL persist each explicit unlink locally by Namespace UUID and Resource UUID. The decision SHALL take precedence over automatic association, filtering and forwarding across restart, migration and Epoch changes. Only a manually reviewed rebind SHALL restore that pair. Configuration unlinking SHALL NOT prevent processing permanent identity revocations.

#### Scenario: Localized resource appears again

- **WHEN** an unlinked resource returns unchanged, renamed or modified during a full refresh after migration or a confirmed Epoch change
- **THEN** the client leaves it unlinked even if its local copy was deleted or the selection rules match.

#### Scenario: New resource uses the old name

- **WHEN** a new UUID appears under the former name
- **THEN** the client evaluates it independently and prompts on a naming conflict without reviving the old association.

#### Scenario: Explicitly rebind one source

- **WHEN** a user approves a `sync link` after reviewing scope, differences and conflicts for one of two unlinked sources
- **THEN** only the reviewed pair becomes eligible for reconciliation, with other unlink decisions and local trust controls preserved.

### Requirement: Local exclusion continuity across Namespace replacement

After unrecoverable Genesis failure clients SHALL retain original unlink decisions and review local mappings to replacement resources before activation. Confirmed mappings of unlinked entries SHALL preserve the exclusion under both UUID pairs. Mapping SHALL NOT confer trust, create a link or redirect queued work. Unresolved mappings SHALL remain paused.

#### Scenario: Unlinked resource restored under a new Namespace UUID

- **WHEN** an operator confirms the local mapping of a previously unlinked resource to a reviewed replacement
- **THEN** both pairs remain excluded and the replacement requires explicit manual linking without inheriting the original trust or deliveries.

#### Scenario: Ambiguous restored identity

- **WHEN** a restored resource matches an excluded local name but the UUID mapping remains uncertain
- **THEN** the client waits for explicit local review without inferring a link or publishing local content.

### Requirement: Delivery protection after unlink

Clients SHALL pause entire unsent Commits containing an unlinked association and block dependent deliveries. For uncertain outcomes they SHALL permit only receipt lookup without payload retransmission. Accepted results and unrelated work SHALL remain intact. Clients SHALL NOT silently split, rewrite or resume held Commits.

#### Scenario: Mixed Commit awaiting transfer

- **WHEN** the operator localizes one member of a queued atomic submission
- **THEN** the whole submission stays paused pending explicit resolution, and removing a member requires a new validated Commit and any necessary fresh signatures.

#### Scenario: Previous delivery is uncertain

- **WHEN** an affected Commit lost its acknowledgement before localization
- **THEN** the client may query its receipt without sending its body again and retains unresolved evidence if confirmation is unavailable.

### Requirement: Recovery of local ownership and delivery decisions

Clients SHALL independently persist and back up local ownership, unlink decisions, queue holds and receipt evidence outside the ordinary sync database. Before refreshing or sending after recovery they SHALL reconcile this evidence with recovered work. If the evidence is incomplete or stale, affected automatic association and delivery SHALL remain paused pending local review.

#### Scenario: Full refresh after restoring an older workspace

- **WHEN** the restored workspace predates a confirmed unlink and a full refresh returns the same UUID
- **THEN** the independent unlink and queue holds prevail, no automatic link is created and an uncertain transfer remains restricted to receipt lookup.

#### Scenario: Missing ownership evidence

- **WHEN** a damaged database leaves no reliable evidence that a resource is eligible for synchronization
- **THEN** the client preserves independently valid local operation and requires manual review without inferring permission from a matching remote object.

### Requirement: Selection within authorized groups

Clients SHALL establish the Token-authorized group before local filtering. Local truncation of that group SHALL block activation until resolved. A group restricted by Token scope MAY use existing compatible dependencies outside that scope. Neither condition SHALL justify disclosing hidden object details.

#### Scenario: Same visible member under different filters

- **WHEN** the client sees only A from an A and B group and has a suitable local B
- **THEN** a Token limited to A can allow activation after validation, but a local exclusion of authorized B holds the group.

### Requirement: Pending workspace and ancestry recovery

Manual application of a pending Commit SHALL remain a workspace edit without raising the applied Revision floor. Clients SHALL preserve local content and history for unresolved offline work. Missing or rejected predecessors SHALL block dependent publication until explicit reconciliation, validation and any required fresh signing.

#### Scenario: Another candidate becomes official

- **WHEN** a user applies pending B locally and pending A from the same base later becomes a formal Revision
- **THEN** the client compares A with the local work using the retained base and protects dirty edits without treating B as a later formal Revision.

#### Scenario: Pruned offline predecessor

- **WHEN** an offline queue references a rejected or pruned ancestor
- **THEN** the client retains the original work for review and offers a new Commit against current state without restoring the missing ancestor or carrying signatures onto changed ancestry.

## Detailed contract

This document is the normative versioned schema for the human-authored YAML
configuration. The [configuration specification](../configuration/spec.md) provides
examples and evaluation order; this document defines field names, types,
defaults, validation, and publication behavior. Runtime observations and
control-plane JSON are separate contracts.

### Object envelope

PathChord configuration uses Kubernetes-style declarative objects. The
recommended document is a `List`; a single resource object is also valid.
Objects are separated with YAML `---` documents or placed in `items`:

```yaml
apiVersion: pathchord.io/v1
kind: List
metadata:
  name: default
items:
  - apiVersion: pathchord.io/v1
    kind: FallbackPolicy
    metadata:
      name: default-fallback
    spec:
      action: reject
```

Every resource object MUST contain exactly `apiVersion`, `kind`, `metadata`,
and `spec`. `kind: List` is the one envelope exception: it contains exactly
`apiVersion`, `kind`, `metadata`, and `items`, with no `spec`. `apiVersion` MUST
be `pathchord.io/v1`; unknown versions and kinds are rejected. List items MUST
be resource objects, never another List. Unknown fields, duplicate
YAML mapping keys, non-canonical numbers, cyclic aliases, and an authored
`status` field are rejected.

`metadata.name` is the stable resource identity and MUST match
`[a-z0-9]([-a-z0-9]*[a-z0-9])?`, with a maximum length of 63 bytes.
`metadata.namespace` defaults to `default`; references use `name` within the
same namespace. `metadata.labels` and `metadata.annotations` are optional
bounded string maps. `metadata.uid`, `metadata.generation`, and
`metadata.resourceVersion` are server-owned response fields and MUST NOT be
authored. Runtime `status` is read-only and is exposed separately by the
control plane.

Each configuration source belongs to one role. Within each namespace, every
`(kind, metadata.name)` MUST be unique.

| Role | Resources consumed by the role | Cardinality |
|---|---|---|
| Ingress | `DNSPolicy`, `FallbackPolicy` | Exactly one of each in the complete graph. |
| Ingress | `IngressService`, `NodeProbePolicy` | At most one of each in the complete graph. |
| Ingress | `Listener`, `Egress`, `TransitProxy`, `Subscription`, `EgressRule`, `ProxyRule`, `TrafficPolicy`, `GeoSiteDatabase`, `GeoIpDatabase` | Subject to reference and routing validation. A library snapshot may omit Listeners. Ingress service startup requires at least one Listener. |
| Egress | `EgressService` | Exactly one in the entire source. Any other resource kind MUST be rejected. |

The loader resolves references by `(namespace, kind, name)`, validates the
complete object graph, then publishes one immutable generation. Applying an
object with the same name replaces its desired `spec` atomically; deletion
removes it from future snapshots and drains resources whose references are no
longer valid. Failed validation or persistence leaves the previous generation
active.

### Scalar types and common limits

Unless a field says otherwise, strings are UTF-8, are not normalized, and may
not contain NUL or control characters. Resource identity is carried by
`metadata.name`; it is not repeated as an `id` field in `spec`.

```text
[A-Za-z0-9][A-Za-z0-9._-]{0,127}
```

Resource names are unique within a namespace and are lowercase. Ports are
integers in `1..=65535`; port `0` is rejected. CIDRs MUST be valid IPv4 or IPv6
network prefixes. Hostnames are at most 255 bytes and are validated as DNS
names when used as hostnames. PathChord peer fingerprints use case-sensitive
unpadded base64url and MUST decode to exactly 32 bytes.

When a non-resource identifier is required inside `spec`, it MUST match
`[A-Za-z0-9][A-Za-z0-9._-]{0,127}`; resource references still use the lowercase
`metadata.name` grammar above.

Maps contain at most 256 entries; map keys are at most 64 bytes and values are
at most 256 bytes. A label or tag set contains at most 256 entries. A weight is
an integer in `1..=1_000_000`; weights are relative units, not percentages.

Every sequence has a bounded maximum of 10,000 entries unless a smaller limit
is stated. A duplicate ID, an out-of-range number, an empty required string, or
an invalid cross-reference is a validation error. Validation errors retain the
previous published snapshot and MUST identify the field path and stable error
code.

Runtime metadata uses these ownership namespaces:

```text
node.*      static identity and protocol attributes
source.*    imported subscription source metadata
observed.*  runtime measurements and derived state
quota.*     optional provider quota reference
billing.*   optional provider billing reference
admin.*     local administrator annotations
```

`billing.traffic_multiplier` is an optional positive decimal in `0.0001..=100`.
When present, the scheduler multiplies the configured relationship weight by
this reference value before effective-capacity weighting. It is never a hard
quota, never blocks connectivity by itself, and cannot be written by an
administrator label mutation. Imported `source.*`, `observed.*`, `quota.*`, and
`billing.*` values are runtime-owned.

### Egress

Each `kind: Egress` object has the following `spec` fields. Its identity and
operator labels are carried by `metadata`:

| Field | Required | Type and semantics |
|---|---|---|
| `metadata.name` | yes | resource name; unique in the namespace |
| `host` | conditional | hostname or IP literal; required together with `port` when `endpoints` is absent |
| `port` | conditional | endpoint port; required together with `host` when `endpoints` is absent |
| `endpoints` | conditional | ordered list of 1..=32 `{host, port}` candidates; mutually exclusive with `host`/`port` |
| `publicKey` | yes | Unpadded base64url SHA-256 fingerprint of the raw ML-DSA-65 public key |
| `nextPublicKey` | no | One distinct additional v2 fingerprint during credential rotation, encoded like `publicKey` |
| `capabilities` | no | mapping `tcp`/`udp` to booleans; both default `false` |
| `pathPool` | no | `minUsablePaths` and `targetUsablePaths`; defaults to minimum 1 and requested baseline 2 |
| `admission` | no | `requiredCapabilities`; defaults to no additional common capability requirement |
| `transit` | yes | common same-namespace Transit binding with optional `require` and `reject` selectors |
| `trafficPolicyRef` | yes | exactly one same-namespace TrafficPolicy for every Session using this Egress |

The singular `host`/`port` shorthand is mutually exclusive with `endpoints`.
The requested target defaults to the common minimum plus one; an explicit
target receives no extra reserve. `pathPool.minUsablePaths` controls
count-based admission, while `pathPool.targetUsablePaths` is a best-effort
idle baseline and does not by itself change health or new-work admission. See
the Path-pool requirement for ranges, wider default arithmetic, runtime
clamping, and the distinction between requested and effective counts.
At least one of `capabilities.tcp` or `capabilities.udp` MUST be true. An
Egress reference MUST resolve to an Egress object. `transit: {}` explicitly
admits all otherwise eligible same-namespace Transit nodes. Its `require`
selector uses labels, tags, and capabilities; `reject.tags` excludes matching
nodes. The binding cannot contain flow matches, order, a second weight, a Path
subset, or a desired Path count. Egress topology, Path-pool counts, admission
requirements, the binding, and its resolved TrafficPolicy are startup
configuration and are not hot-reloaded.

### IngressService

Optional `observationStaleAfterSeconds` is a positive unsigned 32-bit integer,
defaulting to 30 seconds for the independent listener and data-plane observations.

An Ingress bundle accepts one optional `IngressService`. Its `spec` accepts
`ingressId`, `identity`, `dataDir`, `credentialsDir`, `controlSocket`, and
`web`. The default Ingress ID is `local-ingress`. The `web` mapping uses
`bind`, `tokenFile`, `allowedOrigins`, `protectedTransport`, `editRules`, `editResources` and `manageSync`. Resolve
relative paths against the selected configuration source and keep private
files and state outside a scanned resource directory. These settings require
restart.

### EgressService and NodeProbePolicy

Optional EgressService field `previousIdentityFingerprint` is the 32-byte
previous TLS identity fingerprint in unpadded base64url for explicit rotation.

`EgressService.spec` accepts `bind` or `binds`, `egressId`, `identity`,
`authorizationDb`, `controlSocket`, `maxWireBandwidthBps`,
`maxInboundTargetConnections`, `quotaRemaining`,
`trafficMultiplierBasisPoints`, `remoteDnsOnly`, and optional `web` settings.
`web` accepts `bind`, `tokenFile`, `allowedOrigins`,
`protectedTransport`, `manageSync` and `pairingExchangeUrl`. `bind` is a one-element shorthand;
`binds` is an ordered list of 1..=32 unique SocketAddr values and the two forms
are mutually exclusive. Ingress Path-pool counts, per-Ingress stream quotas,
and Path safety ceilings are not EgressService fields and MUST NOT be authored
on this resource. Paths in the resource are resolved
relative to the selected configuration source. An Egress process MUST select exactly one
such resource from its source. The resource name supplies the default Egress ID.
The identity, authorization database, and control socket paths default to
the role layout.
`remoteDnsOnly` defaults to false. When true and an original hostname is
present, Egress resolves it using its own system resolver for TCP and UDP and
does not use Ingress-provided candidates. A literal IP without a hostname is
still a valid target. The option applies to target names, not the independent
Ingress DNS routing policy.

An Egress source MUST reject IngressService, Listener, TransitProxy, Subscription, EgressRule,
ProxyRule, TrafficPolicy, DNSPolicy, FallbackPolicy, GeoSiteDatabase,
GeoIpDatabase, and NodeProbePolicy resources. Relative private paths resolve
from the selected Egress source root and identity, authorization database,
control socket, and bearer token remain outside authored resource documents.
EgressService fields are startup-only; a changed source is reported as restart
required while the active Egress runtime retains its previous values.

`NodeProbePolicy.spec.target` is an object containing `host` and `port`.
`intervalSeconds` defaults to 30 and is bounded by 1..=86400;
`timeoutSeconds` defaults to 5 and is bounded by 1..=30; `maxConcurrency`,
`windowSize`, and `maxNodesPerBatch` default to 8, 32, and 128 and are bounded
by 1..=64, 1..=128, and 1..=1024 respectively. At most one NodeProbePolicy
may be present in the bundle.

### TransitProxy and Subscription

Each `kind: TransitProxy` object has:

| Field | Required | Type and semantics |
|---|---|---|
| `metadata.name` | yes | resource name; unique in the namespace |
| `source` | no | `{type, subscriptionRef}`; default `{type: static}` |
| `protocol` | yes | node protocol from the [adapter contract](../transit-proxies/spec.md#adapter-selection-and-failure); executable support is validated separately |
| `host` | yes except `direct` | hostname or IP literal |
| `port` | yes except `direct` | port |
| `tags` | no | sequence of IDs; default `[]` |
| `weight` | no | integer weight; default `100` |
| `credentialsRef` | no | opaque local secret reference; never a secret value |
| `options` | no | typed TLS, transport, header, UDP, SOCKS5/SS `udpOverTcpVersion`, VMess framing, multiplex, and dialer options; default `{}` |

`source.type` is one of the [subscription document types](../transit-proxies/spec.md#subscription-document-families),
including `static`, `auto`, `clash`, `sip008`, `uri`, `sing_box`, `surge`,
`quantumult`, and `loon`. A non-static source MUST name
an existing `Subscription` object. Imported `source.*`, `observed.*`, and
`quota.*` attributes are runtime-owned and cannot be authored inside a proxy
object. Labels belong in `metadata.labels`.
`direct` has no third-party endpoint and ignores `host` and `port`.

The [Transit Proxy contract](../transit-proxies/spec.md) defines every typed option,
protocol-specific credential handling, complete engine node documents,
per-node diagnostics, bounded HTTP provider expansion, accounting metadata,
and native versus Egress-carried UDP. Unknown YAML option fields are rejected.
An adapter MUST NOT ignore unsupported connection options or downgrade TLS.
TLS options include an ordered `truststore` list whose default is `["system"]`.
Each non-system entry is a local PEM or DER file; relative paths resolve from
the selected configuration source, and symlink targets MUST be regular files.
An empty list means no trust anchors. Any invalid or oversized source rejects
the complete adapter candidate.

The `kind: Subscription` object has this shape:

```yaml
apiVersion: pathchord.io/v1
kind: Subscription
metadata:
  name: provider-a
spec:
  enabled: true
  source:
    type: clash
    url: https://example.invalid/subscription
    credentialsRef: provider-a-token
    userAgent: clash.meta
  refresh:
    intervalSeconds: 3600
    timeoutSeconds: 30
    maxAttempts: 3
    backoffSeconds: 5
  cache:
    path: provider-a.snapshot
    maxAgeSeconds: 86400
```

`enabled` defaults to `true`; `intervalSeconds` defaults to `3600` and is in
`60..=604800`; `timeoutSeconds` defaults to `30` and is in `1..=300`;
`maxAttempts` defaults to `3` and is in `1..=10`; `backoffSeconds` defaults to
`5` and is in `1..=3600`; `maxAgeSeconds` defaults to `86400` and is in
`60..=2592000`. `source.userAgent` is optional, defaults to `clash.meta`, and
must be a nonblank printable ASCII value of at most 1024 bytes. URLs MUST NOT
contain credentials. Relative `cache.path` values resolve under the
`subscriptions` subdirectory of the service data directory. Ingress compares
them with absolute paths using that same root, including for files that
do not yet exist and subscriptions whose cache access is suspended.
The cache is written atomically with restrictive permissions.
Each subscription MUST have exclusive use of its configured cache file.
Validation rejects newly introduced duplicate cache paths across declarations and control
overrides, including paths differing only by redundant separators or `.`
components. If a file alias is detected during refresh, the refresh MUST
fail without overwriting another active subscription's cache. Neither a snapshot
nor an interrupted transaction reserves the file after its owner moves
to another path or removes its cache. The new owner can replace it after a
successful refresh but cannot restore the previous owner's nodes.

Refresh validates the document and each node before publication. Invalid or
unsupported nodes remain visible and unselectable alongside valid nodes; a
malformed document or failed fetch retains the previous snapshot. A failed refresh
keeps the last successful snapshot, records a typed failure, and retries with
bounded exponential backoff. Deleting or disabling a subscription prevents
future refreshes; nodes imported solely from it enter `draining`, are excluded
from new selections, and remain until their Paths drain or fail. A successful
refresh publishes one dynamic generation. A failed refresh publishes no
configuration generation.

### Geodata databases

A `kind: GeoSiteDatabase` or `kind: GeoIpDatabase` resource has the common
`apiVersion`, `metadata.name`, optional namespace, and a `spec.path` string
naming a local V2Fly protobuf file. A namespace MUST contain at most one
resource of each kind. Files are read-only inputs; matching never downloads or
modifies them. Relative paths resolve against the selected configuration file's
parent directory or the selected configuration directory root. Database files
are external inputs, not resource documents, and MUST be outside a scanned
configuration directory or use an unscanned extension.

`targetGeoSites` and `targetGeoIps` are optional non-empty sequences of at most
256 strings on an EgressRule or ProxyRule `match`. A geosite
reference is `set` or `set@attribute`, optionally prefixed `geosite:`; a geoip
reference is `set`, optionally prefixed `geoip:`. The appropriate prefix is
normalized away; an incompatible prefix is rejected. Set and attribute names use
nonempty ASCII letters, digits, `.`, `_`, `-`, and `!`, and are interpreted
case-insensitively. Each referenced database resource MUST exist in the rule's
namespace. Duplicate references after normalization are invalid. Values within
one field are ORed; populated match fields, including `targetHosts`,
`targetGeoSites`, and `targetGeoIps`, are ANDed. An unavailable original
target fact makes its predicate false. A rule combining geosite and geoip
requires both facts; separate ordered rules express an OR between them.

External database paths and contents participate in candidate validation,
reload observation, generation identity, and bounded diagnostics. Changing a
referenced file, including atomic replacement, triggers complete graph
validation. Decode, validate and index data before publication; no flow may
observe old rules mixed with new data. Startup without a valid candidate fails;
a later failure retains the last good generation. Update and data-file read
limits follow the [geodata routing contract](../geodata-routing/spec.md).
Configurations without geodata references require no database files.

### Rules and selectors

Rules are ordered by the REQUIRED `spec.order` integer; List item order has no
semantic meaning and ties are rejected. Each `EgressRule` and `ProxyRule` has
an optional `match` and an action-specific
selector. A present `match: {}` is invalid; omit `match`
only when an explicit catch-all rule is intended. Match fields are ANDed, and
multiple values within one field are ORed. Supported match fields are
`flowTags`, `protocols`, `listenerRefs`, `sourceNetworks`, `targetNetworks`,
`authenticationIdentities`, `processExecutables`, `targetHosts`, `targetGeoSites`,
`targetGeoIps`, and `targetPorts`.

An Egress target is exactly one of:

```yaml
egressRef: egress-name
egressSelector: {labels: {region: jp}, tags: [gaming], capabilities: [tcp]}
mode: none
```

The mapping selector MUST contain at least one criterion. `mode: none` is
ordinary Proxy mode and MUST NOT create a PathChord Session. `proxy: direct` is
the built-in direct Transit adapter and is not an Egress selector.

`EgressRule.spec` has no `requirements`, Transit selector, policy override, or
traffic-class field. The first rule whose match, selector, capability, and
current Egress usability all pass wins. The selected Egress binding supplies
the common Transit candidates, Path-pool minimum and baseline, and TrafficPolicy
for every flow.
If the binding has no admitted Transit Proxy, the next Egress rule is
considered; evaluation does not silently fall through to an arbitrary Proxy.

`ProxyRule` objects select an ordinary Proxy. `select` is `any` or a selector; the
default is `any`. Eligible candidates are ordered by descending weighted score,
then by ascending canonical ID for equal scores. The first candidate is tried
first. Pre-admission retries follow the [ordinary Proxy failover contract](../configuration/spec.md#requirement-bounded-ordinary-proxy-pre-admission-failover).
A rule may instead set `proxy: direct`, which selects the direct
Transit adapter without a third-party node; `proxy` and `select` are mutually
exclusive. With `proxy: direct`, `require` MUST be absent or empty.
`require` is a Proxy selector with the same label/tag/capability
matching semantics as the documented selector. `catchAll` explicitly marks
an EgressRule or ProxyRule as a catch-all and cannot be combined with a match.
The global `fallback.action` is required and is `reject` or `direct`.

Rule evaluation is deterministic, bounded, and I/O-free. It may inspect only
the connection context, listener/process metadata, target metadata, labels, and
published observations. It emits policy selectors and traffic parameters, never
a socket or arbitrary node object. Compilation rejects unbounded expressions,
unknown fields, unknown policy IDs, and references to missing resources. The
compiled rule snapshot is immutable and replaced atomically; a failed compile
keeps the previous snapshot.

### TrafficPolicy

Each `kind: TrafficPolicy` object has the following `spec` fields:

| Field | Required | Default and limits |
|---|---|---|
| `scheduler` | no | `effectiveCapacityWeighted` |
| `sessionReplicationBudgetBps` | no | `0` (no replication) |
| `retransmissionReplication` | no | `disabled` |

Budgets are non-negative integers no greater than `10^12`. The Session budget is
the hard upper bound per sending direction; control traffic is accounted
against it. `retransmissionReplication: disabled` requests zero even when the
budget is positive; `allowed` requests the budget divided by eight, rounded
down to wire bytes per second, within profile hard caps. A zero cap disables
optional business and control copies while preserving primary traffic,
necessary control, and ordinary reliable retransmission. The scheduler considers
relationship weight, the optional billing multiplier, effective capacity,
congestion window, RTT, jitter, and loss. A policy cannot grant a Path more than
its advertised flow control limit.

`classes`, `classReplicationBudgetBps`, and `trafficClassRef` are retired and
rejected, including empty or zero values. The policy is captured once per
Session; a later Path attachment cannot replace it or raise its negotiated cap.

### Listener

Listener fields are defined in the [platform and DNS specification](../platform-and-dns/spec.md).
Every `kind: Listener` object has a `metadata.name`, a `spec.type`, a
`spec.platform` (`linux`, `windows`, `freebsd`, or default `any`), and
an optional `authentication` block (default `disabled`). It may also contain
`flowTags` (at most 256 valid tags) and `processMetadata` with boolean
`executable`, `user`, and `group` requests. Static flow tags are copied into
every accepted flow. Process facts are best-effort and unknown when the
platform provider cannot safely obtain them. Listener IDs are available to
rules. An explicit platform MUST match the actual host; `any` uses the actual
host's platform matrix. FreeBSD permits `http`, `socks5`, and `mixed` and rejects
`tproxy`, `redirect`, and `tun`. A listener that is unsupported on the selected
platform is rejected during validation rather than ignored.

`spec.type` accepts `socks` as an input alias for canonical `socks5`; normalized
serialization MUST emit `socks5`. The canonical listener accepts SOCKS4/4a/5
CONNECT and SOCKS5 UDP ASSOCIATE. Required password authentication rejects
SOCKS4/4a rather than downgrading the verifier. An HTTP listener supports
ordinary `http://` forwarding and CONNECT with per-request authentication and
policy evaluation. Message framing, limits, credential/header filtering, and
upgrade behavior follow the [HTTP and SOCKS contract](../platform-and-dns/spec.md#http-and-socks-listeners).

`spec.kernelRouting` defaults to false. Managed delivery requires `platform: linux`, a fixed listener port, an explicit interface, sources matching the bind family and a nonzero mark. Startup MUST check the port and interface. The marking behavior below describes unmanaged mode.

`spec.backend` defaults to `tproxy`. `backend: ebpf` is a Linux-only backend
for `type: tproxy`; it requires `platform: linux`, a non-empty ingress
`interface`, and at least one `allowedSources` CIDR. It marks TCP/UDP packets
on that interface for the existing TPROXY policy route. The transparent
listener, original-target handling, UDP associations, and Path/Session policy
remain in userspace. Other listener kinds reject `backend: ebpf` during
validation.

`spec.type: mixed` shares one TCP endpoint between HTTP and SOCKS. Its default
`protocols` are `[tcp, udp]`; TCP is required and UDP is optional. Both parsers
share the same credentials, source restrictions, and listener identity.

### DNSPolicy and FallbackPolicy

`kind: DNSPolicy` is defined normatively in [platform-and-dns.md](../platform-and-dns/spec.md).
DNS is independent from Egress selection and exactly one DNSPolicy object MUST
be present in the complete Ingress graph, even when its route is `local`. Fake-IP is forbidden. The fallback
resource has this shape:

```yaml
apiVersion: pathchord.io/v1
kind: FallbackPolicy
metadata:
  name: default-fallback
spec:
  action: reject # or direct
```

### Configuration sources

Ingress accepts one resource file or one directory tree. Egress accepts one
EgressService resource file or directory tree. Each role selects its source
using the following priority, from highest to lowest:

1. Explicit `--config` (`-c`) or `--config-dir` (`-C`). The options are mutually
   exclusive. `--config` accepts a file or directory; `--config-dir` requires a
   directory.
2. Non-empty `PATHCHORD_CONFIG` or `PATHCHORD_CONFIG_DIR`. These are mutually
   exclusive at the environment tier and have the same file/directory meaning
   as their corresponding command-line options. An explicit command-line
   source overrides both environment variables, including their conflict.
3. The account default: Ingress uses `~/.config/pathchord/ingress` for a
   regular user and `/etc/pathchord/ingress` for a service account; Egress uses
   `~/.config/pathchord/egress` or `/etc/pathchord/egress`. Unix uses the effective UID;
   system UIDs below 1000 and accounts with `nologin` or `false` shells are
   classified as service accounts. A regular Unix user's home comes from
   `HOME`, falling back to the account database. Windows uses `USERPROFILE`
   (then `HOME`); its standard System/Local Service/Network Service principals
   are service accounts. An unavailable user home is an error.

The directory loader recursively reads `.yaml`, `.yml`, and `.json` resource
files, with case-insensitive extensions, in relative-path order. Hidden and
editor temporary paths are ignored; visible child symlinks are rejected.
The selected root is resolved once at startup. A single explicitly selected
file retains support for any filename extension. A directory with no supported
files is rejected. The combined bound is 4 MiB and 1024 resource files, with
at most 16 levels of subdirectories.

Each source is parsed independently, including YAML multi-document streams
and `kind: List`; the complete combined resource graph is then validated.
Resources may reference objects in other files. Duplicate resource identities
are rejected across the whole bundle; filename order MUST NOT implement a
last-file-wins override. Exactly one DNSPolicy and one FallbackPolicy remain
required in the combined Ingress graph. Runtime data and private credential JSON MUST
be kept outside the resource tree or use a non-resource file extension.
Resource identity and explicit rule order determine the normalized graph;
moving unchanged resources between source files MUST NOT require a restart.

### Snapshot publication and reload

The adapter parses, validates, normalizes, and compiles the complete source bundle
before publication. Each published snapshot has a monotonically increasing
generation. A connection captures one generation before Egress and Proxy
selection and uses that generation for the complete decision. Runtime
observations are updated independently and never overwrite administrator-owned
fields.

Static Egress topology, Path-pool counts, admission requirements, Transit
binding, referenced TrafficPolicy, local private keys, EgressService settings,
listener bind mode, and platform routing settings require restart. Subscription
data, imported Transit Proxies, administrator labels/tags, DNS runtime health,
and compiled dynamic rules may be hot-reloaded. Snapshot replacement is atomic.
On any parse, validation,
compilation, persistence, or cache-write failure, the last successful snapshot
remains active and the failure is exposed through structured status.

For a declared Subscription, management enable, disable, deletion, or explicit
re-creation remains effective across reload and restart while its declaration is
unchanged. Changing that declaration applies the new spec; removing it removes
that declared subscription and drains its imported nodes. Subscriptions created
only through management remain independent of unrelated declarations. These
decisions and their configuration generation are persisted atomically.

Directory create, modify, remove, and rename events trigger a full candidate
rescan. Atomic file replacement and root-directory replacement MUST preserve
watching. All files pass validation before one snapshot is published; an
invalid, incomplete, or duplicate candidate retains the last good bundle.
Startup-only changes continue to report restart required.

### Invitation origin validation

`EgressService.spec.web.pairingExchangeUrl` is an optional string. The value
MUST match the serialized HTTPS origin, with at most one optional trailing
slash. The host is required. An explicit non-default port is significant.
The origin identifies the public exchange, not a listener address. It
requires `web.bind`, `web.tokenFile` and `web.protectedTransport: true`.
The assertion does not provide TLS termination. The field has no Ingress
equivalent. Without it, neither creation nor exchange is available.

### Sync field registry

The [role field registry](../../../crates/pathchord-config/src/sync_fields.rs)
assigns schema paths to `Portable`, `Sensitive`, `Local` or `Secret` and a
minimum configuration version. Check every descendant separately, including
array elements and variant fields. An allowed container grants no implicit
access to children. Use the greatest applicable minimum for each role and
intersect it with any narrower declared range. An unknown field or variant
blocks projection. Both roles treat `web.manageSync` as a local restart-only
boolean, false unless explicitly enabled with a bind and Token file.

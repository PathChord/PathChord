# Android deployment delta

## MODIFIED Requirements

### Requirement: Independent service processes and explicit proxy operation

Standalone Ingress and Egress SHALL each run a dedicated role executable in its own process with its own local management endpoint. `pathchordctl` SHALL be the management client for both endpoints. Ordinary explicit HTTP/SOCKS proxy operation SHALL NOT require packet interception or TUN privileges. Listener protocol behavior SHALL follow the [platform contract](../../../../../specs/platform-and-dns/spec.md#http-and-socks-listeners).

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

### Requirement: Single-role package deployment

Each standalone daemon package installation SHALL select exactly one service role and install only its daemon, `pathchordctl`, configuration, and service definitions. Unix packages SHALL use the local non-login `pathchord` account. Opposite-role packages SHALL be mutually exclusive. Role replacement SHALL be explicit, and package lifecycle operations SHALL preserve operator-owned configuration, identities, and authorization data.

#### Scenario: Selected role package payload

- **WHEN** an operator installs an Ingress or Egress role package
- **THEN** it supplies the selected daemon, `pathchordctl`, configuration and service, and contains no daemon, default configuration, or service definition for the other role.

#### Scenario: Opposite role package conflict

- **WHEN** a role package is installed and an operator attempts to install the opposite role
- **THEN** installation is rejected before changing service registration, configuration, private state, or control endpoints; changing roles requires explicit removal and replacement.

#### Scenario: Single-role Unix service identity

- **WHEN** a Unix role package prepares its service identity and private paths
- **THEN** the selected service runs as the local non-login `pathchord` account, only its role directories are created, and private files and control endpoints reject unauthorized local access.

#### Scenario: Role package lifecycle preserves private state

- **WHEN** the selected role package is upgraded, rolled back, or removed
- **THEN** operator configuration, identities and authorization data are retained, the other role is not implicitly enabled, and retained identity data is not automatically reused as another role's identity.

### Requirement: Explicit configuration-source precedence

Standalone Ingress SHALL follow the [configuration source contract](../../../../../specs/configuration-schema/spec.md#configuration-sources), selecting command line before environment variables and account defaults. Recursive YAML/YML/JSON files SHALL form one validated resource graph; reload SHALL replace the complete valid graph atomically and retain the old graph on failure. Private credentials, key JSON, and service data SHALL remain outside that resource tree.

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

Standalone transparent and TUN operation SHALL follow the [platform contract](../../../../../specs/platform-and-dns/spec.md), requiring privileges to create sockets/devices and manage owned routes. Administrator packet-filter rules and host routes SHALL remain distinct from PathChord's journaled policy routes; cleanup SHALL remove only objects still matching the journal. Protected endpoints SHALL bypass interception, and FreeBSD SHALL reject transparent and TUN listeners.

#### Scenario: Transparent route no longer matches its journal

- **WHEN** a policy-routing object no longer matches PathChord's ownership journal during cleanup
- **THEN** PathChord does not remove that object.

#### Scenario: Administrator configures transparent packet delivery

- **WHEN** administrator-owned packet-filter rules send traffic to a Linux TPROXY listener
- **THEN** those rules use the listener's bind address, mark, and policy-routing table; the service requires root or equivalent transparent-socket and network-administration capabilities such as `CAP_NET_ADMIN` and `CAP_NET_RAW`.

#### Scenario: Optional eBPF backend prerequisites

- **WHEN** a Linux listener selects `backend: ebpf`
- **THEN** the build requires `clang`, and operation requires `bpftool`, `tc`, BPF/BTF kernel support, network-administration privileges, an explicitly selected ingress interface, and `allowedSources`; the ordinary TPROXY backend remains an explicit alternative for hosts without those capabilities.

## ADDED Requirements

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

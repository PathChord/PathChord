# Deployment delta for Docker distribution

## ADDED Requirements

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

# PathChord technology selection

**English** | [简体中文](technology-selection.zh-CN.md)

This document defines the selected technologies and implementation boundaries. Protocol and behavioral requirements are defined in the architecture and protocol documents.

## Selected technologies

| Area | Selection | Reason |
|---|---|---|
| Language | Rust | Strong control over buffers, concurrency, platform integration, and long-lived networking services |
| Async runtime | Tokio | Mature async I/O, timers, cancellation, task supervision, and Linux/Windows/FreeBSD support |
| v2 cryptography | TLS 1.3 through vendored Rustls and AWS-LC | Mutual ML-DSA-65 authentication at Session establishment and independent X25519MLKEM768 key agreement on each Path |
| Serialization | `serde` for configuration and management API models | Shared typed models without coupling the wire protocol to a text format |
| Wire framing | Dedicated Rust codec using QUIC-style unsigned varints | Protocol requires explicit framing and does not depend on a general RPC schema |
| Configuration | YAML for human-authored files, normalized into typed Rust snapshots | Readable static configuration while keeping runtime evaluation typed |
| Control plane | Typed command/query service with versioned length-delimited JSON over Unix Socket/Named Pipe; optional authenticated web gateway | Keeps privileged local administration isolated while providing a browser integration point without coupling runtime state to one external API style |
| Embedded state | SQLite for Egress authorization and durable local metadata | Atomic transactions, generation numbers, and easy inspection |
| Rules | Dedicated restricted rule language compiled at startup | Deterministic evaluation and a narrow output model; no arbitrary host access |
| Linux interception | `nix`/`socket2` plus platform-specific netlink and TPROXY code | Access to socket options and routing primitives without hiding kernel behavior |
| Linux TUN | `tun-rs` async packet device behind `PacketDevice`, with a direct `smoltcp` reactor | Safe replaceable device lifecycle and a maintained TCP/UDP state machine |
| Linux container distribution | Separate Alpine images on GHCR assembled from verified musl role archives | Reuses the released binaries and keeps each daemon's runtime dependencies independent |
| Windows TUN | `tun-rs` Wintun packet device behind the same interface and direct `smoltcp` reactor | Standard Windows driver integration without platform-specific TCP reconstruction |
| HTTP/SOCKS | Hyper HTTP/1 message codec with internal HTTP routing and SOCKS4/4a/5 adapters | Maintained HTTP parsing, message framing, streaming backpressure, and explicit policy/authentication boundaries |
| Transit protocols | Native direct/HTTP/SOCKS/SS/VLESS/Trojan, VMess TCP/TLS/WebSocket/UDP, AnyTLS, Hysteria2, TUIC, and VLESS REALITY adapters, with typed rustls/QUIC TLS options | Reuses focused protocol implementations while preserving node parameters, process ownership, and explicit unsupported errors |
| Subscription imports | Bounded node normalizers and HTTP provider expansion, followed by adapter validation | Document formats do not imply protocol availability; malformed nodes remain visible without discarding valid siblings |
| DNS wire handling | `hickory-proto` behind route adapters | Mature DNS parsing/encoding while keeping local, Transit, Egress, and blocked routing replaceable |
| Desktop client | Tauri 2 with native WebView and packaged local-control sidecars | Cross-platform Windows/Linux UI isolated from service privileges and arbitrary paths |
| Android client | Kotlin / Jetpack Compose foreground `VpnService` with JNI `pathchord-android` | Owns Android VPN consent, TUN descriptor, and network callbacks while running Rust data plane |
| Configuration sync | TypeScript / Hono (Node.js SQLite and Cloudflare D1) with Rust protocol/client crates and OpenSSH `ssh-keygen -Y` signing | Portable sync server and verifiable detached signatures independent of runtime Cargo builds |
| Testing | `cargo test`, deterministic fake transports, property tests, packet traces, and fault injection | Multipath correctness depends on reproducible loss, duplication, reordering, and restart tests |

The scheduler uses effective-capacity weighting. Configured relationship weights
provide the baseline; Ingress observes upstream and downstream Path capacity,
congestion, RTT, jitter, loss, and retransmission to adjust instantaneous
allocation. Egress enforces a global wire hard cap and reports aggregate
configured/effective capacity and admission state; it does not interpret
Ingress rules or provide a desired Path count. Each Egress binding supplies one
Session Path pool and TrafficPolicy. A mandatory Session replication cap is
negotiated during attachment, and each sender shares its outbound allowance
across all flows and Paths; extra copies use only residual capacity after
primary traffic, ordinary retransmission, and required control traffic.

One Egress runtime may own multiple public listener sockets under the same
identity and authorization store. Ingress keeps an ordered endpoint candidate
list and selects a candidate per Path, while the Session, policy, wire budget,
and target limits remain shared. The endpoint candidate is local transport
metadata and does not enter the TLS handshake or wire status layout.

The Egress resource surface is intentionally small: authored configuration
provides only the aggregate wire cap and global inbound target-connection cap.
Path safety ceilings and reservations are computed in the runtime. The Egress
wire budget uses a bounded token window with primary/retransmission/control
priority; optional replication is admitted only from residual capacity.

## Architecture boundaries

The implementation is divided into crates or equivalent modules:

```text
pathchord-core             protocol types, frame codec, Session, Stream, UDP
pathchord-path             TLS authentication, Path lifecycle, loss handling, scheduling, congestion reports
pathchord-policy           configuration snapshots, rule compiler, selectors
pathchord-transit          Transit Proxy adapters and subscription normalization
pathchord-egress           target dialing, Egress status, authorization store
pathchord-ingress          local listeners, transparent interception, process metadata
pathchord-ingress-service  shared Ingress daemon/embedded service runner
pathchord-android          JNI bridge and Android VPN lifecycle integration
pathchord-peer-trust       peer review, trust records, and ML-DSA-65 rotation proofs
pathchord-sync-protocol    canonical sync encoding, proofs, and signature verification
pathchord-sync-client      sync workspace reconciliation, scheduling, and recovery
pathchord-config           shared role-scoped configuration loading
pathchord-control          shared local control transport and Web Gateway
pathchordctl               local management API client and operational commands
pathchord-ingressd         Ingress service entry point
pathchord-egressd          Egress service entry point
pathchord-e2e              test-only cross-role integration and process tests
```

Companion non-Rust applications live in `desktop/` (Tauri 2 UI), `android/`
(Gradle/Kotlin host), and `sync/` (standalone TypeScript sync service).

`pathchord-core` must not depend on Linux, Windows, FreeBSD, subscription formats, or listener implementations. Platform adapters communicate through narrow traits for byte transport, local sockets, target dialing, and process metadata.

Each daemon owns its startup and uses shared diagnostics directly. Their
production dependency trees follow the role split.

The default `web-gateway` feature of `pathchord-control` compiles Web Gateway
support into the daemons. The listener stays disabled until configured.
The CLI and desktop client disable this feature and use the local control
transport. Both daemons explicitly enable `service-signals` for shutdown
handling. The CLI omits Tokio signal support. The desktop MCP service
handles its own signals. Separate Cargo builds prevent feature unification
with the daemons.

The Android VPN host supplies an in-memory profile and a private management
channel. It disables the default features of both `pathchord-ingress` and
`pathchord-ingress-service`. The service's `standalone` feature enables file
watching, the Web Gateway and local interface enumeration. The shared
runtime still protects DNS, Egress, Transit Proxy and subscription endpoints
during network changes and subscription refreshes.

## Ingress control plane and observability

Ingress owns a typed command/query service for mutable node metadata,
subscriptions, runtime snapshots, connection views, and structured events. The
authoritative local adapter is a Unix domain socket on Linux and FreeBSD or a
Named Pipe on Windows, using the versioned length-delimited JSON envelope
selected by the protocol design.

An optional Web Gateway calls the same service. It is disabled by default and
is not reachable through Transit or data Paths. The selected built-in browser
adapter uses REST resources plus Server-Sent Events (SSE): resource URLs and
HTTP status semantics fit commands and queries, while one-way SSE updates fit
metrics and events. A GraphQL adapter is permitted behind the same typed service
boundary, but carries additional authorization, query-cost, caching, and
subscription complexity. The typed service owns the internal state model
independently of the browser API style.
The built-in console assets are embedded into the Rust binary and require no
Node.js runtime in production.

Node label/tag edits, subscription create/delete/refresh, and other mutations
are generation-checked, idempotent, audited commands. Dynamic snapshots replace
atomically; a failed subscription refresh retains the last successful snapshot.
The observation provider publishes typed node, Path, Session, Stream, target
connection, subscription, and policy metrics. The Web Gateway exposes those
snapshots and bounded event streams; operators must not reconstruct current
state by parsing logs.

`STATUS_REPORT` remains a compact authenticated data-Path message for global
Egress resource and admission state. It is not the management API, carries no
Ingress rule or TrafficClass metadata, and is not the authoritative source for
Path-local quality; Ingress derives directional Path observations locally.

Transit adapter TLS construction loads system roots by default and accepts an ordered
`truststore` list of `system` and local PEM/DER sources. Source validation is
atomic and fail-closed, with bounded reads and symlink-to-regular-file checks.
Local control transports use separate bounded deadlines for framing, dispatch,
and response writes, keeping slow clients from holding a request permit.

Prometheus export reads aggregate gauges from the same observation snapshot
through the Web Gateway's authentication and capability boundary. Provider
usage is optional explicit metadata, persisted with private subscription
snapshots and consumed by scheduling without converting it into a hard limit.
The [Transit Proxy contract](../../openspec/specs/transit-proxies/spec.md) owns node and import
semantics, including native UDP and optional engine lifecycle.

## v2 TLS and record handling

The v2 Path profile uses TLS 1.3 from the vendored Rustls library with its
AWS-LC provider. Path endpoints verify the peer against enrolled public-key
fingerprints. Session bootstrap uses mutual ML-DSA-65 authentication and
X25519MLKEM768 key exchange. Each replacement Path resumes with a single-use
stateful ticket and performs its own X25519MLKEM768 key exchange. TLS records
protect the length-delimited PathChord frames directly. Session control
sequences and Stream offsets handle duplicates across Paths.

Egress associates each ticket with the authorized Session. Terminal Session cleanup invalidates its tickets.
Negotiated suspension retains unexpired one-use tickets and bounded in-flight claims
only until their own expiry or Session retirement. Recovery uses a fresh PathID
and independent TLS keys. No early data or certificate fallback is permitted.
The Ingress recovery attempt waits for authenticated readiness before dispatch. A surviving Path can carry a refill
request. New application frames become eligible for dispatch only after the
Session owner commits the Path.

Each Path uses an independent TLS connection with a bounded ordered writer.
The decoder checks length limits before allocation and delivers only complete
authenticated frames. The compact routing view and detailed observations
share one published Session snapshot.

The implementation must not reuse WireGuard key material or treat the Transit Proxy as an authenticated peer.

## Rule engine selection criteria

The rule engine must be deterministic, bounded, and unable to perform I/O. It may read a connection context, listener metadata, process metadata, target metadata, static labels, and observed state. It may select an Egress or ordinary Proxy action, but never a concrete socket, Transit Path subset, per-rule minimum, business class, or arbitrary node object.

The built-in rule engine uses a small native AST compiler. An alternative WASM
or eBPF-like backend may implement the same restricted rule interface, but it
must preserve deterministic, bounded, I/O-free evaluation. The interface
defines the boundary between policy compilation and runtime evaluation.

## Configuration and hot reload

Human configuration is parsed into typed data, validated, normalized, and compiled into an immutable snapshot. Snapshot replacement is atomic. Static Egress topology, Transit bindings, common Path requirements, resolved TrafficPolicies, and local key material remain startup configuration; Transit Proxy membership and compiled dynamic rules may be hot reloaded according to the configuration rules.

The Ingress probe scheduler follows the applied policy's presence, period and
parameters together. Subscription refresh recovery ties the durable revision
to its cache. Publishing one source preserves other nodes' administrative
metadata and probe history. The local control store commits changed rows and
event additions in order while independent forwarding tasks can progress.

SQLite transactions are used for Egress authorization changes. The running Egress process owns the database and publishes the resulting generation to its in-memory authorization snapshot.

## Platform architecture

A mixed TCP listener selects HTTP or SOCKS without consuming the first byte,
then reuses the existing protocol codecs, credential verifier, flow openers,
and supervision. Its SOCKS5 UDP Associations retain the same bounded relay
lifecycle as a dedicated SOCKS listener.

Linux, Windows, and FreeBSD share ordinary HTTP forwarding, HTTP CONNECT, SOCKS4/4a/5 CONNECT, and SOCKS5 UDP ASSOCIATE adapters. HTTP message framing uses Hyper while each ordinary request uses the same TCP flow opener and policy engine as other local flows. The canonical `socks5` configuration name accepts `socks` as an input alias and all three SOCKS versions. The [platform and DNS specification](../../openspec/specs/platform-and-dns/spec.md#http-and-socks-listeners) owns protocol behavior. FreeBSD uses Unix local control and MUST NOT expose TPROXY, REDIRECT, or TUN listeners in the v1 platform contract. System-proxy mutations are Windows-only; Linux and FreeBSD report unsupported activation. Process metadata that a platform cannot safely obtain remains unknown.

Linux integrates TPROXY, REDIRECT, process metadata, and transparent routing through platform adapters. Windows uses Wintun and system-proxy integration selected through the control plane. TUN adapters expose bounded IP packets only; one single-owner `smoltcp` reactor owns `Interface`, `SocketSet`, TCP listeners, UDP sockets, timers, and flow lifecycle and connects accepted flows through the same Ingress openers as ordinary listeners. All three platforms reuse the core and policy crates.

One Ingress platform-runtime module owns startup and shutdown across ordinary
listeners, transparent listeners, policy routing, UDP adapters, and TUN
reactors. Startup validates every Listener and acquires resources as one
transaction; any failure rolls back already-owned routes and drops acquired
devices. One cancellation tree supervises every adapter and joins them before
route restoration, so the CLI does not reproduce platform lifecycle logic.

Platform adapters own operating-system-specific packaging, service integration, socket behavior, and routing behavior. Linux transparent routing supports IPv4 and IPv6. Tokio task supervision and cancellation must handle Path churn without leaking tasks or resources. SQLite transactions preserve authorization consistency during concurrent status queries and enrollment operations. The frame codec bounds allocation by protocol limits, and the rule compiler enforces bounded evaluation cost.

# PathChord implementation status

Status snapshot: 2027-01-01 (UTC).

This document records the current implementation and validation state. Final
architecture remains under `docs/design/`; behavioral contracts live under
`openspec/specs/`. User configuration and operation guides live under
`docs/guides/`. Pending actions are tracked in the [active changes](changes/);
this snapshot records evidence rather than a second implementation plan.

## Implementation and validation index

Start with the [runtime and platform overview](#runtime-and-platform-overview).
Check [shared implementation gaps](#shared-implementation-gaps) and
[deferred work](#deferred-work) for current limits and unimplemented items.

| Area | Section |
| --- | --- |
| Overview | [Runtime and platform overview](#runtime-and-platform-overview) |
| Protocol & runtime | [Core protocol, transport, and runtime](#core-protocol-transport-and-runtime) · [Transit interoperability](#transit-interoperability) |
| Session recovery | [Bounded Session suspension](#bounded-session-suspension) · [Controlled validation](#controlled-validation) · [Deployed validation](#deployed-validation) |
| Desktop & MCP | [Desktop client and MCP](#desktop-client-and-mcp) |
| Android | [Android Ingress client](#android-ingress-client) · [Android automated verification](#android-automated-verification) · [Physical devices](#physical-android-phone-and-tablet-evidence) · [Network modes](#android-network-modes-and-deployed-evidence) |
| Distribution & enrollment | [Packaging, Docker, and enrollment](#packaging-docker-and-enrollment) |
| Sync | [Configuration sync](#configuration-sync) |
| Gaps & deferred | [Shared implementation gaps](#shared-implementation-gaps) · [Deferred work](#deferred-work) |
| Evidence | [Validation evidence](#validation-evidence) |

## Runtime and platform overview

PathChord currently uses a 17-crate Rust workspace pinned to Rust 1.100.1
(minimum 1.100.0), plus companion applications in `desktop/` (Tauri 2),
`android/` (Kotlin/Compose), and `sync/` (TypeScript/Hono).

| Surface | Status | Evidence scope |
| --- | --- | --- |
| Protocol & TLS v2 Paths | Implemented | TLS 1.3 + frame v2 only (Noise v1 removed); ML-DSA-65 mutual auth, X25519MLKEM768 per-Path exchange, single-use join tickets, `session-suspend/1` |
| Explicit listeners | Implemented | HTTP forwarding/CONNECT, SOCKS4/4a/5, SOCKS5 UDP ASSOCIATE, and Mixed on Linux, Windows, and FreeBSD |
| Linux transparent & TUN | Implemented | Privileged QEMU matrix (TPROXY, REDIRECT, TUN, optional TC/eBPF, managed nftables gateway routing) |
| Windows TUN & system proxy | Implemented | QEMU Windows 11 staged-binary Wintun, DNS forwarding, cleanup, and WinINet/registry ownership tests |
| FreeBSD | Implemented | Native FreeBSD 15.1 QEMU workspace suite, role packages, and SIGTERM/socket checks; transparent/TUN rejected |
| macOS | Best effort | Release matrix built and ran TLS v2 tests on both macOS architectures (`47726104487`); desktop not guaranteed |
| Desktop client & MCP | Implemented | Linux X11/WebKitGTK, Windows Server 2025/11 WebView2, Chromium mock-bridge suites, and stdio/HTTPS MCP |
| Android Ingress client | Implemented | `arm64-v8a`/`x86_64` debug APK; API 28/34 emulators, Lenovo TB-X606F (API 29), Pixel 7 (API 37) |
| Docker & native packages | Implemented | Debian, RPM, Arch, Alpine, FreeBSD, Windows NSIS, portable archives, and GHCR candidate images |
| Configuration sync | Partial (`add-config-sync`) | Standalone Node/Worker service, Rust protocol/client crates, peer trust, role-local controls, CLI, desktop, Android and role Web controls; scheduled reads with manual review |

The role executables (`pathchord-ingressd`, `pathchord-egressd`, `pathchordctl`)
build independently. `pathchord-control`'s default `web-gateway` feature is
disabled in CLI and desktop builds; both daemons opt into `service-signals`, and
CI checks that the CLI normal dependency graph excludes `tokio/signal`.
Android disables default features of `pathchord-ingress` and
`pathchord-ingress-service`, excluding the Egress runtime, Web Gateway, file
watcher, and interface enumerator.

## Core protocol, transport, and runtime

### TLS-only Paths and reliable Session delivery

- Noise v1 and its crate are removed. Both roles require TLS 1.3 and wire
  version 2 with tagged `PATHCHORD-IDENTITY-V2` ML-DSA-65 PEM identities
  (unpadded base64url SHA-256 fingerprint). Configuration resources remain
  `pathchord.io/v1`.
- Async role-separated Path admission runs TLS bootstrap or single-use ticket
  join, `PATH_HELLO`, `SESSION_ATTACH`, authorization lookup, and capability
  negotiation (`TCP_STREAM`, `UDP_SESSION`) within a 10-second default deadline
  (capped at 60 seconds).
- The Session runtime supports TCP and UDP Streams, a default 256-Path Ingress
  pool ceiling, bounded concurrent refill, `DATA`/`ACK`/`WINDOW`/`FIN`/`RST`,
  ordered/acknowledged Session control sequences, bounded reordering, cross-Path
  re-framing, random 128-bit `RequestID` values, per-Stream stall recovery with
  jittered backoff, and supervised shutdown. The former 4,096-entry cumulative
  Stream cutoff is removed; emission records retire against terminal
  confirmation and the bounded control window.
- Control ACKs confirm only the contiguous applied prefix; an authenticated
  future ACK closes the whole Session before fresh-Session recovery. Required
  retries rotate across available Paths even with zero optional replication
  budget. Egress Payload waits for the opener's first window and propagates
  target resets. Target open deadlines are 10 seconds (TCP) and 5 seconds
  (UDP); stalled TCP target writes reset the Stream after 30 seconds without
  progress.
- Each Egress binding owns one Transit selector, one `TrafficPolicy`, and one
  Session Path pool (`pathPool.minUsablePaths`, optional
  `pathPool.targetUsablePaths` defaulting to minimum plus one, and
  `admission.requiredCapabilities`). Retired native configuration keys fail
  with `CONFIG_RETIRED_FIELD` and a canonical replacement path.
- Effective-capacity weighted scheduling tracks directional service per
  relationship weight (multiple Paths on one Transit share its weight) and
  ranks candidates by recent quality before source diversity. Ingress reports
  `active_transit_count` separately from usable Path counts.
- `EgressService` accepts ordered `binds` (or `bind` shorthand); Ingress
  `Egress` accepts ordered `endpoints` (or `host`/`port` shorthand). One
  identity, authorization store, wire budget, and target-connection cap are
  shared across all binds. Local observations expose bounded ordinals while
  `STATUS_REPORT` remains aggregate and unchanged.
- Structured JSON logs (`PATHCHORD_LOG_LEVEL`, default `info`) support `fatal`
  through `trace` without credentials, keys, payload bytes, or raw peer errors.
- Connection observations retain every live record and up to 1,024 terminal
  records (16,384 safety bound). Runtime `ProxyRule` overrides let authorized
  operators or approved desktop MCP clients pin an eligible candidate for new
  flows without affecting Egress rules or existing Sessions; overrides clear on
  restart.

### Configuration, policy, routing, and control plane

- Ingress loads a single file or recursive YAML/YML/JSON directory as one
  validated graph (`--config`/`--config-dir`, then `PATHCHORD_CONFIG`/
  `PATHCHORD_CONFIG_DIR`, then account default), with notify-based atomic hot
  reload and restart-required checks. FreeBSD's kqueue watcher monitors source
  files and rearms after atomic replacement.
- `GeoSiteDatabase` and `GeoIpDatabase` support local V2Fly `.dat` databases
  with atomic reload; verified official releases (`domain-list-community`
  `20261116002619` and `v2fly/geoip` `202611080027`) routed
  `geosite:huggingface` and `geoip:au` through `egress-jp-1`.
- Opt-in `kernelRouting: true` on Linux TPROXY listeners derives nftables
  Direct decisions from the ordered policy snapshot (with optional embedded TC
  classifier for `backend: ebpf`), preserving userspace fallback for ambiguous
  predicates and inverse GeoIP sets.
- Standalone Ingress and Egress share the versioned length-delimited JSON
  local control envelope over Unix socket (`0750` dir / `0660` socket owned by
  `pathchord:pathchord`) or Windows Named Pipe (owner / Administrators / SYSTEM
  ACL), plus an opt-in authenticated REST/SSE Web Gateway with embedded assets
  and Prometheus `/metrics` gauges.
- Standalone Ingress Web Console supports visual and YAML rule editing behind
  `spec.web.editRules`, plus connection-card Egress additions behind
  `spec.web.editResources`, with public `pathchord.io/display-name` annotations.
- `pathchordctl` provides role-aware source/socket resolution, `human`/`json`/
  `yaml`/`wide`/`name` output, `status`/`get`/`describe`/`diagnostics`/
  `export-diagnostics`, script checks (`is-active`, `is-ready`, `is-connected`,
  `show`, `wait`), shell completions, offline `explain`/`api-resources`, and
  managed YAML `diff`/`apply`/`adopt`.
- Local control stores use SQLite transactions with durable idempotency and
  audit records, per-source subscription visibility barriers, and revision-tied
  private caches. Duplicate cache paths across declarations and management
  overrides are rejected (`cache_path_conflict`).

### Transit interoperability

- Subscription normalization covers automatic detection, Clash/Mihomo, SIP008,
  URI/Base64 lists, sing-box JSON, and supported Surge/Quantumult X/Loon lines
  with bounded provider expansion (32 refs, depth 3, 4 MiB total body budget,
  same-origin credential inheritance), configurable `userAgent` (default
  `clash.meta`), v4 source-bound caches, and optional `Subscription-Userinfo` /
  `PathChord-Traffic-Multiplier` accounting. Imported `direct` nodes and Meek
  transports are rejected with diagnostics.
- Native adapters cover direct, HTTP/HTTPS CONNECT (with private `http_path`
  and Host validation), SOCKS5 (plus UDP-over-TCP v1/v2), Shadowsocks
  (legacy stream including `xchacha20`, classic AEAD including `aes-192-gcm`,
  SS2022, UDP-over-TCP v1/v2, native `simple-obfs`, and `v2ray-plugin` WS/TLS/
  mux), VLESS (TCP/TLS/WS/HTTP/HTTP2/gRPC/HTTPUpgrade/QUIC, REALITY, XTLS
  Vision, XUDP/packetaddr), Trojan (including Trojan-Go share links and WS SS
  encryption; original/TCP + SS encryption remains unavailable), VMess (AEAD
  and AES-128-CFB, `none`/`zero`, legacy `alter_id`, global padding,
  authenticated length, XUDP/packetaddr), AnyTLS (v2 idle session pool capped
  at 8 Sessions, 60 s reap, UoT v2), Hysteria2 (QUIC/TLS, HTTP/3 auth,
  Salamander, Gecko padding, port hopping, negotiated BBR/Brutal), and TUIC
  (cubic/NewReno/BBR, DATAGRAM and `udp_over_stream`, heartbeat; no 0-RTT).
- Native `h2mux`, `yamux`, and `smux` wrap eligible SS, VLESS, VMess, and
  Trojan nodes with optional sing-mux padding. `smux` follows peer full-close
  semantics (no TCP half-close guarantee).
- REALITY supports dae/uTLS Chrome 133, iOS 14, Safari 16, Edge 85, QQ 11.1,
  and Firefox 120 fingerprints; ordinary TLS also supports Android 11 OkHttp
  (TLS 1.2 without ALPN). Chrome REALITY paces subsequent attempts after a
  verified decoy. A `sing-box` 1.14.4 decoy-record quirk (exact 512-byte third
  record) is documented in the
  [decoy investigation](changes/archive/2026-11-17-support-sing-box-dae-transit-protocols/research/reality-decoy-record-boundary.md).
- On Linux loopback, PathChord exchanged TCP and UDP with `sing-box` 1.14.7
  using fixed 1452-byte Hysteria2 Gecko datagrams; direct handshakes timed out
  at 2048 bytes (matching sing-box's 1452-byte receive buffer), while an
  independent `sing-quic` relay accepted fixed 2048-byte Gecko datagrams.
- Custom TLS `truststore` lists load system roots by default and validate local
  PEM/DER sources atomically (fail-closed, symlink-to-regular-file checks).
- See [Brutal pacing investigation](changes/archive/2026-11-17-support-sing-box-dae-transit-protocols/research/2026-11-16-hysteria2-brutal-pacing.md)
  and [mihomo/sing-box comparison](changes/archive/2026-11-17-support-sing-box-dae-transit-protocols/research/2026-12-10-mihomo-sing-box-transit.md)
  for detailed peer limits.

## Bounded Session suspension

The optional v2 `session-suspend/1` profile uses capability bit 2. On
involuntary final Path loss, the live actor retains a qualifying Session for up
to 15 seconds (subject to existing ticket and progress deadlines), blocking new
admission, buffering bounded TCP work, and dropping ordinary UDP while awaiting
a fresh authorized Path. Normal joins and legacy closure remain independent.

### Controlled validation

The [window comparison](changes/archive/2026-12-15-add-session-suspension/research/window.md)
uses simulated time and a fixed payload model. Fake clocks verified late
commit, expiration, repeated gaps, ticket exhaustion, and ACK deadlines.
Loopback TLS tests exercised saturated-quota recovery, revocation during join,
and both hybrid cipher suites. With the sole HTTP Transit withdrawn, separate
daemons preserved the Stream across EOF, echoed 65,536 bytes plus a reverse
response, kept the UDP target source port, and dropped a datagram sent during
suspension. A local relay cut to static musl Egress resumed the same SessionID
after 6,391 ms with a fresh PathID. Either stock 0.2.0 peer caused immediate
closure; restarting Egress forced a new SessionID.

### Deployed validation

On 2026-12-14, JP and CA ran static x86_64 musl Egress build SHA-256
`2d9567165c88f4c391631e4888ccfbd172106783e66ba9184d70df91f7b35d5a` (reporting
version 0.2.0). Using temporary enrollment and local fault relays to each IPv6
listener, both single-connection targets echoed 65,536 bytes on the same
SessionID with new PathIDs after 1,298 ms (JP) and 7,789 ms (CA). Both test
authorizations were revoked and deleted. An initial JP IPv4 attempt timed out
during admission.

## Desktop client and MCP

- **Profile, routing, and directory management:** The desktop manages one
  private graph per directory with linked resource forms, multi-document YAML
  (masking private URLs/options), visual rule reordering, disabled rule copies,
  manual V2Fly GeoSite/GeoIP downloads (GitHub and jsDelivr mirrors), live
  traffic/route inspection, node probes/preferences, and Unicode display names
  on stable IDs. Stopping Ingress still allows one-shot refresh and viewing of
  verified cached subscriptions
  ([archived change](changes/archive/2027-01-01-show-stopped-subscription-nodes/proposal.md)).
  Directory switching isolates identities, credentials, and state, restarts an
  owned running service, and keeps independent attachments read-only.
- **Enrollment and QR:** Desktop supports public device request copy, CLI/Web
  enrollment guidance, JSON/file/clipboard-image/camera-frame local QR decoding
  (PNG/JPEG), and HTTPS single-use invitation submission with explicit review
  and receipt verification. Windows Server 2025 x64 (WebView2 122.0.2365.106)
  and Arch Linux X11 (WebKitGTK 2.54.5, GTK 3.24.52) passed keyboard, EN/zh-CN,
  light/dark, scaling, and accessibility focus checks (Narrator focus box, Orca
  AT-SPI labels). An 8 MiB main thread stack resolved a Windows Server 2025
  MSVC stack overflow. Lazy subscription HTTP client initialization allows
  startup without system CA bundles when no subscription is used.
- **MCP management:** Desktop provides opt-in `stdio` and HTTPS Streamable
  HTTP (self-signed IP-bound leaf cert generated on demand or via UI). Only a
  desktop loopback listener allows keyless `status:read` from loopback peers;
  other desktop requests require revocable pre-shared keys, and the independent
  service requires one-hour grants even on loopback. Journaled 120-second
  confirmed commits, approval queues, snapshot references, and static-policy
  `explain_route` are implemented.
  - Local checks: Rust workspace gates (1,499 passed, 126 ignored), Linux
    desktop suite (22 passed, 10 ignored), loopback HTTPS keyless/PSK tests,
    and 35 Chromium mock-bridge cases.
  - QEMU guests (predating the OAuth removal change): Linux x86_64 and Windows
    x64 (26100.1742, `PathChordMcp` as `LocalService`) each ran eight native
    desktop/sidecar tests including 120-second rollback after disconnect.
- **Windows system proxy and desktop TUN:** A disposable Windows 11 Pro 26300
  guest verified WinINet/registry ownership, exact type/absent-value
  restoration, forced-kill journal recovery, and refusal of foreign journals,
  session zero, and LocalSystem callers. Windows 11 Enterprise LTSC x64 (26100)
  QEMU ran staged debug binaries for Wintun adapter-only startup, four split
  routes, DNS forwarding to a guest stub, cleanup, and conflicting-route
  preservation (fresh installer and standard-user credential prompt were not
  tested in that run).
- **Linux desktop TUN and gateway:** A restricted Debian 13 QEMU guest
  authenticated a transient systemd unit via polkit (UID 1000, ambient
  `0x3000`), installed four split routes, and cleaned them up on stdin closure.
  Two virtio NICs verified cold, hot, and aggregate UDP source binding.

## Android Ingress client

The debug APK (`arm64-v8a` and `x86_64`, min API 28) hosts the shared Ingress
service via JNI with Compose Material 3 (EN/zh-CN, adaptive bottom bar / rail),
Keystore-protected profiles and identities, in-memory validated graphs,
per-app VPN allow/deny lists, ordered private profile rules (up to 128),
guided QR/file/manual enrollment, live rate charts (30 s window), and per-tab
statistics sampling. Physical network changes keep the VPN, TUN reactor, and
Session owners alive.

### Android automated verification

- CI and local runs at `b777131` (2026-12-15) passed both ABI builds, APK
  inspection, dependency-graph exclusion checks, 10 JVM tests, lint (1
  pluralization warning), and all 6 API 28 x86_64 emulator smoke invocations
  ([CI](https://github.com/PathChord/PathChord/actions/runs/49469186655),
  [Android Ingress](https://github.com/PathChord/PathChord/actions/runs/49469186684)).
- Subsequent UI/editor runs passed 19 JVM tests and 29 Android 14 (API 34)
  x86_64 emulator tests (including guided enrollment, injected QR camera frame,
  per-app/destination/GeoIP/GeoSite rules, and encrypted-copy editor).
- Android 9 (API 28) ARM64 software emulator (`app_process64`) verified
  `NativeBridge` JNI loading directly against the unmodified debug APK.
- A TUN TCP pump ring-wrap backpressure regression fixed duplicate uploads past
  256 KiB, verified across 36 exchanges on the API 28 emulator.
- Stripped debug JNI library sizes after embedded-feature slimming (NDK
  30.0.16248370, API 28): 45,097,104 bytes (`arm64-v8a`), 51,293,080 bytes
  (`x86_64`).

### Physical Android phone and tablet evidence

- **Lenovo TB-X606F (Android 10, API 29, arm64-v8a, zh-CN):**
  - 2026-12-15 UI and TCP runs verified 800 dp / 1280 dp rail layouts,
    rotation mid-transfer, 7 concurrent connections, and 36-exchange byte
    verification (273,552 / 273,408 bytes uploaded, 820,224 returned). Dark
    theme remains emulator-only because firmware locks night mode off.
  - 2026-12-17 APK (`8afba26`) passed all 8 `ClientUiTest` and 8
    `ProfileStoreTest` cases, Wi-Fi loss/recovery keeping the VPN and runtime
    alive (~7 s offline flag), and TalkBack 17.2 keyboard/accessibility focus
    and single-delivery error announcements.
- **Pixel 7 (Android 17, API 37, arm64-v8a):**
  - 2026-12-15 runs verified direct and ADB-reverse Egress TCP/UDP echoes and
    virtual DNS forwarding (ID `0x1234`, `192.0.2.99`), plus 16 stationary
    windows and 8 Wi-Fi ↔ LTE handoffs against deployed JP Egress retaining
    one SessionID ([pixel-7.md](changes/archive/2026-12-15-add-android-ingress/research/pixel-7.md)).
    Hot standby consumed 1,561 LTE bytes over 12.414 s idle (mean modem rail
    438 mW vs 11 mW cold); USB power and tail time limit absolute comparisons.
  - Supplementary Wi-Fi runs compared `650ac24` vs `b777131`
    ([background-work.md](changes/archive/2026-12-15-add-android-ingress/research/background-work.md)):
    all 64 echo blocks matched with zero metered bytes; hidden tab reads were
    skipped. Device-wide energy varied without demonstrating a consistent win.

### Android network modes and deployed evidence

The Data tab supports `system`, `cold`, `hot`, and `aggregate` modes with
explicit cellular consent, roaming toggle, optional-copy suppression, and a
shared metered byte allowance (64 KiB ahead reservation). See
[network-modes.md](changes/archive/2026-12-15-add-android-ingress/research/network-modes.md).

- API 28 emulator tests preserved TCP sockets across Wi-Fi loss/return in all
  four modes; `system` and `cold` suspended twice, `hot` and `aggregate` did
  not.
- Deployed JP and CA musl Egress builds (SHA-256
  `c17fc0ca9cd3995b44bd7700cee4d0e314c9d88fd2aee4c225c85acbb90323c9`, reporting
  0.2.0) recovered 65,536-byte echoes after single-Path cuts (7,825 ms /
  7,603 ms), and controlled relays verified standby promotion and failback.
  All temporary authorizations were revoked and deleted.
- Earlier 2026-12-14 default-network evidence verified two authorized HTTPS
  subscriptions (64 and 32 nodes), simultaneous Sessions with pinned key swap
  rejection, and direct/Egress ADB-reverse echoes on Lenovo tablet and API 28
  emulator (NDK 28.2.13676358).

## Packaging, Docker, and enrollment

- **Native single-role packages:** Mutually exclusive Ingress and Egress
  packages passed native lifecycle acceptance (install, opposite-role conflict
  rejection, start/control/stop, active upgrade, rollback, uninstall, retained
  operator state) on Debian 12, Alpine 3.24.4, Arch Linux, FreeBSD 15.1, and
  Windows NSIS ([single-role report](changes/archive/2026-11-18-validate-native-packages/research/2026-11-17-single-role-packages.md),
  [Windows final report](changes/archive/2026-11-18-validate-native-packages/research/2026-11-18-windows-package-final.md)).
  Unix packages use the non-login `pathchord` account with `0750`/`0660` group
  control access. Alpine 3.24.4 QEMU replay verified signed 0.2.0 musl APKs
  with ephemeral keys (Egress binding port 443).
- **Release and nightly packaging:** [v0.3.5 release build](https://github.com/PathChord/PathChord/actions/runs/50498829800)
  passed both Alpine jobs and ARM64 Windows, DEB, and RPM jobs (27 checksums
  matched; 8 portable archives verified). Nightly/release version resolution
  (`distinguish-nightly-packages`) passed local Python, Docker label, portable
  layout, and native ordering checks in local x86-64 QEMU guests. Arch
  `vercmp`, Debian `dpkg`, RPM, Alpine `apk` and FreeBSD 15.1 `pkg` ordered
  0.4.1, two same-day nightlies and 0.4.2. Windows build 26100 passed both
  service installer profiles through 0.1.0, two 0.1.1 nightlies, 0.1.1,
  rollback and uninstall with preserved state. These native NSIS fixtures
  used the same cached 0.3.7 binaries across versions. Separate PE tests
  covered 16-bit limits, date bounds and full sequence display.
  [Nightly verification on 80ffe1a](https://github.com/PathChord/PathChord/actions/runs/53023854985)
  skipped release and container publication. Reconstructing the grouped
  summary from the hosted inventory resolved 28 direct links. All 27
  payloads matched SHA256SUMS and all 28 aggregate entries matched the
  separate downloads.
  The [v0.4.2 verification](https://github.com/PathChord/PathChord/actions/runs/53304231616)
  and [Nightly verification](https://github.com/PathChord/PathChord/actions/runs/53303998777)
  each skipped publication. Each reconstructed summary resolved 28 direct
  downloads, all 27 payload checksums matched and all 28 aggregate entries
  matched the individual downloads. Local x86-64 Linux QEMU confirmed
  distinct CLI identities. The two daemons still printed the base version
  in those builds. After the fix, the [0.4.3 Nightly check](https://github.com/PathChord/PathChord/actions/runs/53310538069)
  verified the full diagnostic version on native x86-64 Linux, Windows and
  macOS and arm64 macOS.
  The [v0.4.2 publication](https://github.com/PathChord/PathChord/actions/runs/53308806170)
  succeeded on retry after a delayed artifact listing. All 28 downloaded
  release assets matched the publishing run and all 27 payloads passed
  SHA256SUMS. Both role images passed hosted amd64 and arm64 forwarding
  checks before GHCR promotion. The local QEMU check of the published
  Linux x86-64 portable archive confirmed CLI identity `0.4.2+b62e2949a489`
  and daemon version `0.4.2`.
- **Docker distribution:** Separate Alpine images assembled from verified musl
  role archives run as UID 10001 with all capabilities dropped (except opt-in
  TUN/TPROXY profiles). Local Compose, TUN namespace capture, VM TPROXY/
  REDIRECT, and v0.2.0 → `2ae7bc4` migration/rollback rehearsals passed.
  [Release verification `49448119144`](https://github.com/PathChord/PathChord/actions/runs/49448119144)
  passed amd64/arm64 native archives;
  [GHCR candidate `49452235701`](https://github.com/PathChord/PathChord/actions/runs/49452235701)
  verified multi-platform digest pulls (no stable promotion):
  - `ghcr.io/pathchord/pathchord-egress:candidate-49452235701`: `sha256:d49d5667e47e246a7db17dcfa8a6c1eed471b342b2c1c3de1353573c297729b2`
  - `ghcr.io/pathchord/pathchord-ingress:candidate-49452235701`: `sha256:f53a6493aab8455eb04913758939982dbb599224a24cf58d569e8395c9388672`
- **Egress device enrollment:** CLI file/QR pairing, single-use HTTPS
  invitations, rotation (`stage-key`/`promote-key`/`cancel-key`), and DB
  preservation passed loopback and pseudo-terminal tests. Remote checks on
  Alpine 3.24.4 hosts in Canada and Japan (2026-12-19) verified terminal-to-
  Android emulator camera QR matching, desktop JSON/image pairing, IPv6
  Sessions (3 Paths in CA, 2 Paths in JP on port 17443), and HTTPS 200 proxy
  requests. No remote invitation exchange or production upgrade was performed.

## Configuration sync

The [active change](changes/add-config-sync/) has a standalone
[TypeScript service](../sync/), a [Rust protocol crate](../crates/pathchord-sync-protocol/),
a [sync client library](../crates/pathchord-sync-client/), and
[peer review](../crates/pathchord-peer-trust/).

- **Server & console:** Builds a Node.js loopback upstream, a Worker bundle,
  and seven ordered SQL migrations. Shared Hono handlers implement explicit
  Namespace creation, scoped Tokens and invitations, proposals/reviews,
  conditional publication, receipts, manifests, scoped history/diffs/exports,
  permanent revocations, Checkpoints, Genesis/repair evidence, quotas, and
  emergency reserve accounting. SQLite and local Miniflare D1 tests cover
  restarts, races, 1 MiB publication limits, rollback, and schema upgrades;
  Chromium loopback tests exercised the shared console at 390 px.
  The local x86-64 QEMU run passed 88 Node tests with SQLite, Miniflare D1,
  the Worker bundle and loopback HTTP. Chromium passed the shared Hono
  console and both role console fixtures in the VM. These runs provide
  local evidence only. Cloud and native device validation remain open.
  The independent service workflow builds an OCI index and Worker archive.
  Local checks verified linux/amd64 and linux/arm64 image descriptors,
  isolated Nightly and stable tags, Compose configuration, Worker dry run,
  OpenAPI and migration files. The
  [hosted package check on 22467fa](https://github.com/PathChord/PathChord/actions/runs/53027191126)
  passed the bundle and both image architecture checks. All seven downloaded
  package checksums matched. Publication was skipped. Registry publication
  and the hosted deployment entry have no live validation evidence yet.
  The [native image tests on 56c37b7](https://github.com/PathChord/PathChord/actions/runs/53096778213)
  ran both amd64 and arm64 candidates on matching Ubuntu hosts. Both passed
  SQLite schema 3 to 4 migration, UID 1000 operation, authenticated writes
  over Caddy HTTPS with a private test CA, service recreation and cold restore
  into a new volume. Local amd64 QEMU independently passed the same checks
  with Docker on an isolated network. No public certificate or registry
  publication was exercised.
- **Signing, protocol & client:** Rust and TypeScript share JCS, publication,
  and selective proof vectors. OpenSSH checks covered Ed25519, RSA size limits,
  ECDSA P-256/384/521, encrypted keys, and SSH Agent acceptance/refusal.
  `pathchord-sync-client` implements per-source scheduling, field projection,
  credential consent, workspace catalog locking, unlink/cancel/receipt recovery,
  and `pathchord-peer-trust` checks detached approvals and ML-DSA-65 rotation
  proofs. Role daemons and `pathchordctl` expose manual
  [local sync controls](changes/add-config-sync/design/local-control-v1.md),
  CLI invitation/QR handling, and redacted Web inspection.
  Local control tests cover actor-bound preview replay, stale owner and file
  checks, rollback on receipt failure for trust and reviewed configuration,
  and restart recovery after an interrupted YAML acknowledgement.
  Local x86-64 QEMU tests cover single and bulk adoption of associated user
  YAML, refusal of sync-owned adoption, and dry-run and committed database
  patches beside a read-only Ingress file. Offline patching requires a
  portable resource without a private binding.
  Local QEMU signing tests cover both role dispatchers and Web gateways,
  redacted denials, remote scope and Owner checks, stale previews, and
  replay of a saved initialization request through the CLI.
  The conditional Namespace freeze is available on both hosts. Local QEMU
  tests cover the SQLite restart, Miniflare D1, protected exports, blocked
  queued pushes, restored denials, and fresh root review under a new UUID.
  Interrupted detach isolates the binding until the same authorized request
  can complete the grant check. QEMU fault injection verified receipt replay,
  stale grant rejection, and refusal of mismatched invitations and redirected QR.
  Role adapters require source grants to be cleared before detach.
  Local QEMU CLI tests cover combined graph inspection, duplicate creation,
  staging sync edits and confirmed deletions, and recovery of adoption into
  managed.yaml. Control tests preserve the private binding on localization
  without establishing trust or contacting the server.
  Local QEMU tests cover the v1 CLI with interactive QR round trips,
  invitation files, manual input, deep links, reviewed group restoration,
  migration receipt rollback and redaction. A migrated source remains paused
  pending independent destination review and history reconciliation.
  The Rust recovery library checks staged backups against an independent
  trust store and reports missing bindings and pending or uncertain deliveries.
  Local QEMU tests rejected incomplete exports, divergent receipt inventories,
  stale writer heads and missing destination credentials. These fixtures
  did not perform a live cross-host migration.
  Separate QEMU tests moved complete archives between SQLite and Miniflare D1
  in both directions on schema 4, including sensitive subscriptions, pending proposals, retained
  metadata after pruning, receipt and audit continuity, new credentials,
  activation rollback and stale-write refusal. A signed Genesis fixture
  exercised cancellation before transfer and before activation. Removing
  receipts failed even with new chunk and manifest digests. The server checks
  structure and the device retains signer verification and cutover authority.
  Surviving-client reconstruction keeps conflicting records separate. Pruned
  payloads and history absent from all surviving copies remain unavailable.
  Offline delivery tests preserved pending work across restart and role traffic
  passed without the sync service. Large imports still depend on available
  memory and a single destination transaction within host limits.
  The Rust gates passed with isolated role and CLI builds, workspace Clippy,
  formatting and feature checks. Local x86-64 QEMU ran 86 Rust test binaries
  including control without default features, CLI and cross-role processes
  (1,671 passed, 126 ignored). Enrollment, HTTP forwarding and SOCKS5 UDP
  echo passed without Node.js in the guest. The two Rust smoke fixtures
  were compiled on the host before boot.
- Owned desktop and active Android VPN settings support manual HTTPS setup,
  pull, review, merge, rebind, localization, commit, push and confirmed detach.
  Native controls handle short-lived read-only QR invitations and approval of
  a single staged DeviceGrant addition against a known Egress identity and
  an independently verified fingerprint. External desktop attachment remains
  read-only. Both role Web consoles require local `web.manageSync` opt-in
  and authentication for management and expose no arbitrary signing.
  Local QEMU ran 86 Rust test binaries (1,679 passed, 126 ignored), 38 desktop
  browser tests, the role Web suites and 29 Android emulator tests. Android
  debug assembly and lint and desktop Rust Clippy passed on the build host.
- **Scheduled reads:** Both role hosts start independent checks for automatic
  sources. Managed Ingress network notifications also wake polling. Hosts
  without a network monitor rely on timers. Push-only checks exclude change
  bodies. No poll grants trust, signs or uploads queued changes. Local QEMU
  covered 15 coordinator tests, including cancellation during migration,
  stable generation on unchanged reads, server retry hints and manual sources.
  A separate QEMU Linux desktop bridge fixture configured a real Ingress
  against a private HTTPS Node service and observed three scheduled reads at
  one-second intervals. The CLI flag and Token redaction test also passed.
- **Ingress activation:** The filesystem watcher and managed profiles include
  approved workspace documents. The host acknowledges the exact workspace
  generation after runtime acceptance or marks it as requiring restart.
  Generated Egress records retain independent enrollment checks. A Linux
  QEMU desktop bridge test fetched a TransitProxy from the Node service over
  HTTPS, approved it and observed matching persisted and active generations.
  QEMU also covered runtime rejection, restart-only changes, stale acknowledgements,
  database symlink refusal and Android private-parent alias resolution. Ingress
  service tests passed (40 passed, 4 ignored), as did the dual-ABI Android build,
  lint and 29 emulator tests. Android profile restrictions still apply.
- **Private references:** Standalone Ingress can bind an existing local
  TransitProxy credential during an actor-bound CLI review. Reference-only
  projection omits slot names and values. QEMU tests covered absent files,
  changed targets, capability checks, Web rejection, rollback and redaction.
  Android retains its self-contained profile policy. Separate explicit sharing consent is required to receive values.
  Linux QEMU exercised the real file provider with private files, insecure
  modes, missing slots, traversal and symlinks. A separate controller fixture
  rejected incoming credentials without a writable provider. These checks
  do not establish physical Android or third-party credential store support.
- **Administrator recovery:** A Root-authorized conditional reset replaces
  bootstrap access while preserving independent grants and signed history.
  Local SQLite and Miniflare D1 tests in QEMU covered concurrent rotations,
  refusal to replay credentials and preservation of frozen state.
- **Cutover checks:** In local x86-64 QEMU the operator comparison fixture
  transferred 2,048 resources (6,987,359 bytes in seven chunks) from SQLite
  to Miniflare D1 in 5.35 seconds, checked both authorized views against the
  reviewed archive, continued from Revision 4 to 5 and rejected the stale
  comparison. This measures a single local run using in-process HTTP handlers.
  It does not establish deployed D1 quotas or performance. The Rust workspace
  QEMU run after polling, activation and private reference changes passed
  1,688 tests with 126 ignored.
- **Epoch recovery:** The conditional API carries an intact current resource
  set into a new Epoch within one ordinary request (1 MiB and 1,024 changes).
  Larger graphs use negotiated segmented staging. Earlier publications, receipts, Genesis
  and denial evidence remain addressable. The Rust trust library verifies
  the exact reviewed transition and both signature purposes before device
  confirmation. QEMU passed 92 Node tests and 17 Rust recovery tests, including
  SQL rollback, signed and unsigned cross-store archives, omitted history,
  independently generated SSHSIG approvals and rejection of altered decisions.
  Local CLI, desktop and Android controls expose recovery review. Signed
  transitions require a separately verified trust store for the Namespace.
  Missing anchors, original Genesis repair and replacement UUID enrollment
  require separate recovery actions. QEMU covered independent device decisions,
  interrupted confirmation and CLI previews. Desktop Chromium tested cancellation.
  Android emulator checks covered activity recreation, VPN continuity and
  rejection of unsolicited grants. Physical recovery remains unverified.
- **Namespace retirement:** QEMU SQLite and Miniflare D1 tests covered
  conditional retirement, stale writers, invitation and archive denial,
  bounded cleanup and replay. Chromium exercised cancellation, changed
  inventory and a lost response. Rust tests preserved local denials and
  independent source access. Hosted cleanup scheduling remains unverified.
- **Operator handoff:** SQLite and Miniflare D1 in QEMU exercised both
  directions, connection loss before and after activation, retry, cancellation
  and refusal when the old writer is unavailable. The local operator journal
  stores commitments without bearer credentials. This requires trusted
  operators and reachable hosts for ordinary migration.
- **Consented sharing:** CLI and the desktop-owned Ingress review source,
  direction and class. QEMU tests covered two isolated client stores, held
  delivery after revocation, changed use and private slot rollback. Chromium
  exercised cancelling the warning. Host-managed profile constraints remain.
- **Segmented Epoch tests:** QEMU exercised 1,025 changes over two segments,
  interrupted upload, malformed predecessors, SQL rollback, scoped membership
  proofs, signed and unsigned archive restore and the 1 MiB byte boundary.
  Five successful recovery calls included a progress check. The SQLite run
  took 510 ms and the Miniflare D1 run took 1,200 ms including setup and
  negative cases. Cumulative test process peak RSS was 368,772 and 393,224
  KiB respectively. These figures include the harness and do not establish
  deployed Worker limits. Archive verification still materializes retained
  records and may require more memory than incremental staging.
- **Contract integration:** The seven sync deltas are reconciled across 119
  requirements in paired English and Simplified Chinese main specifications.
  The [operator guide](../docs/guides/sync.md) and architecture link the
  protocol, server and trust contracts. Local checks matched all delta
  requirements, paired identities, changed code fences, operation capabilities,
  archive record fields and local links and anchors. Markdown lint, role
  examples and strict validation passed for 14 capabilities and two changes.
  The hosted [workspace run](https://github.com/PathChord/PathChord/actions/runs/53096778198)
  passed on retry after one sing-box HTTPUpgrade UDP truncation. Its cause
  remains unconfirmed. [Android](https://github.com/PathChord/PathChord/actions/runs/53096778243)
  and [sync interoperability](https://github.com/PathChord/PathChord/actions/runs/53096778226)
  passed on the same revision.
- **Known limits (partial implementation):** The
  [OpenAPI draft](../sync/openapi.yaml) covers Root retirement.
  Automatic transfer of secret values
  remains disabled. The host lacks an automated cross-host disaster
  recovery cutover endpoint. Live Cloudflare deployment,
  Docker sync releases, and hardware/external password manager evidence are
  not yet implemented or verified.

## Shared implementation gaps

- Aggregate Egress wire accounting still needs prolonged load and
  cross-machine validation.
- Congestion-window, incremental-capacity, and scheduling-overhead measurements
  are optional scheduler inputs with no default platform producer; they remain
  unknown rather than inferred from idle throughput.
- Physical draining of replaced or disabled subscriptions runs asynchronously,
  so updating a source with an in-use node may wait for that node before
  promoting the new adapter. SSE recovery snapshots are assembled from bounded
  resource queries rather than one atomic cross-resource transaction.
- Production monitoring rollout and probe/autoscaler calibration remain
  validation work. Local Docker regression constants live in
  [monitoring/probe-autoscaler-baseline.md](../monitoring/probe-autoscaler-baseline.md).
- Quantumult X provider validation falls outside the accepted matrix;
  retained anonymized provenance examples are still incomplete across every
  document family.
- Live Cloudflare deployment, automated sync cutover, and native sync validation
  remain incomplete under `add-config-sync`.
- Native ARM64 execution of the v0.3.5 Linux/Windows release binaries,
  Windows fresh-installer TUN elevation for standard users, and phone TalkBack
  behavior remain unverified.
- Hysteria2 Brutal controller switches without a subsequent application write
  and live QUIC path migration/reset have not been independently verified.
- Native Cargo 1.100 reports `netsock` unused on Linux because only non-Linux
  process metadata providers consume it.

## Deferred work

- Protocols and options outside the registered native set (including SSR,
  SOCKS4/4a outbound, Meek, TUIC 0-RTT, Trojan-Go original/TCP + SS encryption,
  and unimplemented TLS/QUIC fingerprints) remain unavailable with typed node
  diagnostics pending protocol-specific interoperability fixtures.
- Third-party policy groups, rules, scripts, and sing-box `detour`/route graphs
  are intentionally excluded from PathChord policy import.

## Validation evidence

All evidence below keeps local tests, loopback fixtures, QEMU/emulator runs,
native hosts, physical devices, and deployed checks strictly distinct.

### Rust workspace and CLI

- **Recent workspace runs (Linux):**
  - `simplify-desktop-mcp-auth` / Desktop MCP gates: 1,499 passed, 126 ignored
    (22 desktop passed, 10 ignored; 35 Chromium mock-bridge cases).
  - `b777131` (2026-12-15, Android): 1,434 passed, 115 ignored.
  - `session-suspend/1`: 1,416 passed, 115 ignored.
  - `2026-12-14` dependency refresh (rustls 0.23.49): 1,384 default passed,
    115 ignored passed separately; `cargo audit` and `cargo deny` passed; all
    3 Go fixtures passed `go vet` and `govulncheck`.
  - `improve-cli-usability` ([CI `48959264454`](https://github.com/PathChord/PathChord/actions/runs/48959264454)):
    1,356 passed, 115 ignored.
- **TLS v2 corpus & release matrix:**
  - [TLS v2 transcript corpus](../crates/pathchord-path/tests/fixtures/tls-v2/README.md)
    reproduced captured bootstrap and resumed-join bytes on 2026-12-10.
  - [Release matrix `47726104487`](https://github.com/PathChord/PathChord/actions/runs/47726104487)
    (2026-12-07) built all three role binaries on 8 targets and ran TLS v2
    mutual auth and resumption on native Windows x86_64 and both macOS arches.
- **Reliability & scale (Linux loopback):**
  - 300.24 s explicit-listener soak (12 cycles, 8 injected failure classes):
    3,122 Path and 5,877 provider 8,192-byte echoes; peak RSS 17.1/50.1/52.0
    MiB ([reliability report](changes/archive/2026-11-23-validate-provider-and-runtime-reliability/research/2026-11-17-runtime-reliability.md)).
  - 128-Path Session test (7 s idle heartbeats, TCP/UDP round trips) and 1,024-node
    batched subscription publication (0.443 s median vs 2.433 s baseline).
  - 4,096-node control store isolation: 2 SQLite rows changed per observation
    flush, 5 per node patch.
  - 360 HTTP CONNECT echoes with 1,024 nodes: P99 dropped from 190.87 ms to
    23.51 ms.
  - 16,500 sequential loopback CONNECT flows completed without terminating
    Ingress.

### Native QEMU platforms

- **Linux privileged kernel matrix (2026-11-17, Alpine 3.24.4, Linux
  `6.18.63-0-virt`, bpftool 7.8.0, nftables 1.1.6):** 21/21 result groups
  passed (TPROXY, REDIRECT, real TUN, eBPF, journal rollback, foreign-mark
  preservation, TPROXY fallback). Manifest:
  [2026-11-17-linux-kernel-validation.json](changes/archive/2026-11-18-validate-native-platforms/research/2026-11-17-linux-kernel-validation.json).
- **Managed Linux gateway routing (x86_64 TCG, Linux `7.3.9-zen1-1-zen`,
  bpftool 7.8.0):** [scripts/test-qemu-kernel-routing.sh](../scripts/test-qemu-kernel-routing.sh)
  passed dual-stack interception, Direct selection, DNS, DNAT, fragmentation,
  foreign marks, TCP pinning, UDP expiry, GeoIP replacement, and recovery.
  Fixed-order 8 MiB veth comparisons (median Mbit/s / busy ticks): Userspace
  Direct `201.21 / 47` (3 listener opens), Managed nftables `221.13 / 34` (0),
  Managed TC+nftables `212.94 / 35` (0).
- **Windows 11 Pro 26H2 QEMU (2026-11-18):** 52 staged executable groups
  passed (1,075 passed, 0 failed, 117 ignored). WinINet registry ownership,
  Named Pipe ACLs, and watcher checks passed. Report:
  [2026-11-18-windows-fix-validation.md](changes/archive/2026-11-18-validate-native-platforms/research/2026-11-18-windows-fix-validation.md);
  historical first failed run:
  [2026-11-17-windows-qemu-validation.md](changes/archive/2026-11-18-validate-native-platforms/research/2026-11-17-windows-qemu-validation.md).
- **FreeBSD 15.1-RELEASE amd64 QEMU (2026-11-17):** 51 native executables
  passed 1,083 tests (0 failed, 118 ignored) as non-login `pathchord`, plus
  live Egress `0600` files, SIGTERM exit, and socket cleanup. Manifest:
  [2026-11-17-freebsd-native-validation.json](changes/archive/2026-11-18-validate-native-platforms/research/2026-11-17-freebsd-native-validation.json).
- **Cross-machine QEMU Transit (2026-11-17, Alpine 3.24.4):** 20 positive
  cases (VLESS REALITY Vision, Hysteria2, TUIC, AnyTLS, VMess; IPv4/IPv6;
  10 ms `netem` delay) and 2 negative cases passed against `sing-box` 1.14.4.
  Manifest:
  [2026-11-17-cross-kernel-protocol-validation.json](changes/archive/2026-11-23-validate-provider-and-runtime-reliability/research/2026-11-17-cross-kernel-protocol-validation.json).

### Transit interoperability and deployed transfers

- **Reference peers (Linux loopback):**
  - `sing-box` 1.14.7 + independent Gecko relay: 70/70 tests passed (2026-12-12
    and 2026-12-14 refreshes); nested TLS REALITY/Vision passed 16 consecutive
    runs.
  - `mihomo` 1.19.34, `Xray` 26.11.9, `V2Fly` 5.53.0, `Trojan-Go` 0.10.6,
    `v2ray-plugin` 1.3.2, and `simple-obfs` 0.0.5 passed their recorded external
    suites (2026-11-17 to 2026-12-11); external CI targets `sing-box` only.
  - Historical provider probe & acceptance matrix:
    [2026-11-17-acceptance-matrix.md](changes/archive/2026-11-23-validate-provider-and-runtime-reliability/research/2026-11-17-acceptance-matrix.md).
- **Deployed transfers (Linux Ingress → Alpine Egress, 1,920,045,114-byte
  object):**
  - Bounded Stream recovery (10 Paths): 4/4 final downloads matched SHA-256
    without resets (mean throughput 17.10 → 19.06 MB/s, mean Egress
    retransmissions 35,619.5 → 135.5).
  - Dual-subscription diversity + REALITY pacing (3 Paths baseline): Japan
    averaged 11.02 MB/s and Canada 11.69 MB/s in the final run with zero TLS
    errors, resets, or client retries.

### Monitoring and documentation checks

- Disposable Prometheus 3.17.0 and Grafana 13.4.0 stack passed `scripts/monitoring-smoke.sh`
  (authenticated `/metrics` scrape, `PathChordMetricsMissing` alert, provisioned
  datasource and dashboard). Earlier volume upgrade tests preserved Prometheus
  2.55.1/3.13.5 samples and Grafana 11.3.0 folders.
- Documentation checks cover `check-doc-contracts.py` (with strict bilingual
  requirement/scenario ordering), `check-doc-examples.py` (shipped examples,
  role templates, and marked Markdown fences), `openspec validate --all --strict`,
  and local link/anchor/language-parity audits.

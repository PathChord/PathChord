# PathChord implementation status

Status snapshot: 2026-12-30 (UTC).

This document records the current implementation and validation state. Final
architecture remains under `docs/design/`; behavioral contracts live under
`openspec/specs/`. User configuration and operation guides live under
`docs/guides/`. Pending actions are tracked in the [active changes](changes/);
this snapshot records evidence rather than a second implementation plan.

## Implementation and validation index

Start with the [runtime and platform overview](#runtime-and-platform-overview)
and [implemented capabilities](#implemented). Check [shared implementation gaps](#shared-implementation-gaps)
and [deferred work](#deferred-work) for limits on those capabilities.

| Area | Implementation and evidence |
| --- | --- |
| Sync | [Protocol and local server](#configuration-sync) |
| Desktop | [Client features and TUN tests](#client-feature-alignment) · [Profile editing](#desktop-profile-editing) · [Desktop MCP](#desktop-mcp) · [Cross-platform client experience](#cross-platform-client-experience) |
| Android | [Ingress client](#android-ingress-client) · [Builds and emulators](#android-builds-and-emulators) · [Physical devices](#physical-android-phone-and-tablet-evidence) · [Deployed network modes](#android-network-modes-and-deployed-evidence) |
| Service setup | [Role configuration and endpoints](#role-configuration-and-endpoints) · [Egress device enrollment](#egress-device-enrollment) · [Remote enrollment checks](#remote-enrollment-checks) |
| Routing | [Ingress routing editors](#ingress-routing-editors) · [Ordinary Proxy rule overrides](#runtime-ordinary-proxy-rule-overrides) · [Managed Linux gateway routing](#managed-linux-gateway-routing) |
| Transport | [TLS Paths and reliable delivery](#tls-only-paths-and-reliable-session-delivery) · [Stream lifetime and subscription publication](#stream-lifetime-and-subscription-publication) · [Transit interoperability](#transit-interoperability) |
| Session suspension | [Recovery limits](#bounded-session-suspension) · [Controlled validation](#controlled-validation) · [Deployed validation](#deployed-validation) |
| Distribution | [Docker](#docker-distribution) · [Container upgrades and releases](#container-upgrade-and-release-evidence) · [Alpine packages](#alpine-package-verification) |
| Runtime | [Contract follow-up](#runtime-contract-follow-up) · [Conformance repairs](#capability-conformance-repairs) · [State publication and role isolation](#runtime-state-publication-and-role-isolation) · [Data-flow fixes](#runtime-data-flow-fixes) |
| Validation | [Platforms and explicit listeners](#platform-and-explicit-listener-validation) · [Validation evidence](#validation-evidence) |

## Configuration sync

The [active change](changes/add-config-sync/) has a standalone
[TypeScript service](../sync/) and a
[Rust protocol crate](../crates/pathchord-sync-protocol/). The service builds
a Node.js loopback upstream, a Worker bundle and three ordered SQL migrations.
The shared handlers cover explicit Namespace creation, scoped credentials and
invitations, proposals and reviews, conditional publication, receipts,
manifests, change pages, scoped history, comparisons and exports. Both hosts
serve separate permanent revocations, Checkpoints and Genesis or repair
evidence. Signed repair binds the observed storage tip and earlier parent.
Minimum authority evidence includes key rotation and withdrawal. Full Admin
repair of damaged Genesis storage requires the original publication identity
and retains the damaged copy. Service acceptance makes no assertion about
signer trust.

The Rust verifier checks independent Commit and Checkpoint approvals, local
signing authority, scoped proofs and minimum evidence after rotation. SQLite
holds per-binding trust floors and signer impact records. Recovery tests cover
concurrent writers, incomplete histories, unsigned review, Epoch changes and
independent device confirmation. The disaster recovery planner uses locally
verified inputs. Its decisions have no server cutover endpoint yet.

Local OpenSSH checks covered Ed25519, RSA size limits, ECDSA P-256/384/521,
encrypted keys and acceptance or refusal by an isolated SSH Agent. The
[scheduled advisory workflow](../.github/workflows/sync-advisories.yml)
checks Cargo, npm and Ubuntu signing-host updates. Its schedule and package
reporting have local fixture coverage only.

The [sync client library](../crates/pathchord-sync-client/) implements
per-source scheduling and route checks, portable field projection, credential
consent, compatible group selection and SQLite ownership decisions. Local
HTTP CONNECT and SOCKS5 refusal tests checked that the transport never fell
back to a direct connection. System proxy and active routing inputs come from
host adapters. Tests used local credential fixtures.

Directory and managed workspace tests use the existing role graph validators,
an independent catalog and the configuration source lock for directory writes.
Local checks exercised a shared DNS declaration, concurrent edits, interrupted
publication, restart-only acknowledgement and combined discovery limits.
The client records reviewed YAML digests and pending submissions in SQLite.
Local tests covered unlink holds on whole Commits, cancellation, restart,
receipt-only resolution, localization and edits without adoption. A simulated
three-target delivery exercised the library's nonzero partial exit status
and independent retry decisions. A host callback supplies transport results,
graph inputs and credential storage. The role-local [sync controls](changes/add-config-sync/design/local-control-v1.md)
now use the same request envelope as the CLI. The daemons expose manual
operations through their dispatchers. The CLI accepts protected invitation
files, public deep-link locators with separate secrets and interactive QR
output. Signing happens on the CLI host. Source settings and bearer Tokens
belong in the role's private data directory. Back up this directory securely.

The control path has partial coverage. Pull stages unreviewed changes.
The host has no private credential adapter for automatic application.
A detach request fails closed if the role cannot establish that its source
grants have been removed. Migration pauses uploads for independent review
and reconciliation. The recovery library stages private SQLite copies with
independent seals and verifies archived records through caller-supplied
history checks. It has no automated cross-host activation path.

Local checks exercised `sync status` over both role sockets, CLI invitation
redaction and terminal QR decoding, stale file and actor previews, dual
Genesis permissions and signed initialization against an in-process service
fixture. Recovery tests used temporary SQLite stores and simulated archive
transfer. The role Web console ran in Chromium against a fixture. These checks
do not demonstrate a complete deployed synchronization cycle.

[Peer review](../crates/pathchord-peer-trust/) binds the source, target,
role, identity, action and TLS fingerprint. The sync client checks detached
approvals against the locally verified Checkpoint and revocation directory.
Local tests covered independent opt-in, signed replacement, tampering and
manual enrollment. Path credentials supply a dedicated ML-DSA-65 proof
for normal rotation. The SSH management keys remain separate.

Egress persists source grants, legacy Local enrollment and permanent denials
in its authorization store. Ingress uses a private Egress trust database and
checks actual Path TLS fingerprints. Ingress service startup distinguishes
generated declarations under `synced/` from user configuration. SQLite tests
exercised both keys across restart, forced disable, grant expiry, withdrawal
and deletion. A two-role loopback test verified that one surviving source
keeps a Session alive and final withdrawal prevents reconnection. The
test supplied reviewed entries directly to each role. The CLI exposes
source removal and individual fingerprint revocation for Egress enrollment.
Authenticated role Web views include redacted sync inspection. Private key
and Agent access stay outside the Web gateway. Automatic directory polling
and dedicated desktop and Android synchronization interfaces are absent.
Embedded profiles still use explicit local import.

The shared console manages quotas, retention, pins, scoped delegation,
invitation files and QR codes, revocation previews, unsigned restore drafts
and complete backup downloads. Local Chromium tests exercised the Hono app
with SQLite, including mandatory versus optional cascades, restricted lineage,
stale confirmation and session loss. Offline configuration and grants in the
browser check are fixtures. No live role was connected.

Rust and TypeScript share canonical JSON, publication and selective proof
vectors. Local checks exercised the Rust queue and authority models, OpenSSH
verification of separate signed statements, the role field inventory and its
schema drift checks. SQLite and local Miniflare D1 tests covered restarts,
competing writers, rollback, scoped reads and invitation redemption.
They also covered the schema upgrade, interrupted pruning, quota exhaustion,
emergency reserve rollback, concurrent signed repair and chunk validation. A Chromium
loopback check exercised creation, disconnect and reconnection at 390 px.
A 1 MiB publication and rejection of an extra byte were checked on both local
adapters. The request cap leaves room below the documented
[D1 row limit](https://developers.cloudflare.com/d1/platform/limits/).

This is partial implementation evidence. The [OpenAPI draft](../sync/openapi.yaml)
includes operations beyond the mounted routes, including archive import,
Epoch recovery and Namespace reset. Retention conservatively keeps signed
publications intact. Quotas track logical data and cannot reserve physical disk.
Scoped reads scan retained history and archive generation scans the complete
Namespace. Large-store deployment limits have not been measured. Local policy tests use verified signer identities as inputs.
The role daemons and product clients have no automatic synchronization or
signing integration yet. No live Cloudflare deployment, Docker release,
hardware or external password manager evidence is claimed.

## Desktop MCP

The desktop can generate an IP-bound self-signed certificate before listening
or on first remote start. Tests covered reuse, failure on an incomplete pair
and isolation of the public leaf from a combined PEM. Chromium exercised
the simulated certificate controls at widths of 390 and 831 pixels.

The desktop exposes an opt-in stdio bridge and a separately enabled HTTPS
Streamable HTTP resource. A desktop loopback listener accepts keyless
status requests from loopback peers. Other desktop requests use scoped
pre-shared keys kept until rotation, revocation or listener shutdown.
The independent service requires time-limited keys even on loopback.
The registry omits profile management. Per-client scopes,
approval, snapshot references, private replay receipts and journaled
120-second confirmed commits cover desktop-owned management. A dedicated
service host has a separate private directory. Route explanations simulate
the static policy. Elevated capture
and operations needing interactive review in a headless service are denied.

- Rust workspace gates passed with 1,499 tests passed and 126 ignored.
  The Linux desktop suite passed 22 tests with 10 ignored. A loopback
  HTTPS test exercised keyless status, denied writes, key rotation and
  revocation. Separate checks covered service grants and address policy.
  Chromium exercised 35 cases with a simulated Tauri bridge, including
  permission editing and pre-shared key management.
- Linux x86-64 QEMU/KVM ran eight native Rust desktop and sidecar tests
  as an unprivileged user. An isolated agent network namespace accessed
  the service over a virtual Ethernet pair. Anonymous POST returned 401.
  The agent created a profile, confirmed service startup and tested revocation.
  The guest ran the service executable directly, outside systemd.
- Windows x64 QEMU/KVM build 26100.1742 ran the same eight cases, including
  Named Pipe access and the HTTPS SDK client. The Windows service manager
  ran PathChordMcp as LocalService. After a client stopped owned Ingress,
  disconnected and revoked its token, another client observed a ready
  Ingress after the 120-second deadline. An independent service remained
  reachable across the desktop test process lifetime.
- Prior SDK tests used TypeScript MCP SDK 1.32.3. The earlier guest runs
  predate the desktop authentication change. The recovery task runs in
  the management host. Host termination requires restart for journal replay.

## Client feature alignment

Desktop now displays TCP and UDP payload samples, active route identifiers and
EgressRule and ProxyRule decisions. Local control supports generation-checked
probe and preference actions. Chromium covered filtering, ordering, disabled
copies, process and Geo selectors and interface controls. Linux process tests
covered preference changes and disabled rule persistence. A loopback test
exercised two source addresses and simulated link loss. A disposable Linux QEMU guest verified dual-stack split routes, collision
rollback and adapter cleanup. A TCP and UDP echo test traversed the actual
TUN with a primary veth link, a second veth link after the first went down,
and the restored primary. All three nftables tests passed on rerun after one
intermittent reload counter mismatch.
A restricted Debian 13 QEMU guest authenticated a transient systemd unit
through interactive polkit. Ingress ran as UID 1000 with NoNewPrivileges and
ambient mask 0x3000, installed four split routes and removed them on stdin
closure (exit 0). Two virtio NICs passed UDP source binding and simulated
loss and recovery in cold, hot and aggregate modes. Host physical NICs were
excluded from testing.

Windows 11 Enterprise LTSC x64 build 26100 in QEMU ran the debug Ingress
from a non-elevated desktop in the Administrators group. The restricted NIC
needed a temporary ActiveStore default route via 10.0.2.2. UAC cancellation,
adapter-only startup, four owned split routes, normal shutdown and default
route retention passed. A UDP DNS query to 192.0.2.53 returned the expected
203.0.113.77 from a guest-local stub on 10.0.2.15:15353 through the Wintun
pipe bridge. Unrelated background DNS queries failed in isolation. Separate
management-session tests verified cleanup after forced termination and
preservation of a conflicting 128.0.0.0/1 route. This exercised staged binaries,
without testing a new installer or a standard-user credential prompt.

The Android 14 x86_64 emulator ran the editor mode switch and review, encrypted
copy, route preservation and VPN smoke tests. The debug APK contains both
arm64-v8a and x86_64. The editor uses a separate encrypted copy for recovery.

## Desktop profile editing

The desktop resource editors and Web rule editor support public Unicode display
names on stable IDs. Desktop references resolve by kind, namespace and ID.
Chromium tests covered Egress aliases, listener and traffic policy references,
manual node renames and rule copies. Web store tests checked private metadata
preservation and rejection of unapproved annotations.

The desktop Egress page now copies public device fields, shows Web and CLI
authorization instructions, and reports fresh Session and Path evidence without
inferring authorization from missing data. A loopback Egress test completed
CLI enrollment, authorization inspection and connection-card export.

The desktop subscription form separates Unicode display names from resource IDs
and masks new URLs. Chromium covered duplicate names, URL validation and renames.
An isolated Linux desktop bridge reopened a renamed subscription, refreshed a
local fixture and retained the node association and cache path. Windows x64
passed a cross-target check without native WebView validation.

Routes opens visually. Subscriptions lists live nodes by source and reports
cache timestamps. The [stopped subscription change](changes/show-stopped-subscription-nodes/proposal.md)
adds one-shot refresh and verified cached lists in Subscriptions and Nodes.
An isolated Linux desktop test fetched a local Clash fixture while stopped,
reopened the private snapshot, rejected an in-flight configuration change,
retained the previous result after download failure and started Ingress with
the cached SOCKS5 node. Chromium covered namespaced lists, expired cache
indicators, retry and editing a redacted subscription URL.

The desktop uses one private graph per directory. The Configuration page shows
the active root and saved resource counts. Switching roots replaces the device
identity and restarts owned Ingress if running. Linux sidecar tests covered
separate identities, preserving subscriptions on enrollment, stale reviews,
restart, port-conflict recovery and switching while stopped. Chromium tested the
directory dialog with a simulated bridge. Standalone Web card additions require
`spec.web.editResources`, bearer access and an identity. Store tests cover
revision and capability checks. A loopback Ingress exposed its public request
and saved a card with rule writes disabled. An isolated Linux X11 desktop
switched a running Ingress to a new directory, reopened it after relaunch,
returned to the original identity and rejected a stale destination review.
A loopback Egress approved a QR invitation over HTTPS and the desktop Rust
bridge established a Session. The Windows x64 desktop passed a cross-target
Cargo check. No native Windows directory switch was exercised.

The desktop edits the current graph through linked resource forms and
multi-document YAML. It hides managed service paths, existing subscription URLs,
annotations and sensitive transit options. Formatting discards comments. Syntax
errors include locations when the parser provides them. Some graph errors give
only a validation failure. Independent service attachments remain read-only.

Chromium tests exercised both languages and the review flow with a simulated
bridge. A separate unprivileged Linux process test used real sidecars, forced a
bind conflict, verified recovery and then applied the same change successfully.
These checks do not establish native Windows WebView behavior.

## Managed Linux gateway routing

Ingress accepts opt-in `kernelRouting` on Linux TPROXY listeners. The
[example](../examples/ingress-kernel-routing.yaml) uses ordinary nftables.
The optional embedded TC classifier checks source prefixes and protocol.
Both backends evaluate ordered Direct candidates in nftables after defragmentation
and DNAT. Inverse GeoIP sets, exhausted compilation budgets and ambiguous
predicates conservatively retain userspace handling. The listener list reports
packet counters for the current table. A rejected control transaction restores
the prior policy. If final activation fails after durable commit, new flows
remain on the interception path and Ingress logs the failure.

The [QEMU test](../scripts/test-qemu-kernel-routing.sh) used x86_64 TCG,
Linux 7.3.9-zen1-1-zen, a veth client and real nftables traces. Separate runs
without BPF tools and with bpftool 7.8.0 exercised dual-stack interception,
Direct selection, DNS handling, local and protected destinations, DNAT,
fragmentation, foreign marks, mixed listener coexistence, TCP pinning, UDP
expiry, GeoIP replacement, rejected and repeated updates, journal recovery
after simulated process loss and preservation of externally modified tables.
The same two-vCPU QEMU TCG guest ran the debug platform runtime with
tracing disabled for a separate IPv4 TCP comparison. Each mode sent three
8 MiB transfers through veth interfaces between client and sink namespaces.
The sink verified every byte before acknowledging each transfer. Userspace
Direct evaluated the compiled fallback policy and opened a real TCP socket
through the test dialer. Both managed modes used the same Direct fallback.

| Mode | Median Mbit/s | Median guest busy ticks per transfer | Listener opens across three transfers |
|---|---:|---:|---:|
| Userspace Direct | 201.21 | 47 | 3 |
| Managed nftables | 221.13 | 34 | 0 |
| Managed TC and nftables | 212.94 | 35 | 0 |

Elapsed time includes launching the client, connection setup and verification.
Busy ticks sum user, nice, system, IRQ, softirq and steal time from the guest's
aggregate `/proc/stat` CPU line. They include the sink and client. Both managed
modes reported zero intercepted packets. This isolated VM comparison satisfies
gateway acceptance. Three fixed-order trials under software emulation cannot
establish a performance ranking for KVM, PVE or a deployed LAN.

## Cross-platform client experience

The desktop editor separates resource preparation and routing in one draft.
A browser fixture creates two Egress resources and a subscription, selects an
Egress by name and checks the draft across both steps and the YAML view.

Desktop profile and routing editors support manual GeoSite and GeoIP downloads.
A local native test fetched and decoded both V2Fly GitHub release assets.
Separate HTTP checks found identical SHA-256 digests per database across
GitHub Releases, GitHub Raw and four jsDelivr endpoints (default, Fastly,
Gcore and Cloudflare testing). Browser fixtures cover source changes, retry
and local draft paths. These checks do not establish future mirror availability.

Native Windows and Linux release jobs now include the desktop client in
Ingress. Portable assembly combines both daemons and a single CLI per OS
and architecture. Synthetic release inputs covered eight target layouts
and mismatched CLI rejection. The new release workflow has not run on GitHub.

A Windows 11 Enterprise Evaluation x64 QEMU guest reproduced the v0.3.4
access error after installing the separate machine component. A local
unified test installer used a cross-compiled debug client and v0.3.4
companion binaries. A standard user started a private loopback listener.
An unelevated administrator installed the client without machine state.
Explicit service selection prompted for UAC, registered a manual service as
`NT SERVICE\PathChordIngressd` and left the desktop accessible while stopped.
A repeated opt-in install returned zero. A separate portable smoke test used
older local debug role binaries and CLI and opened the GUI from a path
containing spaces. These are packaging checks, not release binary qualification.

DEB, RPM, Arch and Alpine fixture builds used placeholder role binaries to check
inventory and optional GUI dependencies. The Alpine APK passed verification
with a disposable test key. The [v0.3.5 release build](https://github.com/PathChord/PathChord/actions/runs/50498829800)
passed both Alpine jobs and the ARM64 Windows, DEB and RPM jobs. All 27
checksums matched. Each of eight portable archives contained both daemons
and the CLI. Inspection confirmed x86_64 Alpine and ARM64 Linux and Windows
role payloads with the desktop executable in Ingress. Native ARM64 execution
remains unverified.

The v0.3.3
release jobs exposed an obsolete sidecar copy on clean Windows and Linux
runners. After removing it, a clean Linux debug build produced all three
bundle formats and both staged executables matched their inputs byte for byte.
A Linux x86_64 debug Debian bundle was extracted and exercised in an
isolated X11 session with a private home, network and runtime directory.
The packaged application created and started a direct profile, displayed a
loopback listener, copied its address and removed the owned socket on quit.
A separate native run exercised Simplified Chinese and dark mode. A real
independent system endpoint prevented a competing launch. Tests covered
permission denial, redacted projections, profile validation, read-only
attachment, identity requests, rule conflicts and shutdown. The browser
fixture used a mock desktop bridge.

The following checks used local PathChord 0.2.0 debug builds based on
`2719932` with working-tree changes. They do not establish interoperability
with a deployed server.

- **Windows guest.** A fresh Windows Server 2025 Datacenter Evaluation
  x64 VM (10.0.26100, WebView2 122.0.2365.106) ran the desktop executable,
  CLI and Ingress built for MSVC without installing the VC++ redistributable.
  With an Egress profile the 1 MiB main thread stack overflowed. An isolated
  change to 8 MiB established a Session. The rebuilt Ingress with that
  reserve then started from the desktop. The local Egress confirmed three
  Paths and one Session for the enrolled desktop ID, then zero after stop.
  Keyboard navigation, English and Simplified Chinese, light and dark
  themes, a 1.5 WebView scale factor and Windows Magnifier were exercised.
  Narrator 10.0.26100.1 tracked focus from Copy address to Check settings
  and highlighted the language selector in Simplified Chinese.
  This verifies the focus indicator only. Spoken words were not recorded.
- **Linux guest.** An Arch Linux x86_64 VM (7.3.9-zen1-1-zen) exercised
  keyboard navigation, English, Simplified Chinese, dark mode, a 720 × 500
  window and GTK scaling at 2×. In a minimal guest without system CA
  certificates, constructing an unused HTTP subscription client prevented
  Ingress startup. Lazy initialization allowed the listener to start and
  stop with and without a CA bundle. An isolated empty-store test verified
  that HTTP client initialization still fails without usable roots.
- **Linux host.** An isolated Arch Linux X11 session used WebKitGTK 2.54.5,
  GTK 3.24.52 and Orca 51.2. Orca reported navigation and enrollment button
  names over AT-SPI. Speech Dispatcher 0.12.1 and eSpeak NG 1.52.0 produced
  audio for navigation into a file sink. This was a keyboard and synthesis
  check, not a human listening assessment. An initial test stopped the accessibility bus too early. A repeat run
  captured all six navigation labels and the reader shutdown announcement.

Another isolated X11 session launched the packaged desktop entry with a KDE
StatusNotifier watcher and LXQt Panel. The app registered its menu, hid on
window close while keeping the listener socket, reopened on the menu's
D-Bus event and removed the socket after confirmed Quit. This verified the
menu protocol without a physical icon click. In a separate session without a
tray watcher the close request kept the confirmation dialog visible.

A Linux desktop test decoded a real CLI invitation from a PNG derived from
its ASCII terminal output. The native bridge used a certificate-verified
loopback HTTPS endpoint and the Egress administrator independently checked
the pending device. The bridge queried the receipt before and after approval
and saved the profile only after explicit confirmation. In a separate X11
run the native desktop window accepted a pasted invitation, submitted it,
queried approval and saved the verified pin without the invitation token.
The extended Linux loopback test started the approved profile, observed a
Session and a ready Path, then stopped the owned process. Eleven Chromium
tests with a mock bridge cover review, proxy controls, startup error
retention, explicit image paste, oversize and ambiguous images, JSON
copy, denied camera access and cancellation during native decoding.

The desktop client prioritizes JSON and keeps QR actions in a disclosure.
The native decoder handles selected PNG and JPEG files, pasted images
and optional video frames without the WebView BarcodeDetector API. On
Linux, Ctrl+V from an isolated X11 clipboard and a JPEG selected through
the native picker both reached fingerprint review with saving disabled.
A separate test build supplied a synthetic canvas MediaStream to WebKitGTK.
With the GStreamer good plugins available, a frame carrying a remote
terminal code reached the same native review. This checks the video
and decoder path, not physical capture or device permissions.

A fresh offline Windows Server 2025 x64 guest ran the MSVC debug desktop
with WebView2. Ctrl+V accepted a public terminal QR image and the native
file picker decoded a JPEG. A separate WebView2 file-backed media stream
reached the same review. Linux and Windows displayed the IPv6 endpoint
with square brackets after a formatting fix. The review required manual
confirmation. No hardware camera, camera driver or remote approval was
required for the screenshot and file checks. Eight desktop Rust tests,
two isolated integration tests and the real loopback invitation test passed.

The Console discovers gateway capabilities and updates panels separately.
Chromium fixtures covered partial failures, stale observations, event-stream
EOF, principal changes, grant loss, drafts, narrow layouts, keyboard controls
and themes. Local Ingress and Egress binaries served embedded assets during
a second browser run covering role-specific queries and authorization cleanup.
Some technical labels and service diagnostics retain English text.

The locked Rust workspace passed formatting, Clippy with warnings denied,
binary builds and all-target tests (115 ignored). Independent role builds
were checked separately. Local proxy owner
fixtures passed. A disposable FreeBSD 15.1 guest ran both roles as a service account with
explicit writable state paths. It exercised local status, JSON and YAML,
listener readiness without an Egress Session, SQLite permissions and SIGTERM
cleanup. The Windows GNU target compiled the Ingress and control tests.

A disposable Windows 11 Pro build 26300 guest verified system proxy ownership.
A logged-in user enabled the proxy and verified effective settings. Disable
and shutdown restored previous registry values including their types and
absence. Forced process termination preserved the recovery journal. Restart
restored it before new commands. A foreign journal, a caller from session
zero and a LocalSystem service could not overwrite the interactive user's
settings. The service still exposed manual listener addresses. Directory
validation accepted existing sibling state paths with verbatim drive roots.
Windows proxy writes allow the full dispatch and response deadlines. Other
local operations retain the five-second client timeout.

The same isolated Windows desktop ran an unsigned x64 debug NSIS bundle
under a non-administrator account with WebView2 already installed. A mixed
NSIS toolchain reported success without installing the application. Rebuilding
with a matched NSIS 3.11 compiler and stubs resolved this. The installed
desktop, CLI, Ingress and WebView2 loader hashes all matched the installer.
The Chinese WebView2 interface added and removed the login registration,
hid in the tray, reopened the same instance and started, stopped and restarted
its own child. Confirmed quit released that child. Attaching to an independent
Ingress stayed read-only and quitting left the service running. The silent
uninstaller removed all four installed files.

### Android builds and emulators

The Android library uses the embedded Ingress build. CI resolves the normal
dependency tree separately for each Android ABI and checks that the Egress
runtime, Web Gateway, file watcher and interface enumerator are absent.
The embedded tests run separately from the default workspace build to
prevent Cargo feature unification with standalone services.

A local comparison against `2a8d357` with NDK 30.0.16248370 and API 28
removed 16 packages from the normal dependency graph of each ABI. The
stripped debug JNI library shrank from 48,765,984 to 45,097,104 bytes on
ARM64 and from 55,351,720 to 51,293,080 bytes on x86_64. Both libraries
passed APK inspection. All 19 JVM tests and 29 Android 14 x86_64 emulator
tests passed. Lint reported one existing target SDK warning. This run did
not exercise a physical device.

An earlier run on the Android 14 API 34 x86_64 Google APIs image on Emulator 37.3.10 passed
all 27 smoke tests. The disposable runner grants notification permission
on API 33 and later before testing keyboard focus. It still tests VPN
consent denial and approval separately. Debug and instrumentation builds,
19 JVM tests, both native ABI checks and lint passed with nine version
warnings. The CI image uses API 34. The minimum supported API remains 28.
The API 28 camera crashed Emulator 37.3.10 at capture. Emulator 35.2.10
returned a test pattern and allowed QR file recovery. This was an emulator
comparison, not a physical camera failure.

An isolated Android 9 API 28
x86_64 emulator completed the smoke script, including profile storage,
activation consent, draft recreation, network and VPN checks. Additional
1600 × 1000 emulator runs covered landscape navigation and rule draft
recreation with the system font scale set to 1.6. A separate run imported
a second profile during capture, reviewed a scope change from Settings and
cancelled the restart. The first profile stayed active. Fixture-based
route evidence is separate from on-device traffic. The application shows
aggregate Egress availability and leaves unresolved flow decisions unknown.

### Physical Android phone and tablet evidence

The [Pixel 7 runs](#pixel-7-physical-device-verification) below cover a
physical phone and Wi-Fi to LTE handoff on earlier builds. The tablet
checks below cover TalkBack and Wi-Fi loss. Neither device was retested
with the current working tree. Phone TalkBack behavior is unverified.

On 2026-12-17 a Lenovo TB-X606F running Android 10 (API 29, arm64-v8a,
1200 × 1920, 240 dpi, Simplified Chinese) exercised the debug APK from
`8afba26`. All eight ClientUiTest cases and all eight ProfileStoreTest
cases passed, including profile switching with cancelled activation,
stale consent, rule draft recreation and guided pairing. VPN denial,
lifecycle and missing-package rollback checks passed. Portrait used a
single pane, landscape used two panes and landscape at 1.6 font scale
returned to one pane.

A separate handoff run restricted capture to the shell and a disposable
fixture. Across Wi-Fi loss and recovery the same VPN service stayed active
and the native runtime remained running. The network flag was false for
approximately seven seconds. Removing the selected fixture stopped capture
as expected. This covers Wi-Fi interruption on one tablet. It does not
establish cellular failover or uninterrupted remote traffic.

On the original build, TalkBack and keyboard focus returned to Overview
after opening App scope, after VPN transitions and after a failed start.
The missing-package repair action then required six Tab presses.

The revised debug build was tested on the same tablet with TalkBack 17.2
and touch exploration enabled. A temporary instrumentation observer kept
accessibility services running and inspected only PathChord focus and
announcement events. Keyboard and accessibility focus remained together on
the VPN action after start, stop, portrait to landscape rotation and font
scale changes between 1.0 and 1.6. Two consecutive attempts with a removed
package each emitted one localized announcement containing the reason and
the actual inactive VPN state. Both focused the repair action immediately.
Enter moved focus to the selected application scope. The old failure was
not announced again during navigation or subsequent polling.

The new ClientUiTest exercises the VPN control, Activity recreation,
failure recovery and single delivery. Android 10 uses an explicit
announcement for the error. The Android 16 and later live region path
has no device evidence here. TTS playback was observed. Spoken wording,
physical touch gestures and phone layouts were not verified.

## Egress device enrollment

The CLI exports public device requests and Egress connection cards to files
or printable QR symbols. Linux pseudo-terminal tests and independent QR
decoding covered normal and inverted ASCII and Unicode output. Loopback
processes exercised both exchange orders, enrollment, replacement TLS
connections, cancellation, promotion with and without fresh activity, and
revocation. The local Egress suite covered competing submissions, approval,
expiration, audit rollback and restart.

A pre-change daemon and the new daemon alternately reopened an isolated
authorization database. Both retained the disabled and revoked records and
their fingerprints across upgrade and rollback.

A local Egress and a certificate-verified HTTPS reverse proxy exercised an
ASCII invitation from a real terminal session. An independent decoder read
the symbol. A test client submitted a device request and checked the private
receipt before and after approval in Chromium. Duplicate submission and a
wrong receipt were rejected. This used a temporary trust root and loopback
addresses. It provides no evidence of deployment interoperability.

Android includes a guided pairing flow with camera preview, file import,
pin review and separate candidate activation. Kotlin compilation, JVM tests
and Linux JNI profile tests cover parts of this workflow. The debug APK
passed JNI export and asset checks for x86_64 and arm64-v8a. The API 28
profile tests exercise guided enrollment. On API 34 an injected QR camera
frame reached fingerprint review and explicit save. The loopback Egress
observed three Paths and one Session after activation and zero after stop.
On a fresh emulator, denying the system Camera app its camera permission
returned to the same request. Manual entry reached review with the typed
fingerprint and endpoint. Cancellation preserved the device ID and the
Direct profile. The API 28 run also rejected a conflicting pin while the
existing Session stayed active. The separate SSH checks below used the emulator
camera. No physical camera was used.

### Remote enrollment checks

Two isolated Alpine 3.24.4 x86_64 hosts in Canada and Japan ran temporary
musl Egress builds with independent identities, authorization stores and
control sockets. Both used the service account. The installed daemons and
their databases were left in place.

- **Terminal to Android.** Each SSH pseudo-terminal was set to 160 columns
  and 90 rows. The CLI emitted compact Unicode QR output in normal and
  inverted modes. A renderer used Noto Sans Mono at 20 px with 12 × 24 px
  cells, light and dark backgrounds and a 19 px baseline. An initial
  inverted capture failed with a one-pixel baseline offset. The Android
  14 Google APIs x86_64 Pixel 5 emulator (37.3.10) photographed the
  rendered frames through its image-backed camera. All four reviews matched
  the Egress ID, full fingerprint and endpoint from the corresponding
  public files. This is separate from automatic matrix decoding.
- **Canada.** The Linux desktop pasted the public JSON, confirmed the
  fingerprint and started the approved device. Its IPv6 connection had
  three Paths and one Session. Separate Ingress runs with the same device
  reached HTTPS 200 through the explicit proxy over IPv4 and IPv6. Android
  imported the IPv4 card as a file and established three Paths and one
  Session. Stopping capture returned the device counts to zero.
- **Japan.** The Linux desktop pasted the dark terminal image, reviewed
  and saved the card. The temporary IPv6 port was not permitted by the
  host input policy during the initial run. An independently enrolled
  Ingress on the host established three Paths and one Session. On
  2026-12-19 the host allowed TCP 17443 on its specific IPv6 address.
  A fresh isolated Egress exported its connection card over authenticated
  SSH. A remote Ingress using that single endpoint established two active
  Paths and one Session. An HTTPS request to `example.org` through its
  local HTTP proxy returned 200. The Egress reported zero active Paths
  and Sessions after shutdown. This does not test the IPv4 mapping.

Both test services had zero active Paths and Sessions before removal.
The original control endpoints remained responsive. No remote invitation
exchange or production upgrade was performed.

## Ingress routing editors

Standalone Ingress exposes authenticated persisted rule views in the Console.
Visual and YAML drafts share graph validation. Writes require an explicit
`spec.web.editRules` grant and a current revision. Local Chromium tests against
a loopback daemon exercised both directions, all three resource kinds, save
and readback, invalid input, a concurrent file change and read-only access.
This verifies persisted state, without claiming a deployed routing change.

Android supports ordered private profile rules with app, destination, port,
protocol and geographic conditions. API 34 x86_64 emulator traffic from the
shell UID used a locally enrolled Egress for TCP and UDP, an ordinary test
proxy and a group, direct and reject actions, and a captured DNS answer.
The controlled routes matched expected counts. Other flows can have unresolved
owners. API 28 x86_64 emulator smoke tests covered VPN lifecycle, storage,
editing and rejection of enabled app conditions. APK assembly, unit tests,
lint and native library checks covered the debug build with both arm64-v8a
and x86_64 libraries. These routing checks used no physical phone or remote
Egress.

## Docker distribution

Local Linux amd64 checks built separate Alpine images from the musl role
archives, matched both installed binaries to each archive and rejected
incorrect checksums. Standard Compose profiles ran as UID 10001 with all
capabilities dropped, read-only resources and private runtime sockets.

A native Ingress exercised Egress over Docker TCP publication. Enrollment
enabled TCP and UDP forwarding. Recreating the container preserved the
pinned identity, grants and revocations. Isolated Docker fixtures exercised
HTTP, CONNECT, SOCKS5, bridge source restrictions, Linux host UDP relay
cleanup and authenticated HTTPS subscription refresh with offline cache
recovery. Existing Streams survived loss of one of two Paths to one of two
local Egress instances. These checks used controlled local services.

An internal Docker bridge exercised TUN capture for non-local IPv4 traffic
from application UID 10002. TCP, UDP and policy DNS passed before and after
recreating the shared namespace. Host and control-container route snapshots
were unchanged. Immediately after killing Ingress the application received
ENETUNREACH for the fixture TCP target. Other topologies can allow direct
traffic during an outage.

A disposable Linux VM exercised administrator-directed TPROXY and REDIRECT
with Docker host networking, including route rollback and recovery after
forced termination. This evidence applies to the guest kernel. A clean offline
amd64 QEMU guest loaded local images, checked all six Compose profiles and
exercised initialization, switching explicit proxy profiles and enrollment.

### Nightly and release package identities

Local checks covered both CLI version commands, 31 desktop browser tests,
eight portable targets in both channels, synthetic Windows installer payloads,
download grouping, checksum verification and stale nightly rejection. The Rust
workspace passed formatting, locked Clippy, binary builds and all-target tests.
Local Docker builds with fixture payloads exposed the expected version and
revision labels. Version comparisons passed with Arch vercmp, containerized
dpkg and apk, and the FreeBSD pkg comparison routine compiled on Linux.
These checks did not exercise native Windows upgrades, a FreeBSD host or
GitHub-hosted publication of the revised workflows.

### Container upgrade and release evidence

The Linux amd64 migration rehearsal installed signed v0.2.0 Alpine role
packages inside isolated containers. It migrated their configuration and
state to images assembled from the corresponding release archives, upgraded
to local images built from commit `2ae7bc4` and restored the previous images
and stopped-state backups after revocation. Each cycle checked identity and
credential hashes, retained authorization, a fresh Session and the HTTPS
subscription fixture. The final three cycles used offline cache recovery.
The rehearsal did not start OpenRC or migrate a deployed server.

[Release package verification](https://github.com/PathChord/PathChord/actions/runs/49448119144)
tested the musl archives from `2ae7bc4` on native Linux amd64 and arm64
runners. Local disposable registries exercised interrupted tag promotion,
idempotent retries and refusal to overwrite immutable versions for both
Docker and OCI manifests. These synthetic checks did not move GHCR aliases.

[GHCR candidate verification](https://github.com/PathChord/PathChord/actions/runs/49452235701)
used packaging revision `527d1ab` and the verified role archives above.
Both native runners pulled each index by digest and matched the platform
configuration digest and build labels. They repeated native Ingress to
container Egress enrollment, TCP and UDP forwarding, revocation and
recreation, then exercised container Ingress against two isolated Egress
instances with DNS policy and Path loss. No emulation was used for the
registry checks. Promotion was skipped. This run establishes authenticated
candidate pulls only. No public access or stable release was tested.

| GHCR candidate | Multi-platform digest |
| --- | --- |
| `ghcr.io/pathchord/pathchord-egress:candidate-49452235701` | `sha256:d49d5667e47e246a7db17dcfa8a6c1eed471b342b2c1c3de1353573c297729b2` |
| `ghcr.io/pathchord/pathchord-ingress:candidate-49452235701` | `sha256:f53a6493aab8455eb04913758939982dbb599224a24cf58d569e8395c9388672` |

## Bounded Session suspension

The optional v2 `session-suspend/1` profile uses bit 2. On involuntary final
Path loss the live actor can keep a qualifying Session for up to 15 seconds.
The original ticket and progress deadlines still apply. The actor blocks
admission, retains bounded TCP work, drops ordinary UDP and rechecks ticket
claims and authorization before publishing a replacement. Normal joins and
legacy Session closure remain available independently.

### Controlled validation

The [window comparison](changes/archive/2026-12-15-add-session-suspension/research/window.md)
uses simulated time and a fixed payload model. Fake clocks exercised late
commit, expiration, repeated gaps, ticket exhaustion and ACK deadlines.
Loopback TLS tests exercised recovery with a saturated target quota, revocation
during join and both hybrid TLS cipher suites. With the sole HTTP Transit
withdrawn, separate daemons preserved the Stream across EOF, transferred
65,536 bytes and a reverse-direction response, retained the target UDP source
port and dropped a datagram sent during suspension.

A separate local relay cut all Paths to the static musl Egress. The original
target returned 65,536 bytes on the same Session after 6,391 ms with a fresh
PathID. Either stock 0.2.0 peer caused immediate closure. Restarting Egress
during loss forced a new SessionID. The locked Rust workspace passed formatting,
Clippy with warnings denied, independent builds, role artifact checks, binary
builds and all-target tests (1,416 passed and 115 ignored).

### Deployed validation

On 2026-12-14 JP and CA received the static x86_64 musl Egress build with
SHA-256 `2d9567165c88f4c391631e4888ccfbd172106783e66ba9184d70df91f7b35d5a`.
The binary still reports 0.2.0. Running process hashes and listener readiness
were checked. Both original clients returned to three active Paths.

A separate newly built Ingress used temporary enrollment and a local fault
relay to each actual IPv6 listener. Each remote target accepted only one
connection. After complete Path loss both tests observed zero ready Paths,
the same SessionID on recovery, a new PathID and an exact 65,536-byte echo.
Observed Ingress suspension durations were 1,298 ms for JP and 7,789 ms for CA.
Both test authorizations were revoked and deleted. These are single runs, not
latency bounds. The initial JP IPv4 test timed out during admission. No claim
is made for that route, Android physical handoff or cellular savings.
The installed Ingress and the previous Android APK were not upgraded.
The Android handoff behavior below supersedes the original restart-based client.

## Android Ingress client

The debug APK hosts the shared Ingress service through a typed JNI bridge.
Compose provides profile selection, public identity fingerprints, per-app VPN
settings, subscription refresh, eligible node preferences, probe requests,
connections and traffic counters. Android Keystore protects private profiles,
identity and selection records. The validated graph and managed control database
remain in memory. The fixed dual-stack VPN rejects external files, disk caches
and host-specific service options. Physical network changes keep the VPN, TUN reactor and Session owners alive.
Direct and ordinary Proxy sockets can still fail when their transport disappears. The standalone executables
retain their own startup and management transports.

The Material 3 client uses English and Simplified Chinese resources, follows
the system theme and switches between bottom navigation and a navigation
rail. The Overview rate chart derives up to 30 seconds of samples from
application payload counters. It resets on observation gaps, counter
rollback or service replacement. Tab changes reuse the existing observation
loop and never open a second native polling channel.

### Android automated verification

The UI revision passed the local dual-ABI debug build, APK inspection,
13 JVM tests, lint and all six API 28 x86_64 emulator smoke invocations.
The UI tests cover navigation shortcuts, cancelling metered reset, consent
and draft retention. Visual checks covered light and dark palettes, Simplified
Chinese and English, a 320 dp layout with enlarged text and a 640 dp rail
layout. All four client UI tests also passed in a separate 1280 dp wide
emulator window, including the check for non-overlapping columns.
These are emulator results. The Pixel 7 measurements below predate
the visual changes.

The shared TUN TCP pump now commits only the contiguous bytes accepted
by the bridge. A regression test checks payload order, EOF and byte counts
across a receive ring wrap under backpressure. On the API 28 emulator a
local TCP fixture reproduced duplicate upload bytes past 256 KiB with the
previous APK. With the rebuilt APK, both the 80 ms and one-second schedules
completed all 36 exchanges with byte-for-byte verification.

The Android changes in `b777131` passed the local locked workspace gates
on 2026-12-15. Formatting, strict Clippy, binary builds, role isolation,
HTTP forwarding and SOCKS5 UDP echo passed. The all-target Rust run
reported 1,434 passed, 0 failed and 115 ignored. Both API 28 target
libraries built and passed APK inspection. Ten JVM tests and the six
API 28 x86_64 emulator smoke invocations passed. Lint reported no errors
and one existing pluralization warning in the topology string.
[CI](https://github.com/PathChord/PathChord/actions/runs/49469186655)
and [Android Ingress](https://github.com/PathChord/PathChord/actions/runs/49469186684)
passed for the same revision, including inspection of both ABIs and
Android 9 emulator VPN tests.

At commit `a2ee270` on 2026-12-15, the
[Rust workspace job](https://github.com/PathChord/PathChord/actions/runs/49454698091/job/152236645340)
passed formatting, strict Clippy, workspace binary builds, role isolation,
HTTP and SOCKS5 UDP smoke tests and all-target tests (1,431 passed, 115 ignored).
Local checks confirmed both Android dependency graphs exclude the Egress
runtime. The existing local debug APK passed the native library, JNI export,
public profile and private fixture checks.

The [Android CI job](https://github.com/PathChord/PathChord/actions/runs/49454698160/job/152236644206)
at the same commit built and inspected the debug APK for `arm64-v8a` and
`x86_64`, checked both Cargo graphs, and passed JVM tests and Android lint.
The API 28 x86_64 emulator passed the VPN smoke suite, including consent
denial, lifecycle, profile storage, UI, deployment and network host tests.

A separate local run on 2026-12-15 used Android Emulator 30.7.3 in software
emulation on x86_64 with the API 28 default ARM64 system image revision 1
(`PSR1.210301.009.B1`). The guest reported `ro.kernel.qemu=1`, API 28,
`aarch64` and only `arm64-v8a`. A temporary Java probe running under
`app_process64` loaded the debug APK's unmodified `classes3.dex` and
`libpathchord_android.so`. Both guest SHA-256 hashes matched the extracted
files and the process map showed the loaded library. Through the app's
`NativeBridge`, `version()` returned 1, `validateProfile(ByteArray)` accepted
the packaged `ingress-tun.yaml` and rejected malformed YAML, and `running()`
returned false. This verifies the JNI boundary independently of VPN startup.

Local documentation checks covered Markdown lint, bilingual contracts,
configuration examples, heading structure, local links and anchors,
strict OpenSpec validation and whitespace. The tablet and deployed Egress
observations below are from earlier tests. This verification used no
physical device or cellular plan.

### Lenovo tablet UI and TCP verification

On 2026-12-15 the rebuilt debug APK ran on a Lenovo TB-X606F
(Android 10, API 29, arm64-v8a, Simplified Chinese). Both 800 dp portrait
and 1280 dp landscape layouts displayed the navigation rail. The five
destinations, shell-only app selection, VPN start and stop, live chart
and cumulative counters were exercised. The firmware locked night mode
off, so dark theme verification remains emulator-only.

A local Wi-Fi TCP target checked the uploaded frames and returned triple
the payload. A control run without capture and two runs with VPN capture
(80 ms and one-second pacing) each passed all 36 exchanges, including
273,552 uploaded bytes with framing and 820,224 returned bytes. The same
socket remained usable while rotating from landscape to portrait during
the slower run. The VPN stopped, both temporary artifacts were removed
and automatic rotation was restored.

A second tablet run verified the adaptive dashboard on the same device.
At 1280 dp the left pane kept its stop button in place while the right
pane scrolled through seven simultaneous local TCP connections. Rotation
to 800 dp switched to a single column during another 36-block transfer.
The original connection verified all 273,408 uploaded bytes and 820,224
returned bytes. The counters survived rotation. The VPN stopped, the
debug package was removed and automatic rotation was restored.

### Pixel 7 physical device verification

On 2026-12-15 a Pixel 7 running Android 17 (API 37, arm64-v8a)
ran the debug APK without root. The VPN allowlist contained only the
Android shell test client. In each of two start and stop cycles a controlled
Wi-Fi target verified distinct sources for direct and Egress TCP and UDP
echoes. The explicitly enrolled local Egress used an ADB reverse mapping
for its Path. All four 24-byte challenges returned the expected prefixed
response in each cycle. The virtual DNS endpoint forwarded a query to the
controlled Wi-Fi resolver, preserving ID `0x1234` and returning the expected
A record `192.0.2.99`. The servers observed exactly one request per case,
including DNS, and the VPN was inactive after each stop. The two cycles
had distinct SessionIDs.

The [Pixel 7 comparison](changes/archive/2026-12-15-add-android-ingress/research/pixel-7.md)
records both client builds, four network modes, 16 stationary windows
and eight completed Wi-Fi to LTE and return trials against the deployed
JP Egress. Each original TCP socket remained usable and retained one
SessionID across the handoff. The heartbeat-tuned client used no cellular bytes
in the stationary system and cold trials. Hot standby used 1,561 LTE bytes
in 12.414 seconds at idle with a mean modem rail reading of 438 mW.
The corresponding cold trial measured 11 mW. USB power, radio tail time
and device-wide counters limit comparisons. App-specific wakeups and
unplugged battery life were not established.

In a separate full outage the JP Session resumed after 6,316 ms suspended.
Withdrawing the metered allowance retired the hot reserve before a Wi-Fi
cut and left the counter unchanged until recovery. In an isolated Wi-Fi
test the original v0.2.0 Egress lacked suspension. Its Session closed and
a new SessionID appeared on reconnect. Direct and ordinary HTTP Proxy
sockets also closed. The original mobile settings were restored and the
temporary JP enrollment was revoked and removed.

The [supplementary Pixel 7 runs](changes/archive/2026-12-15-add-android-ingress/research/background-work.md)
compared `650ac24` with `b777131` using an isolated Wi-Fi subscription,
scheduled and manual probes, and per-tab statistics. All 64 echo blocks
across the two builds and four modes matched, with zero metered application
bytes. The new client skipped hidden statistics reads and honored the
configured refresh and retry limits. Device-wide energy varied between
runs. The data do not demonstrate a consistent energy reduction. This
fixture did not use a deployed Egress or repeat the earlier physical
network cuts.

### Android network modes and deployed evidence

On 2026-12-15 the debug client built for both ABIs and passed APK inspection.
The Data tab defaults to system selection. Cold standby, hot standby and
aggregation require explicit cellular consent. Device-local settings cover
roaming, optional copies and a shared metered limit. The cost ledger reserves
up to 64 KiB ahead of ordinary writes and settles on orderly stop. Its counts
are estimates at the outer socket boundary, separate from TUN payload.
The [network comparison](changes/archive/2026-12-15-add-android-ingress/research/network-modes.md)
records the compatibility matrix, matched exchanges and capture boundaries.

- API 28 x86_64 emulator tests retained the same TCP socket through simulated
  Wi-Fi loss and return in every mode. System and cold modes suspended twice.
  Hot and aggregate modes did not suspend. Metered usage stayed constant during
  a prohibited fallback. A separate two-role TLS fixture preserved the SessionID
  across promotion, failback, aggregation and cold recovery. Stale generation,
  late ACK, quota races, protection failure and cancellation tests passed.
- The JP and CA processes were updated sequentially to the static musl build
  with SHA-256 `c17fc0ca9cd3995b44bd7700cee4d0e314c9d88fd2aee4c225c85acbb90323c9`.
  Version output remains 0.2.0. Both running hashes and listener readiness
  were verified. Independent single-Path relay cuts recovered the same
  Session and original target for 65,536-byte echoes after 7,825 ms and
  7,603 ms respectively.
- The emulator imported 64 and 32 eligible nodes from two live providers.
  That run did not confirm both reserves before the Wi-Fi cut and did not
  obtain both application replies. A separate controlled test used fixed
  TCP relays to the deployed IPv6 listeners. Both Egress Sessions confirmed
  standby, promoted after the cut, returned responses on sockets opened before
  the cut and returned to standby after Wi-Fi recovered. The port 80 probe
  returned HTTP 301 and the plaintext port 443 probe returned HTTP 400.
  This demonstrates transport response only. All temporary authorizations
  were revoked and removed.
- The locked Rust workspace passed formatting, strict Clippy, independent
  role builds and all-target tests (1,431 passed, 115 ignored). The Android
  build, nine JVM tests, lint and emulator smoke suite passed locally.
  The emulator tests used no physical cellular traffic. The Pixel 7
  results above separately cover physical handoff and rail energy.

### Default-network client evidence

- The Android 9 API 28 x86_64 emulator passed Keystore and activation rollback
  tests, configuration import, rotation, stale network callback handling and
  two-package allowlist and denylist replacement. Removing a disposable selected
  app stopped capture. After forced process death, relaunch showed an inactive
  VPN. An in-place debug upgrade retained the identity fingerprint.
- On that emulator, switching from Wi-Fi to LTE, disabling both networks,
  restoring LTE and returning to Wi-Fi updated availability and recreated TUN
  on recovery and network replacement. These were virtual networks.
  The separate Rust reconnection tests verified fresh SessionID allocation.
  The Pixel 7 runs above record physical handoff and Session identity.
- With a separately generated Android identity, two authorized HTTPS providers
  refreshed successfully with 64 and 32 eligible nodes. Subscription contents
  and endpoints were omitted from the evidence. JP and CA Egress services
  remained on 0.2.0. Two simultaneous Sessions reached two authenticated Paths
  each using imported Transit nodes. Exchanging the pinned Egress keys yielded
  zero ready Paths despite 96 eligible nodes. Restoring the correct pins
  restored both Sessions. Separate port-based routes returned HTTP 301 and
  HTTP 400 for plaintext probes to ports 80 and 443 respectively. The latter
  verifies a response from the TLS port, not a successful target HTTPS request.
  Temporary registrations were revoked and deleted on both Egress services.
- Host fixtures exercised the bounded management queue, capability checks,
  stale generations, idempotent requests, credential redaction, subscription
  replacement and node selection without Egress. The workspace passed formatting,
  Clippy, binary builds and all-target tests (1,399 passed, 115 ignored).

### Initial data plane evidence

Local verification on 2026-12-14 covered the following environments.

- Both Android API 28 native targets built with NDK 28.2.13676358 and
  cargo-ndk 4.1.2. APK inspection checked the arm64-v8a and x86_64 ELF
  libraries, JNI exports and public example. Neither Cargo graph included
  the Egress runtime.
- An Android 9 API 28 x86_64 emulator passed the JNI version check, invalid
  profile and descriptor cases, denied VPN consent, repeated start, activity
  recreation, stop, revocation and restart. Revocation used the service callback.
- A Lenovo TB-X606F tablet running Android 10 API 29 on arm64-v8a ran two
  start and stop cycles using an unprivileged app. Each cycle returned TCP
  and UDP echoes through both direct forwarding and a separately enrolled
  local Egress reached through ADB reverse. The controlled echo service saw
  exactly one request per test and transport from the expected source.
  Queries to the virtual DNS endpoint retained ID `0x1234` and returned
  `REFUSED` under a blocked policy. The UDP clients were stopped after
  responses arrived. After cleanup no test package, VPN or test mapping
  remained. This covers a tablet and a controlled peer. The Pixel 7 run above
  separately covers phone operation and a controlled upstream resolver.
- Host packet fixtures exercised dual-stack TCP half-close, UDP boundaries,
  DNS blocking and queue limits. Descriptor tests verified ownership and
  cancellation. Protection failure injection rejected 26 attempts before
  any TCP connection or UDP payload reached the test endpoints. Platform
  resolver traffic relies on the VPN exclusion of the host package.
- The locked workspace passed formatting, Clippy with warnings denied,
  binary builds and all-target tests (1,393 passed, 115 ignored).
  The CLI rejection fixture selects its own socket to prevent discovery
  from reaching another installed daemon after a test rejection.

## Alpine package verification

The 0.2.0 x86_64 musl binaries for both roles and `pathchordctl` built with
the locked workspace. A local replay of the Alpine release build used an
ephemeral RSA key and its matching public key in a disposable source copy.
Both signed APKs passed verification and reported 0.2.0 after installation
on separate Alpine 3.24.4 QEMU guests. Tests covered opposite-role conflicts,
OpenRC service ownership, Egress port 443, active upgrade and rollback,
preservation of operator configuration and enrollment, and removal.

Both package versions in the upgrade test used the current TLS v2 source,
with workspace versions 0.1.2 and 0.2.0. The test did not exercise migration
from the published Noise release or use the GitHub release signing key.

## TLS-only Paths and reliable Session delivery

The [Session delivery and Path selection change](changes/archive/2026-12-12-harden-session-delivery-and-path-selection/)
removes the Noise wire profile and its crate. Both daemons use TLS 1.3 and
frame version 2. The CLI generates tagged ML-DSA-65 identities and reports
the public-key fingerprint. The configuration API remains `pathchord.io/v1`.
The [enrollment guide](../docs/guides/enrollment.md#tls-13-v2-enrollment) covers replacement of
test identities, pins and enrollment. Each daemon rejected an old identity,
untagged PEM, mismatched key and certificate, and duplicate PEM material in
Linux process checks. No rejected identity file was replaced.

The Session owner reserves space for confirmation and local delivery before
advancing receive offsets. Bounded waiting leaves the actor free to consume
receipts. Session control ACKs confirm only the contiguous applied prefix.
Terminal credit and cancellation include queued operations. A two-Path
regression repeated at 4,095 and 4,096 outstanding controls delivered `AB`
exactly once with both Paths still live. Further tests cover a stalled local
writer, conflicting overlaps on a different Path from the receipt, duplicate
copies competing for credit, deferred cancellation, resets and close.

The [Stream recovery change](changes/archive/2026-12-13-bound-stream-recovery/) bounds stalls
by the time since the contiguous ACK prefix advanced. Timer retries back
off with jitter and use a short-lived floor based on data ACK latency.
A queued covering ACK can suppress a retry while ordered application still
owns credit. Paused-time tests cover delayed, duplicate and sparse ACKs,
expiry of the delay estimate and isolation of a stalled Stream. The Linux
workspace run passed 1,371 tests with 115 ignored, using two test threads
and a private mount over the running service's control socket directory.

In a deployed Linux Ingress and Alpine Egress comparison targeting ten
subscription-backed Paths, all four final downloads of the same 1,920,045,114
byte object matched its SHA-256 without a Stream reset or client retry.
The earlier four downloads recorded three resets. Mean observed throughput
changed from 17.10 to 19.06 MB/s and mean Egress data retransmissions per
download from 35,619.5 to 135.5. These sequential runs used live Transit
nodes and do not isolate the effect of changing network conditions.

The [Transit diversity change](changes/archive/2026-12-13-improve-transit-path-diversity/)
preserves the initial Chrome REALITY attempt and delays subsequent
ClientHellos on an adapter that received a verified decoy. On one live node
the first of eight unpaced connections authenticated. All eight authenticated
when the alternate attempt was paced. The upstream reason for the timing
sensitivity remains unknown.

In a Linux deployment with two subscriptions and a baseline of three Paths
per Egress, both sources carried traffic to Japan and Canada. Downloads of
the same 1,920,045,114-byte object through Japan and Canada matched SHA-256
without client retries, averaging 9.03 and 7.76 MB/s respectively. Individual
Paths failed and were replaced while the Sessions survived. These runs
demonstrate source diversity and continuity under churn. They do not
establish a throughput improvement or independent physical routes.

Ingress now ranks eligible Transit candidates by recent quality before
using source diversity to separate comparable candidates. Unit tests cover
the 20% boundary, observation expiry, failure recovery and scale-in.
Draining Paths acknowledge heartbeats without returning to active service.
A paused-time regression reproduced the invalid transition before the fix.
A second regression prevents an optional spare from immediately undoing
scale-in without preventing required recovery. The Linux workspace run
passed 1,384 tests with 115 ignored.

REALITY/Vision Paths use TCP_NODELAY for small control writes. After
framing ends, Vision drains buffered bytes before reading directly into
the caller's buffer. A separate loopback interoperability test against
sing-box 1.14.7 passed 16 consecutive runs with nested TLS, 512 blocks
of 16,391 bytes and 512 short replies per run. Earlier WAN TLS errors
did not recur in isolated pre-fix transfers through four Vision Paths.
Their original cause is unresolved. Path errors now distinguish typed
TLS causes and wrapped carrier errors where available.

After redeployment, each of the same two Linux routes downloaded the
1,920,045,114-byte object again and verified its SHA-256. During the final
runs Japan averaged 11.02 MB/s and Canada averaged 11.69 MB/s. Each route
kept the same Session and three active Path IDs throughout its transfer,
with frames received through both subscriptions. No TLS errors, Stream
resets or client retries were recorded for those Sessions during the
transfers. The prior comparison sampled ten and eleven different Path IDs
respectively. Nodes and network conditions varied between runs.

Ingress matches cache receipts to the current subscription row even after
compaction. Recreating a deleted source offline cannot restore its old nodes.
The [cache isolation change](changes/archive/2026-12-12-isolate-subscription-cache-files/)
rejects duplicate paths across declarations and management overrides.
Local tests verified that a rejected update preserves the control generation
and an absolute alias cannot replace another active source's snapshot.
The [CLI cache validation change](changes/archive/2026-12-12-align-subscription-cache-validation/) uses the same storage layout as Ingress.
In local Linux process checks, both rejected a relative path and its absolute
equivalent before file creation. Both accepted a distinct cache path.
A conflicting CLI edit left the resource tree unchanged. Repeated schedule
changes during a cache hit or miss preserved the live subscription. Tests
also confirmed that reserved labels and invalid display names prevent cache
admission while valid siblings remain selectable.

Egress counts attached Paths once per Session during authorization cleanup.
Local tests covered a pending duplicate Join, TCP and UDP target counts,
and distinct disable and revoke reasons with their authorization generations.

Static inventory mutations commit with per-node audits. Static and imported
adapter preparation includes construction in the deadline. Local listeners
own the socket abort operation, including after an HTTP upgrade.

The scheduler tracks weighted service separately by direction. A new Path
starts at the current scheduling point. Refill, planned drain and copy
selection prefer distinct eligible Transit relationships. Ingress reports
`active_transit_count` separately from the number of usable Paths. The count
is unknown during incomplete attribution. Shared underlying connections and
physical failure domains cannot be inferred from these IDs.

With equal capacity and weights, two Paths on A and one on B initially
received 134, 133 and 133 out of 400 dispatches. Sharing each relationship's
weight changed the allocation to 100, 100 and 200. When a sibling was
excluded, drained or failed, the two remaining usable Paths split 200 each.
The deterministic link model and loopback measurements are recorded in the
[scheduling comparison](changes/archive/2026-12-12-harden-session-delivery-and-path-selection/research/2026-12-12-scheduling.md).

On Linux, the role binaries passed HTTP forwarding and SOCKS5 UDP echo.
The local reliability fixture replaced all three original Paths under a
live TCP Stream with one bootstrap and 17 distinct join tickets, rotated
credentials, then ran 12 cycles over 300 seconds. After the relationship
weight correction the rebuilt daemons repeated both rotations and another
three cycles over 45 seconds. The cycles exercised
authorization withdrawal, endpoint restart, Path churn, node drain, reload,
DNS failure and provider fetch and parse failures. The fixture verified
resource limits and cleanup after the injected interruptions.

The final locked Linux workspace run passed 1,281 tests across 55 targets
with 115 ignored by default. The delayed UDP listener fixture encountered
`AddrInUse` on an earlier run, then passed five isolated runs and the full
rerun. A separate sing-box 1.14.7 and Gecko relay run passed all 70 selected
tests serially. The REALITY connection case that initially failed in
parallel also passed three isolated repeats. Formatting, strict Clippy,
the workspace binary build, role dependency isolation, all 11 configuration
examples and the bilingual documentation checks passed. These results
cover local Linux only. The native-platform and deployed runs recorded
below predate this change.

## Stream lifetime and subscription publication

Before v1 retirement, the locked Linux suite passed 1,282 tests across 55 targets with
114 ignored by default. A separate sing-box 1.14.7 and Gecko relay run passed
70 selected cases. Formatting, strict workspace Clippy, the binary build,
role isolation and all 11 documented configuration examples passed. The
local Docker monitoring smoke verified the scrape, missing-target alert and
Grafana provisioning with the gateway bound to the Docker bridge.

The [runtime lifecycle change](changes/archive/2026-12-12-repair-runtime-lifecycle-and-publication/)
gates Egress payload on the opener's first window, carries target resets to
the client socket, and retires emission intervals using terminal confirmation
and the bounded control window. The 4,096-entry cumulative Stream cutoff has
been removed. Unit tests exercised 8,192 retirements with surviving work,
late or duplicate ACKs, reset credit and rejection of old StreamIDs.

Linux loopback tests held a live tunnel across 4,096 short connections.
All four subsequent opens succeeded and the original tunnel still echoed.
With two local relays and three ready Paths, all 36 server-first greetings
and 36 client-first exchanges succeeded across three delay arrangements.
The corresponding server-first baseline passed 13 of 36. Separate FIN and
reset checks exercised HTTP CONNECT, SOCKS5 and HTTP Upgrade. These results
describe local test traffic and do not measure WAN capacity.

Ingress prepares up to four sources independently. Source lifecycle checks
discard stale results, while a single configuration gate covers release
and installation of a node batch. SQLite records declared ownership and
commits inventory batches with per-node audits. Rows without historical
ownership evidence retain administrator preferences. Tests covered cache
deletion during load, rapid disable and enable, concurrent unrelated edits,
a blocked provider and static replacement at capacity.

In three Linux debug runs with an empty data directory and two Tokio workers,
the median time from the local provider's response to observing all 1,024
nodes was 0.443 seconds, compared with 2.433 seconds before batching. The
longest sampled management query per run took 85 to 153 ms. These timings
include polling and shared-host load. They do not measure forwarding latency.

Provider IDs that would lose ownership through truncation are derived again
from the v4 cache metadata. Imported direct entries cannot admit traffic.
Adapter construction shares a bounded set of blocking workers and a batch
cache for system roots. Imported option validation enforces the same limits
as local declarations.

The Linux HTTP and SOCKS5 UDP smoke passed and a deliberately truncated
datagram failed the client check. A Debian archive built from the debug
binaries was extracted in an isolated Ubuntu 24.04 container with a CA
bundle. The packaged service account started Ingress with the previous
template, preserved the file hash and used the same package directories
reported by the CLI. This was a retained-configuration test, not a native
service manager upgrade and rollback. TLS v2 rotation and two local
fault-injection cycles also passed.

## Role configuration and endpoints

The multi-endpoint Egress change is implemented in the local runtime. Egress
Service accepts ordered `binds` with the singular `bind` shorthand, and the
Ingress Egress resource accepts ordered `endpoints` or the single-endpoint
`host`/`port` shorthand. One Egress identity, authorization store, Session
pool, wire budget, and target-connection limit are shared across listeners;
each Path selects and retains its endpoint with bounded pre-admission failover.
Local control observations expose bounded listener and endpoint ordinals while
the authenticated `STATUS_REPORT` remains aggregate and unchanged. Linux
loopback evidence covers IPv4, IPv6, hostname candidates, different ports,
HTTP CONNECT, and UDP. Windows and FreeBSD native suite and host integration
results are recorded below, separately from cross-build and deployed evidence.

The [pathchordctl interaction redesign](changes/archive/2026-11-24-redesign-pathchordctl-interaction/)
adds role-aware source and socket resolution, human and structured output, and
local configuration inspection and managed YAML editing. The enrollment CLI
uses Egress authorization preconditions while Ingress edits its local Egress
resource. Linux verification includes the workspace suite, a two-process
TCP/UDP loopback fixture, and interrupted adoption recovery. Windows GNU
cross-checks for the CLI and Egress compile their platform-specific paths.
Native package lifecycle and deployed interoperability evidence are recorded
separately.

The [CLI usability change](changes/archive/2026-12-12-improve-cli-usability/) adds role selection,
health checks and waits, runtime resource views, shell completion, offline
schema discovery, and managed configuration diff and apply. Linux loopback
checks with isolated temporary identities verified both idle services and an
explicitly enrolled pair with one Session and three Paths. Both roles reported
connected, and the CLI resolved list names back to Session, Path and listener
details. Local socket fixtures cover missing, rejected and stale responses.
The local locked workspace suite and [CI for the implementation](https://github.com/PathChord/PathChord/actions/runs/48959264454)
each passed 1,356 tests with 115 ignored across 55 targets. The passes include
17 client unit tests and 29 client process tests. Formatting,
locked binary builds and all-target Clippy with warnings denied passed.
Bash and Zsh parsed the generated completion scripts. Fish and PowerShell
generation was checked without their native interpreters.
These checks used local processes only. Native Windows, FreeBSD and deployed
interoperability results for earlier versions do not validate these changes.

## Runtime contract follow-up

The [runtime contract changes](changes/archive/2026-12-12-close-runtime-contract-gaps/) enforce
per-Stream reorder limits and Session-wide admission using monotonic sample age.
Ingress retains live observations and sheds optional terminal history under
pressure. Endpoint mappings follow the bounded Path lifecycle history.
Both daemons read startup settings from resources. Existing installations
need to [migrate legacy service arguments](../docs/guides/deployment.md#migrate-daemon-startup-arguments).

The Linux workspace run passed 1,265 tests with 114 ignored by default.
Eleven example configurations and four packaging templates passed validation.
Process checks covered HTTP and SOCKS5 UDP, Egress configuration edits and
unrelated file writes, TLS v2 Path and credential rotation, and one local
fault-injection cycle including restart, revoke, reload and DNS failure.
Package templates were checked locally. Native package lifecycle evidence
below belongs to earlier builds.

## Capability conformance repairs

The [conformance change](changes/archive/2026-12-11-repair-spec-conformance/) covers Session
trust and admission, Path scaling and negotiated limits, listener and DNS
behavior, configuration validation, and management observations.
That build retained per-Stream emission records independently of observation
history and stopped accepting new work at 4,096 retired Streams. The Stream
lifetime change above supersedes that limit.

Linux process checks verified CLI discovery after a rejected probe, managed
TrafficPolicy restart reporting, typed geodata diagnostics, recovery from an
out-of-range SSE cursor on Egress, and SOCKS5 UDP source selection. An encoded
fragment delimiter reached a loopback HTTP target intact. Lost-response
regressions exercise replay with the original request ID and generation.
The Linux workspace suite passed 1,256 tests with 114 ignored by default.
The pinned sing-box v1.14.7 and Gecko relay loopback suite separately passed
70 tests. Clippy, role artifact checks and all nine documented configuration
examples passed.

## Transit interoperability

The [Transit peer semantics change](changes/archive/2026-12-11-align-transit-peer-semantics/)
preserves the source defaults of supported Clash and sing-box nodes and
updates the VMess, REALITY, Shadowsocks 2022, AnyTLS, TUIC and Hysteria2 clients.
The subscription cache uses envelope v4. Nodes from a v3 cache need a fresh
download to recover source distinctions that normalization discarded.

On Linux, all five previously affected Clash protocols published UDP disabled
when the source omitted it, matching mihomo v1.19.34. Imported VLESS gRPC with
the default service name, WSS with only a Host override, and TUIC without
explicit ALPN relayed TCP through local mihomo listeners. Both VMess and VLESS
accepted a non-UUID user ID. Independent peer-side capture confirmed VMess
option 0x05 and REALITY client version 1.8.2 for PathChord, mihomo v1.19.34
and sing-box v1.14.7. The Linux workspace suite passed 1,236 tests with 114
ignored. The pinned sing-box script passed all 70 tests including the separate
Gecko relay. The mihomo listener fixture also passed TCP echoes for seven
protocols, including five VMess security choices. Loopback lifecycle tests
covered concurrent UDP associations sharing QUIC, backpressure, idle
eviction, and reconnection. The original findings are recorded in the
[implementation comparison](changes/archive/2026-11-17-support-sing-box-dae-transit-protocols/research/2026-12-10-mihomo-sing-box-transit.md).

## Runtime state publication and role isolation

The default `web-gateway` feature of `pathchord-control` includes the Web
Gateway, embedded assets and metrics exporter. CLI and desktop builds
disable the feature while retaining local management. Both daemons opt into
`service-signals`. CI also checks that the CLI's normal dependency graph
excludes `tokio/signal`. It resolves the four
consumers separately and builds and tests the CLI in its own Cargo
invocation to avoid feature unification with either daemon.

The Ingress library coordinates hot reload across the durable control store,
subscription visibility and the forwarding policy. The daemon supplies the
platform update. The Session actor owns UDP association cleanup in a private
module shared by the close and drain paths. Both role configuration loaders use
the same resource parser, with Egress accepting only EgressService resources.

Cross-role tests run in the test-only `pathchord-e2e` package. Egress startup
and bind precedence tests use the shipped daemon's configuration path. Local
socket and Web Gateway transport tests run in `pathchord-control`. Tests that
exercise the Ingress dispatcher run in the Ingress integration suite.

On 2026-12-10 the locked Linux workspace run passed 1,207 tests across 55 test
targets after rebuilding the role binaries. Cargo skipped 114 tests marked
ignored. The run included all 20 restored control transport and Ingress tests.
The workspace also passed strict Clippy and the role artifact isolation check.

The [runtime state publication change](changes/archive/2026-12-10-isolate-runtime-state-publication/)
links the subscription cache replacement to the SQLite success revision. The
ordinary private cache uses the normalized Transit envelope. A transitional file records both
versions during commit and recovery selects the version matching the durable
receipt. Independent probes follow the applied policy, and dynamic publication
updates changed nodes while preserving administrator metadata.

On Linux loopback the probe target received three connections in 3.2 seconds
after hot-adding a one-second probe, matching a cold start. It received zero
in equal windows after increasing the interval to 30 seconds and after removing
the policy. A failed cache replacement retained revision zero. A subsequent
successful refresh advanced it to one, and another replacement failure preserved
revision one and its successful receipt. SQLite rollback and restart recovery
are also covered by deterministic tests. A queued refresh test injected
a SQLite write failure, verified that the last successful nodes remained
selectable, and observed a delayed retry succeed after the store recovered.

A two-source daemon fixture changed the credentials of source A during a probe
of source B. An administrator-tagged CONNECT through B succeeded and its
delayed sample joined the previous sample after A advanced from revision one
to two.

In a Linux loopback comparison with 1,024 configured nodes, each build
completed 360 HTTP CONNECT echo requests. The baseline took 190.87 ms at
P99 and the updated build took 23.51 ms. This measures the combined changes
to the local Ingress process under that workload.

The Session actor queues ordered writes to a bounded writer for each Path.
Tests exercise progress on a healthy Path while another writer is blocked,
and charge retransmissions only after an enqueue succeeds. The Session
keeps its control sequence ordered through shutdown, including a local EOF
after a close request. The Linux Path suite passed 130 unit tests and three
integration tests. The Egress suite passed 60 unit tests, and the loopback
close and readmission regression passed 24 consecutive runs.

With 4,096 nodes, flushing one observation changed two database rows (event
and replay cursor). Patching one node changed five rows, including the audit
and idempotency records. A blocked control writer allowed independent I/O to
progress on a single Tokio worker. Both service binaries pass the production
dependency-tree isolation check.

The final Linux debug build passed the role artifact checks for both daemons
and the management client. The locked workspace suite passed 1,198 tests
across all targets. Cargo reported another 118 ignored cases with separate
prerequisites. Formatting, workspace Clippy with warnings denied, Markdown
lint, documentation contracts and configuration examples, and strict OpenSpec
validation also passed.

## Runtime data-flow fixes

The [runtime data-flow change](changes/archive/2026-12-10-runtime-data-flow-hardening/proposal.md)
moves UDP target setup, reads and writes into bounded per-Association workers.
Pending opens, abandoned handles and terminal events release socket ownership.
Egress retains RequestID records for active Streams at cache capacity. A stalled
target write resets its Stream after 30 seconds without progress. Independent
opens have deadlines of 10 seconds for TCP and 5 seconds for UDP.

The Ingress checks aggregate node inventory before committing a subscription
refresh or loading a disk cache. The transparent bypass set combines configured
destinations, subscriptions, dynamic adapters and the bound Web Gateway. A
watcher overflow schedules a full configuration read. Runtime observations
publish Session, Path, Stream and Egress data and their totals in one generation.
Listener lifecycle delivery uses bounded backpressure.

Local Linux validation on 2026-12-01 passed the locked workspace suite
(1,185 passed, 118 ignored), formatting and all-target Clippy. Regression
coverage includes concurrent TCP and heartbeat progress during stalled UDP
I/O, full-window recovery after a target write timeout, cache restoration at
the aggregate node limit, wildcard Web protection and watcher overflow.
The 128-Path loopback test and the separate-daemon TCP/UDP smoke test passed.
The native-platform and deployed evidence below belongs to earlier builds.

## Runtime and platform overview

The [geosite and geoip routing change](changes/archive/2026-11-17-support-geosite-geoip-routing/)
adds local V2Fly geodata databases, named-set rule matching and atomic dataset
reload. Deterministic tests cover domain types, attributes, IPv4/IPv6, invalid
inputs and retained generations. Official domain-list-community release
`20261116002619` and v2fly/geoip release `202611080027` were verified against
their published checksums; each set compiled independently. On the authorized
`egress-jp-1` test host, a local Ingress routed the Hugging Face origin and CDN
through `geosite:huggingface` and downloaded a 1 MiB range with HTTP 206; a
separate `geoip:au` IP request reached Egress and returned HTTP 301. Both used
the two subscription sources, at least three Paths at admission, and a local
HTTP proxy. An earlier run with an older diagnostic Egress stopped after a
partial range and did not expose the Session termination reason; the repeat
with the updated Egress completed while Paths were replaced. See the change's
research record for dataset hashes. These bounded tests are not prolonged
throughput or native-platform evidence.

The v2 Session uses the TLS wire registry without PathRebind or
TrafficClass wire extensions. Session attachment negotiates a mandatory
replication cap, ACKs are checked against emitted intervals, and a validated
future ACK closes the whole Session before fresh-Session recovery. Lifecycle
events are owned by the Session/Path owner, Transit relationships can carry
multiple independent Paths, directional demand is aggregated per Session, and
candidate failover stops at target admission. Egress target reservations,
global capacity/admission status, actual global wire-budget enforcement with
residual optional replication, resource-limit errors, passive capacity
confidence, truststore source validation, and local-control stage deadlines
are present in the local implementation.

The [configuration and Path-target change](changes/archive/2026-11-17-unify-configuration-and-add-path-targets/)
is implemented in this worktree. Ingress Egress resources now place the
count-based admission minimum in `pathPool.minUsablePaths`, keep common Egress
capability requirements in `admission.requiredCapabilities`, and optionally
set `pathPool.targetUsablePaths`. An omitted target resolves to minimum plus
one; an explicit target is used as written. Ingress keeps the bounded baseline
warm without business connections, permits capacity demand to expand above it,
and slowly drains surplus back toward the baseline. A shortfall above the
admission minimum is visible without changing admission or service state.

The public resource API remains `pathchord.io/v1` with an intentional native
configuration break: retired endpoint, Path-pool, EgressService Web, and
Transit option keys fail with `CONFIG_RETIRED_FIELD` and a canonical replacement
path. Native endpoints use `host`; EgressService Web options are grouped under
`web`; Transit option lists, byte limits, UDP-over-TCP versions, and ClientHello
profiles use explicit canonical names. Foreign subscription syntax and private
credential JSON remain unchanged. Normalized Transit caches use version 4;
older or retired-option caches are rejected before node publication and
refreshed under the configured subscription source and its existing budgets.

Authorized Session queries, events, snapshots, and aggregate Prometheus gauges
distinguish requested/effective baselines, the current demand target, usable
Paths, and baseline shortfall with a bounded reason. English and Chinese main
specifications and user guides have been reconciled with the completed change;
the archived planning artifacts preserve its migration table and verification
checklist.

The evidence below remains local Linux build/test evidence unless a section
explicitly names a native host, external peer, cross-machine run, or soak.

The role service artifacts remain separate in source:
`pathchord-ingressd`, `pathchord-egressd`, and `pathchordctl` build as separate
targets. The shared configuration and control crates are independent of the
Ingress runtime; Egress configuration accepts exactly one EgressService and
Egress dependency inspection excludes Ingress and Transit runtime crates. The
supported packaged deployment selects one role per device and uses one local
Unix `pathchord` service account. Mutually exclusive role packages and native
service lifecycles have passed on Debian, Alpine, Arch Linux, FreeBSD and
Windows; each payload contains only its selected daemon and `pathchordctl`, and
an opposite-role install is rejected before state changes. The
[single-role package report](changes/archive/2026-11-18-validate-native-packages/research/2026-11-17-single-role-packages.md)
records the Unix package hosts; the
[final Windows package report](changes/archive/2026-11-18-validate-native-packages/research/2026-11-18-windows-package-final.md)
records both Windows role profiles and their service identities.

Each Session captures its Egress TrafficPolicy. Streams and UDP Associations
sharing that Session draw from one replication allowance per sending direction.
Required control and retransmissions take priority over optional copies.
Deterministic tests cover directional autoscaling and Egress capacity hysteresis.
Egress target opens (TCP and UDP) share one bounded active-plus-pending
reservation pool; local control saturation returns a typed resource-limit
response. Relative truststore sources are resolved from the selected config
source and all TLS-capable adapters consume the resolved truststore.

Ingress publishes the Egress, Session, Path and Stream views of one sampling
pass together. Session and Path timestamps come from lifecycle transitions.
Each Session retains the Ingress configuration generation that admitted it.
Listener lifecycle events own the independent connection counts. SSE recovery
retries bounded resource queries if the observation generation changes.

The Egress-scoped Path selection change is implemented in the local runtime.
Ingress configuration now requires an Egress-owned Transit binding and one
TrafficPolicy reference; EgressRule matching selects only the Egress, while
warmup and autoscaling maintain one Session Path pool with one common minimum.
Legacy TransitRule, EgressRule Path requirements, TrafficPolicy classes,
classReplicationBudgetBps, and trafficClassRef are rejected by the authored
configuration schema. The attachment replication request is derived from the
captured Egress policy (disabled requests zero; enabled converts bits per
second to wire bytes per second), and later Paths retain the Session policy.
Stream/UDP opens encode an empty eligible-Path list; canonical non-empty legacy
lists are rejected before target dialing with `LOCAL_POLICY`, while opaque
cancel and control sequencing remain available. Session observations expose
the Egress minimum, bounded target, usable Path count, eligible Transit count,
policy identity, and nullable directional demand/replication fields. Changes
to an Egress binding or referenced policy require restart; dynamic Transit
membership continues to drain removed Paths.

Local validation for this change includes policy/configuration unit tests,
Path runtime alignment tests, Ingress reload and Session tests, the CLI
multi-process HTTP/UDP smoke test, the complete locked workspace test suite,
formatting, Clippy, strict OpenSpec validation, and documentation diff/link
checks. Native-platform, external-peer, and production probe calibration
evidence remain separate and are not inferred from these local checks.

The initial local v1 validation recorded these results before the later
proxy interoperability runs.

- `cargo fmt --all -- --check` passed.
- Locked workspace Clippy with `-D warnings` passed; on Linux Cargo reports
  `netsock` as unused even though the Windows and FreeBSD metadata providers
  use it under platform-specific compilation.
- `cargo test --locked --workspace --all-targets` passed. The seven external
  core/peer interoperability tests remain explicitly ignored unless their
  external binaries are supplied.
- `openspec validate --all --strict --no-interactive`, `git diff --check`, and
  the repository heading/bilingual documentation audit passed.
- Native Windows execution and prolonged soak were unverified at this earlier
  validation point. Privileged Linux, native FreeBSD, the completed Windows
  host matrix and the later provider soak are now documented in the dated
  evidence below; external-peer and cross-machine claims remain limited to
  their separately identified runs.

The explicit-listener runtime prioritizes HTTP forwarding/CONNECT,
SOCKS4/4a/5 CONNECT, SOCKS5 UDP ASSOCIATE, and same-port Mixed listeners.
FreeBSD configuration, native process metadata, platform identity and Unix
local control have passed their FreeBSD 15.1 native QEMU test run below. The
Windows 11 native suite, registry recovery and regular-user/service control
acceptance also pass. Portable listener regressions run in the existing Rust CI
job.

TPROXY, REDIRECT, transparent UDP interception, and TUN integration are wired
into the Ingress platform runtime with configuration, rollback, protected
endpoint handling, source restrictions, and bounded TCP/UDP flow supervision.
The privileged Linux QEMU matrix passed route ownership, TUN forwarding and
optional eBPF checks. Windows packaging stages pinned Wintun DLLs. Windows TUN evidence appears under Client feature alignment. FreeBSD rejects transparent and TUN listeners during preflight.

## Implemented

- Packaged Unix services grant local control access to members of the
  `pathchord` group through a `0750` runtime directory and a `0660`
  socket. On Arch Linux, a group member queried the installed Ingress as
  an unprivileged user and a nonmember was denied. The private state
  directory and socket lock retained owner-only permissions.

- Established Session Path refill now launches bounded concurrent carrier
  attempts for the current deficit plus one speculative slot. Successful
  surplus Paths remain eligible for normal hysteretic scale-in. The loopback
  suite verifies the refill behavior through its 128-Path Session case.

- Ingress Path-pool planning and the shared Session runtime use a default
  limit of 256 Paths per Session. Egress also applies its service-wide
  admission budget. A loopback integration test established 128 authenticated
  Paths in one Session, retained all 128 across seven seconds of idle
  heartbeat activity on both roles, and verified TCP and UDP round trips.
  See the [Path-pool change](changes/archive/2026-11-25-support-hundreds-of-session-paths/proposal.md).

- Ingress and Egress share JSON logging from FATAL through TRACE via
  `PATHCHORD_LOG_LEVEL`, with INFO as the default. TRACE includes frame metadata, carrier write outcomes,
  scheduling, retransmissions and flow control. Ingress Path observations retain
  the selected Transit Proxy display name, source, protocol and Egress endpoint
  index. A local two-process TCP echo through an HTTP Transit fixture matched
  the Egress write and Ingress receive by Session, Path and frame sequence, and
  verified that the echo payload was absent from both logs.

- Ingress accepts a single file or recursively loaded YAML/YML/JSON directory.
  CLI source options override `PATHCHORD_CONFIG`/`PATHCHORD_CONFIG_DIR`. The
  Unix account default is `~/.config/pathchord/ingress` for regular users and
  `/etc/pathchord/ingress` for root or service accounts.
  Files form one validated graph with global references and duplicate checks.
  Directory changes and atomic replacement reload the complete candidate;
  invalid candidates retain the last good snapshot.
  Resource identities and references retain their namespace through policy,
  DNS, subscriptions, credentials, runtime slots, reload, and management views.
  Wire Egress identities use canonical resource names. Opaque credential
  references retain their original values. Supplied inactive
  DNS routes are validated without panicking, capability booleans default
  independently, and omitted rule matches express catch-all intent.
  Owner journal/pin components use stable bounded digests where needed, and
  identities that cannot fit management bounds are rejected before publication.
  Long subscription names preserve independent generated-node ownership, while
  older cache IDs remain readable and drain on the next successful refresh.

- The 12-crate Rust workspace pins Rust 1.100.1 for development and CI. Its
  minimum Rust version is 1.100.0. The workspace builds on Linux and supports
  Windows GNU and FreeBSD x86_64 cross-checks.
  Core frame/message codecs, state machines, bounded reliability buffers,
  wire vectors, and UDP/Path lifecycle payloads are implemented.
- Native single-role package recipes cover Debian, Alpine, Arch Linux, FreeBSD,
  and Windows NSIS. Linux packages use `/etc/pathchord`, FreeBSD uses
  `/usr/local/etc/pathchord`, and Windows uses `%ProgramData%\PathChord\config`.
  Debian/Alpine/Arch/FreeBSD and Windows role payloads and lifecycle tests pass;
  the Windows result covers both roles, virtual service SIDs, private ACLs,
  Named Pipe control, opposite-role rejection, upgrade, rollback, uninstall and
  explicit replacement in the QEMU guest.
- Async role-separated Path admission performs TLS bootstrap or a single-use
  resumed join, `PATH_HELLO`, `SESSION_ATTACH`, authorization lookup and
  capability negotiation over a reliable byte stream. Egress bounds the complete admission
  exchange to ten seconds by default, with an explicit positive runtime override
  capped at sixty seconds. Timeout and authorization cleanup release its permit.
  Egress returns the intersection of the peers' `TCP_STREAM` and `UDP_SESSION`
  capability bits in `PATH_READY_CAPABILITIES`. Ingress rejects attachment when
  a required capability is missing. Later Paths must match the Session's
  negotiated set.
- The Session runtime supports TCP and UDP Streams, multiple Paths, a common
  Egress Session Path pool, DATA/ACK/WINDOW/FIN/RST, bounded reordering and buffers,
  Path drain/close, bounded timer retransmission, cross-Path re-framing, and
  supervised shutdown. Session control messages use a separate ordered,
  acknowledged and retransmitted envelope. Session control sequences and
  Stream offsets suppress duplicates across Paths. TLS record authentication
  failure closes the affected Path. UDP close drains accepted queued datagrams
  within a deadline.
  Authenticated malformed payloads fail only their owning Path, Egress target
  I/O errors retain `TARGET_FAILURE`, received drain deadlines close expired
  Paths, and Stream open RequestIDs use operating-system random 128-bit values
  while semantic retransmissions retain the original identifier.
  Existing TCP and UDP traffic, retransmissions, and required controls can use
  live Paths even when status is stale or denies new admission; new opens still
  require an admissible Path. Strict initial admission waits at most three
  seconds for the first status, then rejects if it is unavailable. Local
  Session tests cover both existing protocols, denied opens, lost-data
  retransmission, and admission recovery; a separate drain-deadline regression
  keeps a second Path alive across health ticks.
  Every new Stream and UDP Association uses the common Session pool in both
  directions. A Path failure can therefore move an admitted flow to another
  ready Path without changing its Egress or target socket. The configured
  `minUsablePaths` is an Egress Session minimum: below it, new admission is
  denied while existing work remains when another ready Path exists; loss of
  the last ready Path closes the Session unless suspension is eligible. Planned scale-in counts only usable
  non-draining Paths after all selected drain candidates.
- Ingress has ordinary HTTP forwarding and CONNECT, SOCKS4/4a/5 CONNECT,
  SOCKS5 UDP ASSOCIATE, Linux REDIRECT
  and TPROXY adapters, transparent UDP, a direct smoltcp TUN reactor, process
  metadata lookup, listener flow tags, listener-local Basic/username-password
  verification, and protected endpoint replacement.
- Linux TPROXY listeners accept `backend: tproxy` (the default) or the
  interface-bound `backend: ebpf` classifier. The eBPF path embeds a TC object,
  pins/configures its mark map through `bpftool`, attaches with `tc`, and
  removes its filter, qdisc ownership, pins, and policy routes on shutdown.
- HTTP forwarding uses Hyper's HTTP/1 codec for bounded headers, streaming
  bodies, request-by-request authentication and routing, hop-header and trailer
  filtering, redirects, and validated Upgrade. Each ordinary request opens its
  selected flow independently; HTTPS is carried through CONNECT. SOCKS4/4a are
  refused when password authentication is required. The `socks` input alias
  normalizes and serializes to `socks5`.
- Mixed listeners serve HTTP and SOCKS4/4a/5 on one TCP endpoint, preserve the
  detected first byte, and reuse listener credentials, flow context, and
  SOCKS5 UDP relay ownership. Idle and incomplete handshakes are cancelled on
  shutdown without waiting for the platform deadline. Mixed listeners are
  available in configuration, inventory queries, the console, and Windows
  system-proxy selection, where the shared endpoint uses HTTP settings.
- `IngressPlatformRuntime` is the all-or-nothing platform owner for TCP,
  transparent UDP, TUN, route journals, cancellation, rollback, and task join.
  The CLI starts it instead of assembling only the direct bootstrap listener
  runtime.
- `IngressDataPlane` compiles/evaluates ordered policy, creates authenticated
  Egress Sessions through Transit adapters, exposes TCP/UDP openers, maintains
  Egress-owned Path slots, applies one Session TrafficPolicy replication
  allowance per sending direction, exports path-quality/session/individual
  Stream observations, and publishes DNS protected endpoints. Internal queue
  fairness and bounded priority remain, but business traffic-class settings
  are not part of the authored policy or observation surface.
- Static policy reload prepares every changed Transit adapter before a
  transactional runtime/control-plane commit. Failed preparation or durable
  control reconciliation retains the previous generation; changed Paths drain
  under a bounded retirement task while existing Streams continue.
- Explicit NodeProbePolicy configuration performs bounded TCP connect probes
  only to its configured target. Observations expose adapter readiness, state,
  latency, jitter, loss, and typed failures without fabricating throughput or
  capacity. Source disablement, deletion or replacement cancels its queued or
  active probes; admission is rechecked before dialing and publishing results.
  Local regressions cover queued and active cancellation while other sources
  and static nodes continue. Probing is disabled by default.
- Egress has a real TCP Path listener, authorization-backed admission, target
  Stream/UDP forwarding, multiple Path attachment, global status inputs,
  authorization reconciliation, cleanup barriers, and bounded supervision.
  `EgressService.spec.remoteDnsOnly` selects Egress system resolution for
  supplied hostnames without trusting accompanying Ingress address candidates.
  Wire-rate samples use at least one-second windows and become zero after an
  empty window. Expired capacity remains stale and blocks new admission while
  Streams or target connections are active. Once both are idle, the expired
  estimate is discarded and capacity returns to unknown, allowing a new Path
  to start collecting evidence. A deterministic local regression ages a real
  Egress's sample after a TLS Session and echo, then verifies a second Session
  and echo; separate tests cover active-work staleness and idle rate decay.
- Ingress and Egress use role-specific service artifacts and roots. Ingress
  consumes the complete policy resource graph from its Ingress source;
  Egress consumes exactly one EgressService from its Egress source and reports
  restart-required when the startup source changes without replacing the active
  runtime. `pathchordctl` owns status, enrollment, key generation, and local
  control operations. The unreleased multi-call service binary is no longer a
  package target.
- Policy parsing preserves subscriptions, DNSPolicy, opaque credential
  references, listener platform/protocol/process fields, and flow tags.
  `CompiledPolicy` evaluates Egress, Transit, ordinary Proxy, and fallback
  routes without I/O.
- Transit adapters include direct TCP, HTTP CONNECT, HTTPS CONNECT over
  rustls, SOCKS5, and Shadowsocks, with direct/SOCKS5/SS UDP, SS2022 and
  selected legacy stream methods. Explicit `none`/`plain` modes are available;
  other unsupported methods and plugins remain unavailable.
  Typed TLS settings include SNI, ALPN, custom CA, explicit insecure, and
  client-certificate/key references. HTTP custom headers are validated. Unknown
  credentials/options are rejected instead of ignored; TLS options cannot
  silently become plaintext. Credential files retain bounded, private,
  symlink/TOCTOU-checked, redacted handling.
- SOCKS5 supports UDP-over-TCP v1/v2, including through its configured TLS
  stream. HTTP CONNECT consumes its optional request path from private
  credentials and validates Host overrides. VMess supports AEAD global padding
  and authenticated length. Meek transports are rejected.
- Native `h2mux`, `yamux` and `smux` wrap SS, VLESS, VMess and Trojan with bounded
  connection pooling, optional sing-mux padding and TCP/UDP streams. Multiplex
  carries its own UDP frames; explicit packet-encoding or UDP-over-TCP
  combinations remain unavailable. A smux session supports at most 256 streams,
  separate 4 MiB receive and transmit queue budgets, a 256 KiB per-stream
  receive budget, and bounded frame counts. Receive pressure isolates the
  selected stream with an error and FIN so other streams can progress.
  Stalled buffered carrier I/O on active streams needs cancellation by the
  caller or a higher-level timeout. Pending I/O after the final stream release
  shares a ten-second drain deadline.
  smux FIN follows the peer's full-close behavior and does not guarantee a
  delayed response after local write shutdown.
- Shadowsocks also supports UDP-over-TCP v1/v2, including over its configured
  TCP plugin. An independent sing-box server verified AES-128-GCM and
  AES-192-GCM with IPv4/IPv6 and repeated 4096-byte UDP payloads; subscription
  normalization preserves sing-box and Clash version defaults separately.
- Shadowsocks supports SIP004 `aes-192-gcm` and legacy `xchacha20` over TCP
  and UDP, including native simple-obfs HTTP/TLS for their TCP connections;
  UDP uses Shadowsocks datagrams without the TCP plugin unless UDP-over-TCP is
  configured. These two methods use
  a per-adapter window of 4096 recent outgoing and incoming salts or IVs to
  reject repeats while retained. Legacy stream encryption, including
  `xchacha20`, does not authenticate payloads.
- Shadowsocks supports native `v2ray-plugin` WebSocket with optional TLS,
  default single-stream mux or `mux=0`. UDP uses native Shadowsocks unless
  UDP-over-TCP is configured through the plugin.
  Other plugin transports and mux counts remain unavailable.
- Native Rust VLESS and Trojan adapters support TCP, TLS, WebSocket, WSS,
  HTTP/HTTP2, gRPC, HTTPUpgrade and QUIC
  combinations with real protocol-peer TCP and UDP interoperability
  coverage. Trojan-Go share links cover original/TCP, WebSocket, gRPC and
  HTTPUpgrade aliases; its WebSocket Shadowsocks layer covers AES-128-GCM,
  AES-256-GCM and ChaCha20-IETF-Poly1305. Original/TCP plus that layer remains
  unavailable because short-stream HTTP sniffing in the reference server is
  unreliable. VLESS + REALITY uses the local rustls ClientHello callback, X25519
  proof and certificate proof verifier. Both registered Vision flow names use
  bounded framing and independent DIRECT transitions in both directions. Vision
  uses XUDP without multiplex and the selected multiplex UDP framing otherwise.
  Clash and sing-box VLESS imports with omitted packet encoding default to XUDP
  unless multiplex is enabled; authored VLESS without Vision or multiplex
  defaults to ordinary VLESS UDP. Vision rejects packetaddr, and explicit packet
  encoding is incompatible with multiplex.
  REALITY supports dae/uTLS Chrome 133, iOS 14, Safari 16, Edge 85, QQ 11.1 and Firefox 120 fingerprints;
  Chrome can switch between classic and hybrid key shares after a verified
  decoy. Ordinary TLS also supports Android 11 OkHttp for TLS 1.2 without ALPN;
  its REALITY, Vision and ALPN-dependent transport combinations are rejected.
  The 360 profile and other unimplemented fingerprints remain unavailable.
  Native VMess supports TCP, TLS,
  WebSocket/WSS, HTTP/HTTP2, gRPC, HTTPUpgrade and QUIC,
  AES-128-GCM, ChaCha20-Poly1305 or AES-128-CFB body records,
  explicit `none`/`zero` plaintext bodies, single-target UDP with XUDP or
  packetaddr encodings, and positive legacy `alter_id` values up to 65,535;
  plain TCP and TLS/WebSocket AES paths have real peer
  fixtures. Native Hysteria2 covers QUIC/TLS, HTTP/3 authentication, TCP/UDP
  relay to IPv4 and IPv6 targets, bounded UDP fragmentation and reassembly,
  Salamander, Gecko with configurable padding sizes, bounded server-port rotation and a
  `down_mbps` server hint, and negotiated BBR or Brutal upload congestion
  control. The server may ignore the download hint. A server response of
  `auto` selects BBR regardless of `up_mbps`; numeric zero selects the local
  upload rate, while a positive response selects the smaller of the server
  value and the local rate. An absent or zero `up_mbps` retains BBR. Brutal
  compensates for loss; PTO probes and ACK-only packets may bypass pacing, so
  the target is not a strict physical bandwidth cap. The
  [Brutal pacing investigation](changes/archive/2026-11-17-support-sing-box-dae-transit-protocols/research/2026-11-16-hysteria2-brutal-pacing.md)
  records the narrowly patched Quinn hooks, validation and limits.
  Native TUIC covers QUIC/TLS-exporter TCP CONNECT, UDP DATAGRAM and
  QUIC-stream relay or UDP-over-stream, cubic/NewReno/BBR congestion control and heartbeat with a
  real TCP/UDP peer fixture. Hysteria2 and TUIC reject TLS fingerprints
  until QUIC-specific profiles are implemented. TUIC 0-RTT remains unavailable until exporter
  authentication and rejected early-data recovery are implemented safely.
- AnyTLS has a native TLS/session adapter with bounded frame/authentication
  codec, settings, SYN/SYNACK, PUSH/FIN, heartbeat handling, bounded
  UDP-over-TCP framing, and a sing-box TCP/UDP protocol-peer interoperability
  fixture.
- Reality has a bounded pure-Rust wire/crypto codec and a local rustls patch
  for the ClientHello proof callback and X25519 secret seam. The VLESS +
  REALITY adapter is registered; construction/proof tests and a local decoy
  sing-box Reality/VLESS peer fixture pass.
- Supported sing-box proxy definitions normalize to native adapters. Documents
  with unsupported fields remain private unavailable-node diagnostics, and
  policy selectors are not imported as nodes. PathChord does not start or
  embed a compatibility process.
- Subscription refresh supports automatic detection, Clash/Mihomo, SIP008
  arrays and object wrappers, URI/Base64 lists, sing-box document syntax, and
  supported Surge/Quantumult X/Loon node lines. Unrepresentable external
  documents remain unavailable diagnostics. HTTP provider references
  are bounded by depth/count/aggregate bytes and propagate bearer credentials
  only to the same origin. Individual invalid nodes retain sanitized
  diagnostics; malformed documents and failed providers retain applicable
  last-good data. Cache, draining, controls, and reload preserve diagnostics.
  A per-subscription User-Agent is configurable through YAML and control API,
  defaults to `clash.meta`, and is shared with referenced HTTP providers.
  Effective UA participates in the private cache and refresh source identity;
  caches predating UA binding are rejected, while old declaration ownership
  decisions remain compatible. Concurrent local HTTP and restart tests cover
  these boundaries.
  Root fetches, provider expansion, and retries share one 4 MiB body budget;
  interrupted and cancelled downloads retain their consumed allowance.
  Conflicting credential aliases produce unavailable-node diagnostics.
  Native Hysteria2 and TUIC honor explicit UDP enablement and disablement.
  Imported and restored nodes remain pending until the configured registry
  builds and prepares their exact adapter within a timeout. The resulting
  admission is bound to the source, complete configuration, private
  credentials, and snapshot generation; its capabilities reflect the adapter
  and explicit UDP settings. Cache loads do not inherit old admissions, and
  source disablement or replacement revokes even cloned admissions. Queued and
  in-flight node probes are cancelled when source visibility is withdrawn;
  stale results cannot publish and unrelated probes continue. Registration
  conflicts and preparation failures produce sanitized diagnostics. When a
  refresh replaces credentials, old Paths stop accepting new streams while
  established streams can drain for up to five seconds. Local tests exercise
  cache revalidation with a changed backend, overlapping refreshes, credential
  replacement, timeout and cancellation, registration conflicts, and source
  fencing. Local HTTP CONNECT and TLS/Egress exchanges cover failed-refresh
  recovery and replacement Path retirement. Preparation validates the adapter
  locally; it does not establish that a provider node is reachable.
- Subscription usage is collected from `Subscription-Userinfo`; an explicit
  `PathChord-Traffic-Multiplier` extension supplies billing metadata. Cache,
  node queries, the console, and Path economics consume the metadata. Unknown
  statistics stay unknown; expiry is not a quota reset timestamp.
  Malformed optional total/expiry values do not erase valid upload/download
  counts. Explicit billing multipliers remain available independently of usage,
  and missing usage counts are null rather than fabricated zeroes.
- `/metrics` exposes bounded aggregate Prometheus gauges for runtime, node
  health, Path quality, and observed Stream byte/retransmission totals through
  the optional Web Gateway's existing authentication, Origin, and capability
  checks. JSON metric queries and SSE remain available.
- DNSRuntime supports local, Transit, Egress, and blocked routes, Hickory
  parsing, same-upstream TCP fallback for truncated UDP replies, positive and
  negative TTL cache, inflight/size/time limits, protected endpoint output,
  and Session UDP integration.
- Local control uses one canonical management envelope over Unix socket and
  Windows Named Pipe. The server has bounded supervised concurrency, owner /
  Administrators / SYSTEM Named Pipe ACLs, and remote-client rejection.
  Egress enrollment and authorization mutations are transactional, durable,
  generation checked, audited, idempotent, and cleanup-aware.
- FreeBSD listener configuration accepts HTTP forwarding/CONNECT and
  SOCKS4/4a/5 CONNECT plus SOCKS5 UDP ASSOCIATE with `platform: freebsd` or
  host-resolved `any`. Configuration and
  runtime preflight reject FreeBSD TPROXY, REDIRECT, and TUN before resource
  creation. The CLI and default dispatcher identify FreeBSD separately from
  Linux; system-proxy mutations return `UNSUPPORTED_OPERATION`, and status
  reports `platform_effect: unsupported`. The native `tun-rs` device dependency
  is excluded from FreeBSD builds.
- Ingress control state uses SQLite transactions, durable audit/idempotency,
  node/subscription snapshots, refresh queues, and notify-based configuration
  reload with atomic compiled-policy replacement and restart-required checks.
- The optional authenticated REST/SSE Web Gateway and embedded operations
  console use the same dispatcher as local control. It has bounded requests,
  SSE replay/backpressure, bearer/origin checks, target redaction, and the
  documented query/mutation registry. Egress authorization routes are mounted
  only on the Egress-owned dispatcher; Ingress intentionally omits them.
  Ingress exposes listener and resource events, authenticated Egress reports,
  subscription refresh state, structured reload diagnostics, and replayable
  management responses. Subscription URLs are redacted in read views.
  SSE rejects missing capabilities before opening the stream and closes failed
  gap recovery without publishing a partial snapshot or advancing its cursor.
- Connection observations preserve every admitted live record and keep at most
  1,024 terminal history records. At the 16,384-record safety bound, only terminal
  history is evicted; fixed resource-limit reasons remain queryable as degraded
  observation state. HTTP, SOCKS, and Mixed runtimes share a platform admission
  allowance in addition to their local limits, so connection churn cannot
  exhaust history and terminate Ingress.

## Platform and explicit-listener validation

- The deployment guide and example configurations cover direct,
  subscription, and authenticated Egress use. Separate CLI-process smoke
  validation covers key generation, enrollment, HTTP Transit, Mixed HTTP, and
  Session UDP forwarding. A 300-second explicit-listener failure/restart soak
  and the selected cross-machine protocol matrix both passed; neither represents
  production WAN performance or deployment evidence.
- Native Windows 11 Pro 26H2 QEMU coverage passed 52 staged executable groups:
  1,075 tests passed, zero failed, 117 external-peer/explicit host child-entry
  fixtures were ignored, and no executable timed out. HTTP/CONNECT,
  SOCKS4/4a/5, Mixed and SOCKS5 UDP exercised native Windows sockets, including
  authentication, IPv4/IPv6/domain resolution, bounded resources and shutdown.
  Three formerly unstable ordering/timeout/watcher cases also passed ten
  repeats each. The [current Windows report](changes/archive/2026-11-18-validate-native-platforms/research/2026-11-18-windows-fix-validation.md)
  records source/artifact hashes and the reusable prepared snapshot; the
  [first failed run](changes/archive/2026-11-18-validate-native-platforms/research/2026-11-17-windows-qemu-validation.md)
  remains historical evidence.
- Linux TPROXY/REDIRECT/TUN and optional TC/eBPF ownership, IPv4/IPv6 forwarding,
  rollback, crash recovery, foreign-object preservation and fallback passed a
  disposable native-kernel QEMU matrix; see the evidence below. The development
  host kernel could not run the full matrix because its nft TPROXY module does
  not match the running kernel.
- Windows Secure Boot and TPM readiness were verified before the cold snapshot.
  The explicit native WinINet host fixture now passes apply/refresh, exact
  prior registry type/byte restoration, absent-value restoration, forced-kill
  journal recovery and restart. The saved `REG_EXPAND_SZ` type is reapplied
  after WinINet notification before deleting the journal. The ordinary-user
  Named Pipe ACL and host watcher phase also passed using an SCM-launched
  nonadministrator Users account: the daemon owner SID matched the owner-token
  probe, administrators retained access, an unrelated ordinary user was
  denied, and valid, invalid, in-place and atomic configuration changes had the
  expected visibility.
- The FreeBSD 15.1 QEMU guest completed the native listener/control workspace
  suite and selected-role Egress permission/signal checks. Both FreeBSD role
  packages also passed native `pkg` creation, service, upgrade, rollback,
  uninstall and explicit replacement checks; see the single-role package report.
- Process metadata is best-effort: Linux uses bounded procfs reads and the
  non-Linux platforms use the safe `netsock` native socket/process providers.
  Process IDs and executable names are returned where permissions allow;
  user/group identifiers remain unknown when the platform API does not expose
  them.
- A 300-second explicit-listener Path/provider failure and restart soak passed;
  the exact matrix and resource peaks are recorded below.

## Shared implementation gaps

- Aggregate Egress wire accounting still needs prolonged load and
  cross-machine validation.
- Congestion-window, incremental-capacity, and scheduling-overhead measurements
  are optional scheduler inputs. No platform source supplies them by default;
  they remain unknown rather than being inferred from idle throughput.
- Subscription enable/disable/delete and source replacement use a control/data
  plane visibility barrier. Successful mutations block new selection before the
  worker drains old imported nodes; stale refreshes and publications are
  rejected by the control generation and full source specification. The worker
  still performs physical draining asynchronously, and an update that changes
  a source with an in-use node may wait for that node before promoting the new
  adapter. SSE recovery snapshots are assembled from bounded resource queries
  rather than a single atomic cross-resource transaction.
- Production monitoring rollout and probe/autoscaler calibration remain
  validation work. Quantumult X provider validation falls outside the
  v0.1.0 acceptance matrix. The Windows native platform and package matrices are
  complete for the recorded Windows build and fixture versions.
  SSR, SOCKS4/4a outbound and other unregistered protocols stay explicitly
  unavailable. The QEMU
  cross-machine adapter matrix is complete for its selected peer, protocol and
  network conditions; it is not WAN or production deployment evidence.
- The authenticated Prometheus endpoint exports aggregate Egress configured,
  effective, current-wire-rate, replication-allowance, denied-admission, and
  stale-report gauges from the same observation snapshot. The local Docker
  deployment under `monitoring/` now runs Prometheus and Grafana with a bearer
  token scrape, recording rule, alert rules, provisioned datasource, and
  dashboard. `scripts/monitoring-smoke.sh` performs a real scrape and checks
  the Prometheus and Grafana APIs; snapshot byte totals remain declared gauges,
  not lifetime counters.
- The 2026-11-17 local Docker baseline recorded the standalone Path autoscaler
  defaults (`min=1`, `max=4`, scale-out 8000 bp, scale-in 3500 bp, samples
  3/3/6, cooldown 30 s). Ingress Session pools now use the 256-Path runtime
  ceiling described above. The recorded NodeProbePolicy defaults were a 30 s
  interval, 5 s timeout, concurrency 8, window 32 and batch 128. The smoke uses a smaller
  one-second probe policy, observes a real `up` RTT sample, and verifies the
  authenticated observation snapshot. These are deployment regression values,
  explicitly not production capacity or SLO measurements.
  The loopback probe reported `0 ms` after integer-millisecond rounding; this
  confirms probe publication and has no WAN latency meaning. All seven
  deterministic autoscaler tests pass.
  Third-party policy groups, rules, and scripts are not imported as PathChord
  policy.

## Deferred work

- Linux transparent and TUN forwarding, TC/eBPF interception, route ownership,
  foreign mark/filter preservation, crash recovery and ordinary TPROXY fallback
  have passed the disposable QEMU kernel matrix. Route cleanup remains journal
  owned. Windows TUN evidence appears under Client feature alignment.
- Protocols outside the registered native set remain
  unavailable with node diagnostics. Further native implementations need
  protocol-specific interoperability fixtures.

## Validation evidence

The 2026-12-14 dependency refresh rebased the local rustls patch on 0.23.49.
Path connections still require X25519MLKEM768. The REALITY decoy test servers
offer X25519 and X25519MLKEM768 so the classic and hybrid Chrome handshakes
reach certificate verification. A P-384 HelloRetryRequest remains fatal for
REALITY. All seven normalized ClientHello captures matched after the Go
dependency refresh. The three Go fixtures passed module verification, build,
`go vet` and `govulncheck`. The sing-box peer remains at 1.14.7.

On Linux, all 1,384 default workspace tests and all 115 ignored tests passed
in separate runs, including the worker benchmark, OpenSSL ticket resumption,
the independent Gecko relay, TUIC UDP over Stream and the sing-box and Xray
REALITY handshakes. The CLI interaction tests ran with the host's
`/run/pathchord` sockets hidden in a private mount namespace.

Cargo Audit and Cargo Deny passed the advisory checks. The Linux role
binaries passed artifact isolation, HTTP forwarding and SOCKS5 UDP echo
checks. A disposable Prometheus 3.17.0 and Grafana 13.4.0 stack passed the
scrape, alert and provisioning checks with the updated Ingress binary.

The 2026-12-05 local v2 prototype exercised application-triggered stateful TLS
ticket issuance in vendored Rustls. In-memory Rustls peers consumed tickets
from repeated batches and issued new tickets after resumption. An OpenSSL
4.1.0 client resumed against Rustls over loopback with X25519MLKEM768 using a
ticket sent after the first handshake. The fixtures cover the
provider interface with a test certificate. Additional local tests cover
v2 framing with fragmentation, coalescing and truncation, resumption-only
handshake rejection, and Egress ticket inventory expiry, atomic consumption
and invalidation. In-memory Rustls tests cover mutual ML-DSA-65 public-key
pinning, rejection of an unenrolled key in either role and ticket resumption
under both v2 cipher suites. An in-memory harness exchanges the protected
attach frames, installs the resumed Path in both Session actors, closes the
original Path and exchanges TCP data on the surviving Path. Both daemons
load tagged ML-DSA-65 identities and apply the existing authorization check
to public-key fingerprints. A local process run with two independent HTTP
Transit Proxy fixtures replaced all three original Paths while preserving
the SessionID and TCP Stream. Ten successive rotation steps exposed one
bootstrap ClientHello and 22 distinct join ticket identities. The same run exercised authorization
withdrawal, final Path loss and endpoint restart. A separate in-memory test
dropped all client-side tickets and verified replenishment while a Stream
remained live. Ingress can batch protected admission with already-emitted
reliable retries on normal joins. Recovery after suspension waits for readiness. Local tests cover rejection before
dispatch, an unobserved confirmation followed by retry, identical TCP
offsets, and exclusion of UDP datagrams from the retry batch. Both orders
of the final Path race were tested, with ticket invalidation owned by
the Session actor. The local two-daemon run passed rotation, revocation
and restart. A later local run staged and promoted an Ingress fingerprint
while both credentials held live Sessions, verified cleanup of the old
Session and kept traffic flowing on the replacement. It also restarted
Egress with a replacement identity and confirmed fresh traffic through the
staged Egress pin and retained authorization database.

The [TLS v2 transcript corpus](../crates/pathchord-path/tests/fixtures/tls-v2/README.md)
contains a bootstrap handshake, its issued ticket and the corresponding resumed
join for each cipher suite. On 2026-12-10 the Linux integration test reproduced
the captured handshake bytes, verified both role signatures and the ticket
identity, and checked rejection of altered signatures and unknown tickets.

The 2026-12-07 release matrix built all three role binaries on all eight
targets. TLS tests loaded provisioned ML-DSA-65 PEM credentials and ran
mutual authentication and resumption on native Windows x86_64 and both
macOS architectures. The TLS test executable compiled and linked for
Windows ARM64, the three Linux musl targets and FreeBSD x86_64. The
verification-only run skipped package publication.
[Release matrix run](https://github.com/PathChord/PathChord/actions/runs/47726104487)

Before v1 retirement, a Linux debug-build smoke comparison returned 32 MiB over a single
echo Stream per profile. For v1 the sample recorded 0.59 MiB/s and 2,307.84
combined role CPU seconds per returned GiB. For v2 it recorded 0.84 MiB/s
and 690.24 CPU seconds per returned GiB. The synchronous echo fixture and
one sample per profile measure this workload only.

The 2026-12-07 Linux debug-build benchmark timed the first echoed TCP byte
from the first carrier becoming available. Each condition used three local
HTTP relays and 12 fresh Sessions. Replacement CPU was measured by cutting
two relays while a surviving Path kept the Session live. The delay fixture
adds 20 ms per forwarded chunk in each direction.

| Profile | Relay chunk delay (ms) | First echo p50 (ms) | First echo p95 (ms) | Combined CPU per replacement Path (ms) |
| --- | ---: | ---: | ---: | ---: |
| v1 | 0 | 271.38 | 309.70 | 38.61 |
| v1 | 20 | 432.84 | 458.27 | 37.50 |
| v2 | 0 | 287.97 | 400.53 | 31.11 |
| v2 | 20 | 439.67 | 592.13 | 31.67 |

The v2 run reused Egress TLS configuration within each authorization
generation. VM, native release-target and deployed-network measurements
remain pending.

A subsequent QEMU/KVM acceptance run used independent Alpine 3.24.4
Ingress and Egress guests with Linux 6.18.66 over private socket-backed
Ethernet. It staged Linux x86_64 GNU debug binaries with a guest-local
glibc loader. Four overlapping rotations through two independently
interruptible HTTP Transit Proxies replaced all three original Paths
while preserving the Session and the TCP Stream. With both relays blocked,
the old Stream and Session closed. Restoring the relays established a new
SessionID and restored traffic. Revoking the Ingress credential closed the
replacement Stream and retired its Session. This run covered functional
acceptance.

The 2026-12-03 dependency refresh passed the Cargo advisory check, the
Windows GNU cross-check, and all 13 strict OpenSpec validations with
OpenSpec 2.3.0. Linux Clippy and role binary builds passed. The workspace
suite passed 1,197 tests with 118 ignored, and its one CLI startup timeout
passed on an isolated rerun. The Prometheus 3.16.0 monitoring smoke passed,
including Grafana provisioning and the metrics-missing alert. A disposable
3.13.5 Prometheus volume retained historical samples and continued scraping
after upgrade to 3.16.0.

The 2026-12-02 dependency refresh moved Noise and Transit to one
`x25519-dalek` 3.0.0 and `curve25519-dalek` 5.1.0 chain, removing the
versions flagged by RUSTSEC-2026-0620. Cargo deny reported no advisory or
yanked-version findings. All 19 Noise tests passed, including the frozen
handshake vector. The rustls 0.23.47 refresh and Quinn integration passed
seven OpenSSL 4.1.0 interoperability tests for ECH, ALPS, and record limits.
Clippy and role binary builds passed on Linux, and the full workspace rerun
passed 1,198 tests with 118 ignored. Cross-checks passed for x86_64 Windows GNU,
FreeBSD, and Linux musl. The sing-box 1.14.7 matrix passed all 70 cases on rerun,
and the Mihomo, Xray, and V2Fly suites passed. The three Go fixtures passed
`govulncheck`, and seven normalized uTLS ClientHellos matched the captured
fixtures. OpenSpec 2.2.0 passed strict validation under Node.js 26. The
configuration examples and the Prometheus and Grafana Docker smoke passed.

The 2026-11-28 documentation and CLI verification on Linux passed 1,163
workspace tests with 118 ignored. A local Ingress and Egress completed
enrollment, returned JSON status and produced separate diagnostic exports for
the two roles. Markdown lint passed for 41 files. The role configuration
validator accepted seven shipped examples and both complete configuration
examples from the English and Chinese specifications.

On 2026-11-28, Rust 1.100.1 built both role daemons and `pathchordctl` on
Linux. That earlier workspace run passed 1,162 tests with 118 ignored. The refreshed
lockfile includes `hickory-proto` 0.26.4. `cargo audit` checked 457 packages
with zero findings. All workspace targets passed cross-checks for x86_64
Windows GNU, FreeBSD and Linux musl. The uTLS and Gecko test tools use Brotli
1.3.0 and `klauspost/compress` 1.20.5. Both built with Go 1.27.4.
`govulncheck` found no reachable advisories, and all seven normalized uTLS
ClientHellos matched the captured fixtures.

The sing-box 1.14.6 suite passed 70 tests, including the independent Gecko
relay. Direct TCP and UDP round trips passed with fixed 1452-byte Gecko
datagrams. Three direct handshakes timed out at 2048 bytes, while the
independent relay exchanged datagrams of that size. The Mihomo 1.19.34,
Xray 26.11.9 and V2Fly 5.53.0 suites passed all 22 tests.

The local Docker smoke used the new Ingress binary with Prometheus 3.13.5 LTS
and Grafana 13.3.2. The authenticated scrape reported `up=1`, the missing
target alert fired after Ingress stopped, and Grafana queried the provisioned
data source and loaded the dashboard. A separate volume upgrade preserved a
Prometheus 2.55.1 sample timestamp and a Grafana 11.3.0 folder UID and title.

On 2026-11-28, native packages resolved their version from the Cargo
workspace or a CI override. Local Debian and Arch package metadata contained
`0.1.1-1` for the checkout and `0.1.2.7-1` for the explicit override.
Version-resolution checks run on pushes and pull requests.

On 2026-11-28, Linux regressions verified that a pending Egress target dial
occupies the last admission slot, that CNAME-bearing NXDOMAIN responses need
an SOA and expire with the cached records, and that a SOCKS5 UDP association
learns the source port only after validating the datagram. The release workflow
pins one source commit for all binary and native-package builds.

The AnyTLS regression suite exercises the production Session reader, including
a PUSH buffered behind SYNACK, peer FIN without a reciprocal FIN, idle
heartbeat replies, and idle peer EOF. A Linux sing-box 1.14.4 fixture permits
one TLS carrier and verifies sequential TCP and UoT UDP round trips on it.

On the 128-Path Linux loopback fixture, traces captured two stalled CONNECT
requests transmitting the unacknowledged control 18 and 19 times, respectively,
on one Path per request. In a separate delayed-delivery run, carrier writes
completed in under 1 ms, while Egress decoded the first two records about
six seconds later with its reader queue full. Required retries now rotate
across available Paths even with zero
optional replication budget. A two-Path regression delays delivery on one
carrier and verifies a single target dial and successful echo on recovery.

Path refill starts up to 16 simultaneous handshakes within the existing pass
deadline. Path owners watch carrier attachment and retirement. The Session
actor processes up to 16 queued reader events per turn, samples global Egress
status once per reporting tick, and retries an outstanding heartbeat before
adding another probe. A delayed-ACK regression checks retransmission and
cumulative acknowledgement. The final 128-Path TCP/UDP fixture passed four
runs in concurrently running pairs and four more with each pair pinned to one
logical CPU. All runs retained the original three-second CONNECT deadline.
The Linux workspace run for those stress-test changes passed 1,162 tests
with 118 ignored.

On 2026-11-27, the AnyTLS official-v2 Session reuse implementation passed
its codec and adapter tests, and its TCP plus UoT v2 interoperability test
passed against sing-box 1.14.4 and source revision `491b845`. The implementation
uses one active Stream per Session, a shared TCP/UoT idle pool capped at eight
Sessions, 60-second idle reaping, default padding, and node-level padding
updates for later Sessions. The workspace rerun passed 1,152 tests with 118
ignored, except for one concurrent 128-Path stress test that passed when rerun
isolated. Clippy, formatting, OpenSpec strict validation, paired requirement
checks, and git diff checks passed.

On 2026-11-27, the Transit conformance fixes passed the Linux workspace suite
(1,152 passed, 118 ignored) after building the service binaries and rerunning
with two test threads. The separate-process CLI smoke test also passed in
isolation after a startup timeout in the preceding workspace run. The complete
sing-box suite passed 69 cases each against 1.14.4 and `491b845`. After the
final HTTP/1 CONNECT response changes, its targeted case passed against both
peers. Regression tests cover ordinary UDP routing, Egress DNS admission,
partial Trojan UDP reads, Shadowsocks 2022 session rotation, VMess carrier
errors, and subscription and TLS preparation. See the
[baseline audit](changes/archive/2026-11-17-support-sing-box-dae-transit-protocols/research/2026-11-26-transit-conformance-audit.md).

On 2026-11-26, the Transit protocol fixes passed the Linux workspace suite
(1,132 passed, 118 ignored). The focused sing-box matrix passed 20 cases each
against release 1.14.4 and source revision `491b845`, built with `with_quic`
and `with_utls`. It covers Hysteria2 HTTP/3 lifetime after authentication,
TCP tail delivery on close, UDP port hopping, AnyTLS TCP and UDP, and the
SOCKS5, Shadowsocks, and TUIC UoT callers. Local regressions cover AnyTLS
rejections and partial frames, VMess credential aliases, and rejection of
Trojan-Go Shadowsocks encryption over original TCP.

On 2026-11-23, the Transit subscription test suite passed 96 tests on Linux,
including import replay of six sanitized excerpts from one supplied
subscription. The excerpts cover inline Clash, versioned SIP008, sing-box,
Base64 URI lists, Surge and Loon. The supplied endpoint returned HTTP 403 for
Quantumult X. A fixture based on the Mihomo documentation exercises HTTP
provider expansion and credential origin boundaries. Separate provider tests
exercise fetch budgets. See the
[provider acceptance matrix](changes/archive/2026-11-23-validate-provider-and-runtime-reliability/research/2026-11-17-acceptance-matrix.md#supplied-subscription-probe).

Privileged Linux platform validation completed on 2026-11-17 in Alpine 3.24.4,
x86_64 QEMU/KVM with Linux `6.18.63-0-virt`, iproute2/TC 7.0.0, nftables 1.1.6
and bpftool 7.8.0. The final run passed 21/21 result groups, including TPROXY
IPv4/IPv6 TCP and 4096-byte UDP, REDIRECT IPv4/IPv6 TCP with explicit UDP
rejection, real TUN IPv4/IPv6 TCP half-close and fragmented UDP, route journal
rollback/recovery, eBPF IPv4/IPv6 forwarding, foreign-mark preservation, pin
ownership, crash/restart cleanup, occupied-priority rejection and explicit
TPROXY fallback. Guest namespaces were removed after the run. The development
host kernel is `7.2.15-zen1-1-zen` and lacks a matching `nft_tproxy` module, so
the full privileged matrix ran against the guest kernel and did not modify host
routes or firewall state.

Reproduction: `cargo build --locked --release --target x86_64-unknown-linux-musl --bin pathchord-ingressd --bin pathchordctl`, then
`python3 scripts/test-qemu-linux-platforms.py --cache /data/pathchord-qemu/linux-rootfs --output /data/pathchord-qemu/runs/linux-platforms --apk-address 146.75.114.132`.
The source revision was `9caf37278a61e28c6c5c1669eb793eb2b5ba33df` with a
dirty worktree. The Ingress binary SHA-256 was
`186a5dd8c8f47336ed72a6d7ce30b2f622bd50e627b66d3f42d8ab90ae9db647`. Exact
guest/tool versions, all result groups and source/APK/log/pcap hashes are in
[the machine-readable manifest](changes/archive/2026-11-18-validate-native-platforms/research/2026-11-17-linux-kernel-validation.json);
full behavior and implementation findings are in the adjacent Markdown record.

The explicit-listener reliability soak ran for 300.24 seconds over 12 cycles,
with eight injected failure classes repeated 12 times each. It completed 3,122
Path and 5,877 provider 8192-byte echo exchanges. All 577 Path and 122 provider
interruptions occurred during intentionally destructive churn/restart/revoke
or node-drain windows; retained-provider, parse/DNS/reload and stable windows
had no extra failures. Peak file descriptors were 17/20/18 and RSS was
17.1/50.1/52.0 MiB for Egress/Path-Ingress/provider processes. Detailed
per-cycle evidence and its limits are in the
[runtime reliability report](changes/archive/2026-11-23-validate-provider-and-runtime-reliability/research/2026-11-17-runtime-reliability.md).

Native FreeBSD validation completed on 2026-11-17 in FreeBSD 15.1-RELEASE,
amd64, under QEMU/KVM. The 51 native test executables passed 1,083 tests with
zero failures and 118 external-peer tests ignored. The suite includes native
dependencies, SQLite, HTTP/CONNECT, SOCKS4/4a/5, Mixed, UDP, authentication,
IPv4/IPv6, configuration watching, process metadata, control and shutdown. It
ran as the selected non-login `pathchord` account. A separate live Egress check
verified `0600` identity, SQLite database and control socket ownership/modes,
normal SIGTERM exit and socket removal. Source revision:
`9caf37278a61e28c6c5c1669eb793eb2b5ba33df`. The full per-executable, binary,
SDK, image and toolchain evidence is recorded in the
[FreeBSD validation manifest](changes/archive/2026-11-18-validate-native-platforms/research/2026-11-17-freebsd-native-validation.json).
The cached image for this run came from the official FreeBSD mirror and its
published SHA-256; `scripts/qemu_freebsd.py` now defaults future downloads to
the user-recommended CERNET mirror.

The FreeBSD run exposed and fixed a Kqueue watcher gap: writes made in place
were not observed when only the parent directory was monitored. The Ingress
watcher now observes source files and rearms file watches after atomic
replacement. Native tests cover in-place configuration/geodata changes and
file deletion/recreation.

Cross-machine Transit interoperability completed on 2026-11-17 between two
independent Alpine 3.24.4 QEMU guests, each running Linux `6.18.63-0-virt` on
the private socket-backed Ethernet network. The PathChord musl client talked to
the independent sing-box 1.14.4 server. Twenty positive cases covered VLESS
REALITY Vision, Hysteria2, TUIC, AnyTLS and VMess with IPv4/IPv6 peer endpoints,
IPv4/IPv6 targets, and baseline plus 10 ms one-way `netem` delay. Each case
verified 262,142 TCP echo bytes and 18,892 UDP echo bytes. Two negative cases
verified that unsupported VLESS gRPC parameters remain unavailable and retired
SSR does not register. The command, guest boot IDs, peer/client hashes,
source hashes and raw result hash are in the
[cross-machine protocol manifest](changes/archive/2026-11-23-validate-provider-and-runtime-reliability/research/2026-11-17-cross-kernel-protocol-validation.json).
This is isolated virtual-network evidence, not a real WAN or deployed-peer
result. The provider/import format matrix still lacks retained, anonymized
source-provenance examples for every document family; see the provider
[acceptance matrix](changes/archive/2026-11-23-validate-provider-and-runtime-reliability/research/2026-11-17-acceptance-matrix.md).

Single-role package and service lifecycle acceptance passed on Debian 12,
Alpine 3.24.4, Arch Linux and FreeBSD 15.1 for both Ingress and Egress
profiles. Each package contains only the selected daemon and `pathchordctl`,
uses one local non-login Unix `pathchord` account, and rejects the opposite role
without stopping or changing the installed service. Native lifecycle tests
covered service start/control, active upgrade, rollback, uninstall, explicit
role replacement, and sentinel configuration/identity/authorization retention.
FreeBSD Egress also verified a real enrollment record across restart and
preserved the actual identity/SQLite hashes on removal. Windows NSIS/PowerShell
native lifecycle acceptance passed for both roles in the prepared QEMU overlay;
the repaired helper and installer completed the full upgrade/rollback/uninstall
and role-replacement matrix. The historical first exit-code-2 run remains in
the [first Windows QEMU package report](changes/archive/2026-11-18-validate-native-packages/research/2026-11-17-windows-qemu-package-validation.md),
and the passing evidence is in the [final Windows package report](changes/archive/2026-11-18-validate-native-packages/research/2026-11-18-windows-package-final.md).
The [single-role package report](changes/archive/2026-11-18-validate-native-packages/research/2026-11-17-single-role-packages.md)
links the non-Windows per-profile evidence under `/data/pathchord-qemu/runs/native-packages/`.
The package fixture versions 0.1.0/0.1.1 use identical tested binaries and do
not establish cross-protocol-version or database-schema migration.

The current Linux workspace quality run on 2026-11-18 passed
`cargo fmt --all -- --check`,
`cargo clippy --locked --workspace --all-targets -- -D warnings`,
`cargo build --locked --workspace --bins`, and
`cargo test --locked --workspace --all-targets` (1,108 passed, zero failed,
118 ignored). Standard workspace runs keep
external peer cases ignored unless their pinned server binaries are provided;
the native peer matrices above were run separately. Clippy reports the existing
unused `netsock` manifest dependency warning.

The native platform, native package, and provider/runtime reliability
validation changes are archived. The mutually exclusive single-role package
model uses one Unix service account. The 2026-11-18 GitHub CI evidence includes
the dependency-advisory and external-core jobs. The local Docker monitoring
deployment is recorded separately below.

The [specification-alignment repair](changes/archive/2026-11-17-fix-spec-alignment-findings/) adds
regressions for connection churn beyond 16,384 completions, shared admission
across HTTP/SOCKS/Mixed runtimes, typed history limits, SSE authorization and
failed gap recovery, namespace-isolated configuration/selection/cache/control,
bounded owner filenames, invalid DNS reload recovery, admission timeouts at
five handshake stages, malformed authenticated frames with a surviving Path
and Stream, capability negotiation and TCP/UDP admission, target failure
classification, drain deadlines, random RequestID replay, native UDP options,
credential aliases, failed provider budgets, and independently optional usage
facts. These are local deterministic or loopback checks; they do not establish
new native-host, cross-machine, or prolonged-soak evidence.

A prior repair workspace run passed 671 tests with zero failures and ten existing
external-peer tests ignored. A separate CLI-process check completes 16,500
loopback CONNECT flows while Ingress remains running, then shuts it down
normally. Workspace Clippy and formatting checks pass. All-target workspace
checks passed for Windows GNU and FreeBSD x86_64; the FreeBSD check used the
existing SDK/compiler wrappers described below and does not execute native
FreeBSD tests. That prior repair run's strict OpenSpec validation passed all 23
items, and its local documentation links, anchors, and bilingual structural
identities passed validation.

The 2026-11-17 protocol acceptance rerun passed the applicable independent
peers and local control paths. sing-box 1.14.4 passed the native AnyTLS,
Hysteria2, TUIC, Reality/VLESS, VMess, HTTP, HTTPUpgrade, gRPC, WebSocket
early-data, QUIC, SOCKS5 UDP-over-TCP, Shadowsocks UDP-over-TCP, VLESS
packetaddr, multiplex, padding, and TLS-fingerprint cases. Mihomo 1.19.34,
Xray 26.11.9, and V2Fly 5.53.0 passed the external-core cases; Xray Vision and
gRPC, V2Fly Meek and legacy VMess `alter_id`, and the corresponding TCP/UDP
flows were exercised. Trojan-Go 0.10.6 passed original/WebSocket, encrypted
WebSocket, gRPC and HTTPUpgrade cases. v2ray-plugin 1.3.2 passed WebSocket/TLS,
mux, UDP-over-TCP, wrong-password, and TLS/path rejection cases. Upstream
simple-obfs HTTP/TLS passed with AES-256-GCM, and an independent sing-box
AES-192-GCM server passed the custom cipher TCP/UDP obfs case.

Subscription import, provider expansion, cache fencing, prepared-adapter
selection, credential redaction, Ingress subscription control, CLI observation,
and restart tests passed. A sing-box `detour`/route reference remains
unavailable with its private document retained and no direct fallback. This
is the deliberate proxy-chain boundary for the current change; PathChord does
not resolve third-party route graphs.

Earlier recorded checks include:

```text
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --all-targets
cargo deny --all-features --locked check advisories
cargo check --locked --workspace --all-targets --target x86_64-pc-windows-gnu
cargo check --locked --workspace --all-targets --target x86_64-unknown-freebsd
cargo build --locked --bin pathchord-ingressd --bin pathchord-egressd --bin pathchordctl --target x86_64-unknown-freebsd
git diff --check
```

The full workspace test run covers protocol, policy, TLS, Path, Transit,
Ingress, Egress, CLI, real loopback Egress/Ingress TCP and UDP paths, platform
fakes, route rollback, TUN packet flows, Web REST/SSE, persistence, reload,
subscription normalization, and fault/retransmission cases. The dependency
graph contains no `paste` package. `netsock` 0.9.0 uses the updated Netlink
dependency line directly, so PathChord no longer carries a local
`netlink-packet-utils` compatibility patch. The workspace lockfile passes the
CI advisory check with `cargo-deny` 0.22.2.

Cargo 1.100 reports an unused `netsock` dependency on Linux because the native
provider uses it only on non-Linux platforms. Its dependency declaration stays
unconditional. The current `netsock` dependency is selected only for the
non-Linux native process metadata provider.

The Linux workspace run passes every non-ignored workspace test. The normal
Transit unit run does not require an external proxy executable and leaves the
reference-peer tests ignored. With
`PATHCHORD_TEST_SING_BOX` pointing to the external sing-box 1.14.4 binary,
`scripts/test-with-sing-box.sh` ran all seven ignored protocol tests
successfully: VLESS/Trojan, VMess TCP/TLS/WebSocket/UDP, AnyTLS TCP/UDP,
Hysteria2 TCP, TUIC TCP, and Reality/VLESS. The Reality/VLESS fixture now uses
the `xtls-rprx-vision` flow and passes. The binary is a test-only peer and
is not part of the PathChord runtime or dependency graph. Each fixture starts
sing-box with an inbound server and exercises the PathChord native Transit
adapter as the client; the compatibility direction is intentional.
The worktree's Xray 26.11.9 Vision fixture passed twelve cases, including both
flow names, large bidirectional TCP, multiple XUDP datagrams, the UDP/443
switch and real inner TLS with DIRECT in both directions. A fragmented TLS 1.3
case checks the client DIRECT command at the peer, and a TLS 1.2 case verifies
that the client retains the outer TLS transport.
Xray Vision interoperability also verifies the initial VLESS request and
outbound TLS ClientHello share a padded outer TLS record. A server-first idle
case verifies the bounded empty-padding frame, including when the caller does
not poll the returned connection.
REALITY Chrome 133 was compared with dae's uTLS 1.8.2 ClientHello and tested
locally against Xray 26.11.9 and sing-box 1.14.4, including both key shares,
concurrency, trusted-decoy retry boundaries and Brotli decompression. One
Xray decoy retry timed out in a combined run; eight single and five combined
subsequent runs passed, and the original timeout remains unexplained.
The iOS 14, Safari 16, Edge 85 and QQ 11.1 ClientHellos were compared with
dae/uTLS and exercised against a local sing-box REALITY server. Their classic
X25519 shares cannot authenticate to Xray 26.11.9, which requires a hybrid
share; the Xray fixture confirms the adapter stops at the trusted decoy and
sends it no VLESS data. QQ and Chrome explicitly reject their respective ALPS
responses, as verified by a synthetic OpenSSL peer. Ordinary TLS supports
P-256/P-384 HelloRetryRequest; REALITY rejects that retry explicitly.
Firefox 120 was compared with dae/uTLS, tested against sing-box REALITY and
ordinary TLS peers, and exercised both independent key shares. OpenSSL tested
directional record-size limits and invalid extension handling. Xray's hybrid
share requirement and sing-box's P-256 REALITY decoy path reject safely without
forwarding VLESS data. Some sing-box REALITY handshakes timed out. A captured
failure and a controlled test established one cause: sing-box 1.14.4 waits
when the decoy's third TLS record is exactly 512 bytes. With the same
certificate and key, a valid 513-byte record completes the handshake and Vision
round trip. The ordinary fixture uses a longer test certificate, and a separate
boundary regression preserves this peer limitation. Whether a given real
server's decoy produces the affected record layout is not established; see the
[decoy record investigation](changes/archive/2026-11-17-support-sing-box-dae-transit-protocols/research/reality-decoy-record-boundary.md).
Android 11's TLS 1.2 ClientHello was compared with dae/uTLS and exercised
against sing-box and Xray over VLESS TCP/UDP. TLS 1.3-only peers and selections
of advertised but unsupported legacy ciphers fail explicitly.
The sing-box Hysteria2 fixture exchanged fragmented 4096-byte UDP datagrams in
both directions and exercised TCP and UDP IPv6 targets.
Custom Gecko packet sizes from 700 through 1452 bytes passed against a local
sing-box 1.14.4 server. A 2048-byte setting passed TCP and UDP with an
independent sing-quic Gecko relay in front of a plain Hysteria2 server. The
sing-box 1.14.4 client and server both timed out when configured for fixed
2048-byte Gecko packets; its QUIC receive buffer is 1452 bytes, so this peer
combination cannot establish a successful 2048-byte interoperability claim.
An independent sing-box 1.14.4 matrix exercised Hysteria2 numeric and `auto`
upload negotiation, TCP and UDP with Salamander and Gecko, and UDP across two
port-hopping relays with BBR and Brutal. With a local relay adding 10 ms in
each direction, a 512 KiB upload at a negotiated 1 Mbps took 4.22 seconds
without injected loss and 4.29 seconds with controlled loss and reordering;
the latter observed 40 QUIC losses and delivered the full payload. At roughly
0.4 ms RTT, the corresponding loopback transfer took about 9.4 seconds, showing
that the window and ACK timing can limit throughput at very short RTTs. These
are local measurements, not WAN or deployed performance evidence. A separate
copy of the patched Quinn crate passed 305 upstream library tests and two
additional delayed ACK/loss switch tests; the sing-box TUIC fixture also
passed with cubic, NewReno and BBR. See the
[Brutal pacing investigation](changes/archive/2026-11-17-support-sing-box-dae-transit-protocols/research/2026-11-16-hysteria2-brutal-pacing.md)
for the setup and its limits. A controller switch without a later application
write and live QUIC path migration/reset have not been independently verified.
The sing-box HTTP transport fixture covers VLESS and VMess over HTTP/1.1 and
TLS/HTTP2, and Trojan over TLS/HTTP2, with large TCP and repeated UDP payloads.
It also rejects incorrect paths and Host values; separate local peer tests
verify request headers, coalesced bytes and HTTP/2 rejection.
The sing-box V2Ray QUIC fixture covers VLESS, VMess and Trojan TCP/UDP,
half-close, custom ALPN and TLS rejection cases. Local QUIC tests also cover
connection reuse, cancellation, IPv6, address fallback and reconnection.
SOCKS5 UDP-over-TCP v1/v2 completed authenticated TCP and UDP against sing-box,
including IPv6, TLS and certificate rejection. Standard HTTP CONNECT passed
sing-box; the optional path and Host override passed an independent Go peer,
while sing-box's inbound cannot route its own path-form CONNECT. VMess AEAD
padding and authenticated-length combinations passed TCP/UDP against
sing-box. V2Fly Meek passed VLESS/VMess TCP/UDP over HTTP/1.1 and HTTP/2.
VMess XUDP and packetaddr passed sing-box TCP and IPv4/IPv6 UDP tests across
the supported body security modes and AEAD framing options. XUDP also retained
remote DNS for hostname targets; packetaddr rejects hostname targets.
VLESS packetaddr also passed sing-box TCP and IPv4/IPv6 UDP over plain, TLS
and non-Vision REALITY. Xray 26.11.9 did not respond to its packetaddr UDP
requests; Vision with packetaddr is rejected during preparation.
h2mux and yamux passed independent sing-box SS, VLESS, VMess and Trojan TCP/UDP
tests, including both Vision flow variants, connection reuse, isolated stream
errors, UDP close and existing-stream draining after subscription revocation.
Four additional sing-box cases exercised required multiplex padding for both
protocols across those nodes and reuse; local tests cover padding
fragmentation, cancellation, truncated frames, bounded records and independent
read/write wakeups. Vision tests separately cover request, DIRECT and raw
transport wakeups, cancellation and errors after a frame is accepted.
Six additional smux cases passed against sing-box 1.14.4, covering SS, VLESS,
VMess and Trojan TCP/UDP, both Vision flow variants, padding, connection reuse,
and an existing stream after subscription revocation. The FIN case confirmed
that a target's response after receiving EOF was not delivered, so the result
does not establish TCP half-close compatibility. Local smux tests cover receive
budget isolation and partial-allocation accounting, cancellation, stalled and
slow buffered I/O, and the shared deadline after the last stream is released.
The local Ingress fetched the supplied provider using `clash.meta` and imported
32 VLESS nodes with no configuration diagnostics. Eight different servers were
then checked anonymously: seven returned a trusted decoy certificate without
a matching REALITY proof and one failed TLS; the same eight nodes produced no
HTTP response through Xray. A locally built Ingress established one direct
IPv6 Path to the existing `egress-jp-1` and received HTTP 200 through it. With
the same temporary enrollment and subscription nodes as Transit, all 32 nodes
imported but no Path became ready within 50 seconds. The temporary authorization
was removed; the existing authorization and Egress identity remain intact.
This does not establish a working provider-to-Egress Path or identify why those
nodes did not authenticate.
On 2026-11-16, a newly built local Ingress reached the existing Egress TCP
listener over IPv6 but did not establish a Path. A direct admission probe sent
the first Noise handshake and received a reset before any response. SSH local
forwarding was disabled on the VPS, so attempts to compare isolated Egress
processes through an SSH tunnel were inconclusive. The Egress public identity
file matched its private key; temporary authorizations and isolated servers
were removed. The cause is not established. A separate current-code local IPv6
Egress fixture completed the Noise Session and TCP echo. After the local idle
capacity fix, a locally built and signed Alpine APK was installed in an
isolated root on the VPS. Its packaged Egress was then started with the
existing identity and configuration: a local Ingress established a direct
IPv6 Noise Path and reached the VPS loopback SSH service. A second admission
also succeeded after more than ten seconds of idle time. The tested packaged
binary was promoted to the existing Egress executable path, and the temporary
root, test keys, package and authorizations were removed. An Egress-specific
OpenRC service was then started and enabled in the default runlevel; a further
direct IPv6 Path and SSH target exchange succeeded under that service. The
pre-existing unrelated OpenRC definition remains stopped. Subsequent attempts
through the configured public IPv4 `49742 -> 7443` mapping did not increase
the Egress listener's accepted-connection count; a VPS-local IPv4 connection
to port 7443 did. This is a mapping/network observation, not a protocol
interoperability result.
The current locally built Ingress also reached the VPS loopback SSH service
through a local independent sing-box Shadowsocks Transit and an IPv6 Noise
Path to the deployed Egress. The temporary enrollment was removed and the
existing authorization records were preserved. This exercises the Transit
and Egress chain without relying on provider node availability. Both the local
Linux development build and the locally cross-built x86_64 musl release build
passed this chain. A new temporary-key APK containing that musl build was
signature-verified and installed in a local Alpine 3.24 container, including
the service account, default configuration, both OpenRC scripts and manpage;
packaged Ingress and Egress also passed OpenRC start, control status and stop
after waiting for their sockets. This new package was not installed on the
VPS; the previous packaged Egress binary remains deployed there.
The final local validation APK is
`dist/alpine-final-validation-20261116/pathchord-0.1.0-r0.apk` with SHA-256
`e50ead1acd5eec89252186fc9a0c1092cee83452ad789b7387cb03b9339c9be7`; its
temporary signing key is not a release signing identity.
Both providers were also fetched through `clash.meta`, `sing-box`, and `v2rayN`
User-Agents. Each response imported the expected 32 or 65 proxy nodes without
configuration diagnostics; this is import evidence and does not prove network
connectivity. A first per-node local ordinary-proxy run, before the subsequent
ECH GREASE fix, obtained HTTPS 2xx through 54 of 97 Clash nodes using PathChord
and 39 using Mihomo; successful sets differed. After ECH GREASE and SCT
handling were corrected, a repeat against the same target returned HTTPS 2xx
through 76/97 nodes (15/32 from the first provider and 61/65 from the second).
Mihomo returned 2xx through 39/97 in that run; results differ by node and do
not establish that the remaining servers are all available. The four second
provider failures were three Shadowsocks nodes and one Hysteria2 node.
An additional no-Egress UDP run used SOCKS5 UDP ASSOCIATE and non-DNS STUN
transaction validation: PathChord received matching responses from 49 of 94
UDP-enabled nodes and Mihomo from 31; three Shadowsocks nodes had UDP
disabled and were skipped. Timeouts do not establish whether a node, target,
network route or client is responsible, so unresolved nodes remain under
investigation rather than being counted as protocol successes.
The x86_64 musl release binary and a locally signed Alpine APK were built on the
development host. Alpine 3.24.4 containers verified signature, install,
service-account creation, OpenRC start/stop and control sockets. The final APK
was also signature-verified and installed into a temporary isolated Alpine root
on `egress-jp-1`; its separate loopback Egress started and answered status.
The isolated root and uploaded package were removed, and the existing Egress
continued to run. This is package-host smoke evidence, not an upgrade/rollback
test or a successful provider-to-Egress Path. The temporary signing key is not
a release signing identity.
An independent local Shadowsocks-compatible server verified 15 legacy stream
methods with large TCP transfers and UDP; sing-box 1.14.4 verified `none`,
`plain`, three classic AEAD and three SS2022 methods. These are test-only
servers, and the unsupported legacy cipher and plugin matrix remains open.
An additional sing-box 1.14.4 matrix verified TCP and repeated UDP for `none`,
AES-128/192/256-GCM, ChaCha20-IETF-Poly1305, XChaCha20-IETF-Poly1305 and all
three supported SS2022 methods. A separate Mihomo 1.19.34 fixture verified
`xchacha20` TCP and UDP. The two newly added methods also completed TCP
exchanges through upstream simple-obfs 0.0.5 HTTP and TLS servers to their
respective independent Shadowsocks servers; UDP bypasses the TCP plugin.
The AES-192-GCM peer rejected a wrong password for both TCP and UDP. Local
fault tests exercised authentication failure, reflection and replay rejection,
fragmentation, cancelled short writes and TCP half-close. In a separate
upstream `obfs-local` plus `obfs-server` 0.0.5 test, the backend observed EOF
but its subsequent response did not return; the PathChord stream and adapter
half-close tests use peers that preserve the opposite direction.
The original v2ray-plugin server at commit `7d70ea7` passed eight SIP003 and
Clash WebSocket/TLS/mux combinations with large TCP and repeated UDP traffic,
plus credential, certificate and request rejection tests. Its reference
client/server combination does not return responses after TCP half-close; with
mux enabled the backend did not observe EOF in that test.
The worktree HTTPUpgrade fixture passed sing-box 1.14.4 VLESS and VMess over
plaintext and TLS and Trojan over TLS, including bidirectional large TCP and
UDP traffic and rejected Host/path cases.
WebSocket early data passes a sing-box 1.14.4 matrix for VLESS/VMess over
WS/WSS and Trojan over WSS, using path and header forms, large TCP writes and
UDP. The sing-box Trojan inbound rejects early-data limits below its 56-byte
password digest read; that peer-specific limitation remains visible.
VMess with AES-128-GCM, ChaCha20-Poly1305, AES-128-CFB, `none`, and `zero`
bodies passed 50 KB TCP and repeated UDP echo up to 4096 bytes against
sing-box 1.14.4; AES-128-CFB also passed TCP and UDP over WSS. VMess AEAD
response headers use AES-128-GCM regardless of the body method. UDP receive
preserves partially read response headers and frames across cancellation;
CFB matches the NIST CFB128 vector and rejects a corrupt record checksum.
Positive legacy VMess `alter_id` values 1 and 4 passed sing-box 1.14.4 and
V2Fly 5.53.0 TCP/UDP peers across the supported body modes. Response
authentication, continuous legacy CFB state and malformed-response errors have
deterministic regressions. A V2Fly 2048-byte UDP response remains peer-limited
in the recorded fixture, while 1024-byte bidirectional traffic passed.
The TUIC fixture also verifies both UDP relay modes with cubic, NewReno and
BBR against sing-box 1.14.4, including 4096-byte UDP packets fragmented and
reassembled in native DATAGRAM mode. Its distinct `udp_over_stream` extension
also passed TCP and IPv4/IPv6 UDP against sing-box, which accepts up to 16,384
bytes in this mode and closes the stream on a 16,385-byte packet. A controlled
QUIC peer verified the protocol's full 65,535-byte limit without truncation.
The external proxy CI job targets sing-box only. Earlier multi-core results above are historical.
The portable
explicit-listener integration
test binds listeners for the actual host platform and checks HTTP
CONNECT, SOCKS5 CONNECT, SOCKS5 UDP ASSOCIATE, TCP half-close, and cancellation
with an open UDP control connection.

HTTP proxy socket tests additionally cover ordinary GET and streaming POST,
per-request routing and authentication, header/trailer filtering, redirects,
early responses, ambiguous framing closure, Upgrade protocol selection and
buffered bytes, and cancellation of an unfinished upstream response. SOCKS
compatibility tests cover SOCKS4/4a forwarding, delayed success, bounded
malformed input, and refusal to bypass required password authentication.

Mixed listener tests exercise all supported HTTP/SOCKS TCP protocols on one
address, coalesced handshake/application bytes, common credentials and flow
context, source/protocol rejection, SOCKS5 UDP forwarding while other clients
are idle, and bounded shutdown with open handshakes and a UDP control socket.

The final run includes explicit key generation/enrollment with separate
Ingress and Egress CLI processes, an HTTP Transit, HTTP forwarding, and Session
UDP. Transit coverage includes TLS CA/SNI and mutual authentication, classic
and 2022 SS TCP/UDP, native SOCKS5 UDP/control lifetime, provider expansion and
credential boundaries, strict import diagnostics, usage/cache restoration,
strict protocol-parameter validation, node queries, and authenticated Prometheus
export. Reference-peer interoperability tests are run explicitly when their
peer fixture is available; the normal Rust CI does not require an external
proxy executable.

Configuration-source coverage includes recursive split-resource loading,
cross-file references, duplicate rejection, account defaults and override
precedence, bounded discovery/reads, directory add/update/rename/remove,
atomic file/root replacement, invalid-candidate retention, and no restart for
unchanged resources moved between files. The CLI process smoke test uses a
directory bundle while conflicting environment sources are present, proving
the command-line override is effective.

The 2026-11-17 FreeBSD validation run exported headers and libraries from
the FreeBSD 15.1 guest to `/data/pathchord-qemu/freebsd-build/sysroot`, then used
Clang/Clang++ and LLD 23 with Rust 1.100.0 to build all workspace targets and
test executables. The resulting executables were uploaded back to that FreeBSD
guest and ran as `pathchord`; native results and artifact hashes are in the
[FreeBSD validation manifest](changes/archive/2026-11-18-validate-native-platforms/research/2026-11-17-freebsd-native-validation.json).
The plain host GCC/LLD target failure described in older validation notes still
applies when target-specific SDK wrappers are not selected; Rust's target
standard library alone does not supply system headers or libraries.

## Runtime ordinary Proxy rule overrides

The control plane and shared Web assets now expose temporary per-`ProxyRule`
selection overrides for ordinary Proxy rules. An authorized operator or
approved desktop MCP client can pin an eligible candidate for new flows and
restore automatic selection. Overrides are held in the running data plane,
are generation checked and idempotent through the existing management receipt
path, and disappear on service restart. Egress rules and existing Sessions and
Streams are unaffected. The runtime list reports rule candidates derived from
the compiled selector and current node state.

The implementation was validated with `cargo fmt --all -- --check`, workspace
Clippy with warnings denied, the full workspace test suite, targeted policy and
control tests, desktop Tauri compilation with `RUSTC_WRAPPER=`, Web asset
syntax checking, and strict OpenSpec validation. A QEMU run was not required
because this change is confined to shared policy and management code and does
not add platform-specific routing behavior.

Connection observations now carry bounded route provenance when the listener
assigns a connection ID before dialing. The management connection view exposes
route kind, matched rule, selected node, selection reason and a bounded Path ID
list. Direct, reject, ordinary Proxy and Egress decisions are represented
without exposing targets or credentials. Path IDs remain empty when the
connection has no directly attributable active Path.

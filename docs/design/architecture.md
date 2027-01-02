# PathChord architecture

**English** | [简体中文](architecture.zh-CN.md)

## 1. Scope

Standalone daemons support Linux, Windows, and FreeBSD. All three platforms MUST support ordinary HTTP forwarding, HTTP CONNECT, SOCKS4/4a/5 CONNECT, and SOCKS5 UDP ASSOCIATE listeners. Linux supports TPROXY and REDIRECT and MAY support TUN; Windows supports TUN and system-proxy integration through a control-plane listener selection. FreeBSD MUST NOT expose TPROXY, REDIRECT, or TUN listeners in the v1 platform contract. All three platforms share the policy, node, transport security, Session, and multipath cores.

On Linux, managed TPROXY derives kernel Direct decisions from the same
ordered policy snapshot as Ingress. TC can identify candidate sources.
The prerouting hook checks the final packet tuple and protected endpoints.
Ambiguous matches enter Ingress. Connection tracking keeps established flows
on their selected delivery path across policy updates.

The system supports TCP, UDP, and independent DNS. Fake-IP, general ICMP forwarding, multicast proxying, and arbitrary IP tunneling are outside the protocol scope.

### Android VPN ownership

Android hosts Ingress inside a foreground VPN service. The service owns consent,
foreground state and one system TUN interface. The activity only observes and
controls it. Kotlin lends the established descriptor during startup and closes
its copy when the call returns. Rust owns a nonblocking duplicate and runs the
bounded TCP, UDP and DNS data plane without forwarding packets across JNI.
Activation requires native readiness. Stop, revocation and failed startup release
the interface and terminate the service generation before another can start.

The host excludes its own package from capture for platform resolution and calls
`VpnService.protect` on outbound sockets before network use. A failed protection
attempt closes that socket. Android authorization never grants trust in an
Egress. Enrollment and independent Path authentication still apply.

Profile activation validates the complete in-memory resource graph before
replacing the VPN. The host persists the selection only after startup and
attempts to restore the previous selection on failure. Keystore-backed keys
protect the profile and identity separately. Management runs through a bounded
in-process channel with generation checks and redacted observations. Network
callbacks follow the best eligible non-VPN network and discard stale losses.
A replacement runtime opens fresh Sessions under the existing trust rules.

Android samples only the statistics used by the visible tab while the
activity is started. Changing tabs cancels the previous observation before
starting the next. The managed subscription worker wakes at refresh and
retry deadlines, on an accepted manual request or on fetch completion.
Unfinished adapter admissions and draining nodes retain bounded maintenance
checks. Scheduled node probes pause when the mobile plan has no eligible
primary and skip accumulated intervals on recovery. These schedules are
independent of Path liveness and promotion timers.

### Physical network ownership

The VPN and the bounded TUN reactor live across physical network changes.
The host chooses eligible non-VPN networks and gives each binding a local
generation ID. The runtime selects that ID independently of the Transit Proxy.
A socket is protected, bound and checked again before use. DNS follows the
same network, and reusable carriers cannot cross network generations. Lost
bindings are retired. Direct and ordinary Proxy sockets can still fail.

System default follows Android. Cold standby requests cellular only after
eligible Wi-Fi disappears. Hot standby keeps a restricted Path that both
senders exclude from business until promotion. Aggregation may use both
networks for ordinary traffic. The standbys prefer stable Wi-Fi again on
return. A surviving reserve is eligible for promotion even if the Session
would otherwise have no business capacity. Without a surviving ready Path,
only independently negotiated suspension can retain a qualifying Session.

The device charges each outer socket once across all profiles and Sessions.
A durable metered high-water mark precedes sends. Graceful stop settles
unused reservations. In-flight receives can exceed the threshold, while
device and operator accounting can include additional overhead. The
[Android guide](../guides/android.md#choose-an-android-network-mode)
describes controls and limitations.

## 2. Topology

```text
local applications / LAN devices
              |
           Ingress
              |
   +----------+----------+
   |          |          |
Transit A  Transit B  Transit C
   |          |          |
   +----------+----------+
              |
           Egress
              |
           Target
```

The Egress is selected first. Its Ingress-side Transit binding then supplies one
common candidate set and one Session Path pool. A flow never spans multiple
Egress nodes, and routing rules do not select a Transit or Path subset.

One Egress identity may expose several public Path listener binds. The binds
share the authorization store and runtime resource limits. The Ingress-side
Egress resource carries an ordered endpoint candidate list, and each Path may
use a different candidate while the Session and TrafficPolicy remain shared.
An endpoint failure removes or replaces only Paths using that endpoint while a
healthy endpoint-backed Path remains available.

## 3. Routing modes

- `egress: <id-or-selector>`: Ingress reaches the selected Egress through one or more Transit Paths. Multipath aggregation is the default.
- `mode: none`: Ingress selects one Transit Proxy and that proxy connects to the target. This is the ordinary-proxy fallback mode.
- `proxy: direct`: direct is a Transit Proxy transport that connects without a third-party relay.
- Global fallback must be explicitly configured as `reject` or `direct`.

## 4. Rule phases

Android evaluates profile-local overrides before the portable rule phases. The first match fixes the exit for the flow. A selected Egress retains its shared Session and automatic Path selection. The standalone Console edits the portable rules through an authenticated, revision-checked configuration transaction. Device overrides remain private to Android.

### Egress phase

Rules are ordered. For a new flow, the first rule whose conditions match and whose Egress is currently usable wins. Usability is a continuously maintained runtime state, not a probe performed during rule matching.

If no Egress rule is effective, evaluate ordinary Proxy rules. If no ordinary Proxy rule matches, execute the global fallback.

### Egress Path phase

After an Egress is selected, its `transit` binding filters same-namespace
Transit Proxies by the configured common selectors and runtime state. The
binding and its `trafficPolicyRef` are independent of flow matches. Admitted
Proxy-to-Egress relationships form the multipath candidate set. Weights apply
to the relationship as a whole; multiple Paths through one Proxy do not
multiply its configured weight.

## 5. Runtime state

`connected` means that the current Ingress-to-Egress Session has at least one
authenticated, bidirectional ready Path through a Transit Proxy. It is a
Session relationship fact, not a global Egress health fact. Egress service state
can additionally be `up`, `degraded`, `draining`, or `down`, and a separate
`admission_allowed` value states whether new target connections are accepted.

- `up`: connected and meeting the current global resource and admission requirements.
- `degraded`: connected, but capacity, Path, quality, or resource requirements are below the ideal state; admission may remain allowed or may be denied.
- `draining`: administrative or lifecycle drain; new flows are denied and existing flows drain.
- `down`: authenticated hard failure, authorization failure or explicit administrative shutdown closes related Sessions and business resources. A transport gap alone does not prove Egress failure.

Egress reports aggregate resource facts over existing Paths: configured and
effective wire capacity, current wire rate, active target connections, capacity
confidence, service state, and global admission state. It does not report or
evaluate Ingress rules. Ingress owns per-Path directional observations and
per-Session aggregate demand. Cross-Ingress fairness is not guaranteed.

The authored Egress resource has only global resource ceilings: the configured
wire bandwidth cap (`maxWireBandwidthBps`) and maximum inbound target
connections (`maxInboundTargetConnections`). Path safety ceilings, pending
reservations, measured capacity, and admission reason are runtime-owned facts;
desired Path counts and per-Ingress quotas are not configuration inputs.

## 6. Failure semantics

- Transit Path failure: remove that Path; existing Streams may continue over other compliant Paths.
- Egress Session below its common usable-Path minimum: deny new business admission while ready Paths remain; existing flows continue.
- Egress failure: both sides close all related Paths, Sessions, Streams, local connections, and Egress-to-target connections. The application must retry.
- Either Ingress or Egress process restart invalidates related connections and Sessions.
- Target FIN/RST is reflected to the local application; the proxy layer does not silently recreate the target TCP connection.

## 7. Sessions and Paths

One Session exists for each active Ingress-to-Egress relationship and has a
strict one-to-one relationship with that Egress. A Session owns its own Path
set, flow control, demand windows, replication accounting, and lifecycle. A
Session reconnect always creates a new SessionID and resets its runtime state.

A Session needs at least one `PATH_READY` bidirectional Path to carry traffic. The Session manager may retain a reconnecting record with zero Paths, but
that record cannot carry business traffic. A Transit relationship is separate
from its Path instances, so one Transit Proxy may carry multiple independent
Paths. Relationship weight is applied once before those Path instances share
the relationship allocation.

Each Path uses TLS 1.3 over a reliable ordered byte stream. Both endpoints
authenticate the initial Session against independently enrolled public-key
fingerprints. Each additional Path presents a single-use ticket bound to the
live Session and establishes independent traffic keys. The Transit Proxy
carries the TLS stream without deciding peer identity or authorization.

Ingress creates, expands, drains, and closes Paths. Streams and UDP
Associations are independent of Path identity and may migrate within the
common Egress Session pool. The Egress `pathPool.minUsablePaths` is the common
admission minimum; only non-draining ready Paths count for new admission.
`pathPool.targetUsablePaths` is the best-effort idle baseline, defaulting to
the minimum plus one when omitted. Missing the baseline does not degrade a
Session while the minimum remains met. A Session below the minimum is degraded
while existing work continues. On involuntary loss of the final ready Path,
the optional `session-suspend/1` profile allows an eligible Session to enter
`SUSPENDED` for at most 15 seconds. Otherwise it closes immediately.

The same in-memory owner holds the slot, sockets, control sequence, ACK ledger
and credits. It refuses new work, bounds TCP read-ahead and drops ordinary UDP
during the gap. Flow deadlines and resource charges continue. A fresh authorized
Path can resume the same Session before expiry. After terminal cleanup only
a new authenticated Session can start. Neither endpoint can reconstruct a
retired Session from its ID, and application-level timeouts may end work sooner.

Session control and optional extra replication use the negotiated Session hard
cap. Each sender shares one outbound allowance across all flows and Paths; the
two directions are bounded independently. The first copy and ordinary reliable
retransmissions remain available when optional replication is exhausted. Egress applies global resource limits
and strict priority for primary traffic, ordinary retransmission, and required
control; it does not interpret Ingress rules or promise cross-Ingress fairness.
An authenticated future ACK is a Session trust failure: every Path and business
resource is closed, the SessionID is retired, and recovery uses a fresh SessionID
with bounded backoff and circuit breaking.

Ordered control frames and business data may travel over different Paths.
Control acknowledgements cover only the contiguous sequence of applied
operations. When this window fills, the Session continues to process receipts
and keeps undelivered TCP bytes within bounded storage or leaves them
unacknowledged for retry.
The first Ingress Stream window confirms that Ingress can receive a target
greeting. Emission history outlives a finished Stream only for the control
window needed to validate late ACKs. Application resets remain distinct
from orderly half-close.

## 8. Dynamic scheduling

Each sender tracks weighted service per direction at dispatch time. A newly
ready Path starts at the current scheduling position. Changes in score affect
future service. Ingress prioritizes recent quality during refill and scale-in.
Among comparable candidates, refill favors less occupied relationships,
then less represented subscriptions, including pending batch reservations. Multiple Paths can share
one QUIC connection. The distinct Transit count describes diversity without
guaranteeing independent physical links or changing the admission minimum.

Egress reports global resource facts: configured wire hard capacity, measured
effective capacity, current wire rate, capacity state (`unknown`, `provisional`,
`measured`, or `stale`), active target connections, `admission_allowed`, and a
stable admission reason. `recommendedPathCount` is not an Egress contract.

Ingress measures each Path independently in the upstream and downstream
directions using bounded counters, ACKs, heartbeat timing, data rate, loss,
retransmission, RTT, jitter, and congestion feedback. It aggregates demand once
per Session without retaining unbounded per-Stream or per-rule history. Health
sampling and demand windows are low-frequency; the data path only performs
bounded counter updates.

For each Egress Session, Ingress computes one Path target from the effective
idle baseline, eligible Transit relationships, aggregate directional demand,
Path quality, and the Egress hard safety ceiling. The physical Path target
covers the larger upstream/downstream requirement and may exceed the baseline.
When demand falls, scale-in gradually returns toward the baseline. Scale-out
and scale-in use hysteresis, count only usable non-draining Paths after all
selected drains, and exclude candidates whose incremental capacity is below
scheduling overhead.

Egress's effective capacity is a global scheduler/resource estimate. It is
bounded by the configured wire cap and is derived passively from aggregate
wire rate, queues, retransmission, and resource feedback; idle throughput does
not fabricate a measured capacity. Egress does not perform rule-level demand
calculation or cross-Ingress fairness.

TLS-capable Transit adapters load system roots by default. An ordered
`truststore` source list may add local PEM/DER files; invalid, oversized, or
non-regular sources fail adapter preparation atomically. Local control bounds
prefix read, payload read, dispatch, and response write independently.

Subscription quota and traffic multiplier are optional reference metadata. They may produce tags or affect weight; they are not hard limits and do not directly change Egress connectivity.

Subscription document normalization is independent of node transport support.
Adapters preserve typed connection semantics and reject unsupported parameters
before admission; an HTTP node that requests TLS cannot become a plaintext
connection. Unsupported protocol inputs remain unavailable until a native
PathChord adapter is implemented and do not own PathChord authorization or cryptographic state. The
[Transit Proxy contract](../../openspec/specs/transit-proxies/spec.md) defines supported document
families, private engine ownership, provider expansion, and accounting facts.

Hysteria2 and TUIC share a healthy authenticated QUIC connection within each
Transit adapter. TCP streams and UDP associations retain independent lifetimes;
the node can use an idle connection again within 60 seconds.

An AnyTLS Transit Proxy reuses healthy TLS Sessions for TCP and UoT v2 UDP
through a pool scoped to the node, with one active Stream per AnyTLS Session.
This transport state is independent of the PathChord Session and its per-Path
cryptographic state. The Transit Proxy contract defines the pool and failure semantics.

## 9. Metadata

Nodes have separated namespaces:

- `node`: static and subscription-derived labels/tags.
- `source`: imported subscription identity and source metadata.
- `observed`: runtime path quality and health labels.
- `quota`: optional subscription quota reference.
- `billing`: optional traffic-multiplier reference metadata.
- `admin`: administrative state.

Local overrides take precedence over subscription annotations. Hard states such as administrative disable, authorization revocation, and disconnection cannot be overridden by preference tags.

## 10. Entry points and DNS

Multiple HTTP/SOCKS listeners have unique IDs and participate in policy evaluation. A `mixed` listener shares one TCP endpoint between HTTP and SOCKS and retains one identity across both protocol branches. Listener authentication and source-network restrictions are independent of Ingress-to-Egress authentication.

Ordinary HTTP requests are routed independently, including requests to different targets on one persistent client connection. Proxy credentials remain local, and framing-aware forwarding preserves message boundaries and streaming backpressure. HTTP CONNECT and SOCKS connections become byte streams only after target admission succeeds. The [platform and DNS specification](../../openspec/specs/platform-and-dns/spec.md#http-and-socks-listeners) owns request, authentication, upgrade, and SOCKS compatibility details.

Windows system-proxy integration is a control-plane switch that selects one HTTP/SOCKS or mixed listener by ID. A selected mixed listener uses HTTP proxy settings for its shared endpoint. Linux and FreeBSD do not expose a system-proxy activation mode; their listeners and unsupported system-proxy status remain inspectable through the control plane. Local control uses Unix sockets on Linux and FreeBSD and a Named Pipe on Windows.

Transparent entry does not perform domain routing. HTTP/SOCKS requests may route by domain because they carry the domain explicitly. DNS is independent and selects where a query is resolved: local, through a Transit Proxy, through the selected Egress, or blocked. No Fake-IP mapping is used.

## 11. Configuration lifecycle

A single file or directory bundle defines one resource graph. Ingress chooses
an explicit command-line source before environment configuration and account
defaults. Directory files are loaded deterministically, validated together,
and published as one snapshot; failed candidates retain the prior graph.

Egress topology, Egress public-key fingerprints, Transit bindings, common Path requirements,
resolved TrafficPolicies, and Ingress local private keys are static and require
Ingress restart when changed. Transit Proxy lists are runtime data, refreshed
from subscriptions into a disk cache and hot-reloaded. Failed refreshes keep the
current list; deleted subscription Proxies drain. Egress capacity and global
connection limits are resource ceilings; desired Path counts remain Ingress
runtime decisions.

Static rule configuration is compiled at startup. Subscription-derived data and
approved dynamic rule snapshots may be compiled off-thread and hot-reloaded
atomically. The runtime maintains separate policy, Egress, Proxy,
authentication, and metrics snapshots. Ingress internal traffic bypasses its own
transparent interception to prevent loops.

Ingress administrator metadata and subscription operations are control-plane
mutations. They publish new generations atomically, use expected-generation
checks for concurrent edits, and retain the last successful subscription
snapshot after a failed refresh. Web/API adapters call the owning typed service
and never edit configuration files or caches directly.

The daemons and `pathchordctl` share a role-aware layout for authored
resources, runtime endpoints, and private state. CLI resource editing changes
the selected directory's authored graph. A resource adoption transaction
coordinates both file replacements with configuration readers and recovers an
interrupted edit before the next load. Runtime publication stays with the
daemon. Egress authorization remains a control operation on the Egress host.

Subscription work is scheduled independently per source. Lifecycle changes
invalidate stale work even if the final configuration has the same values.
Cache receipts and admission are separate checks. Administrator preferences
follow stable provider ownership. Only local policy may choose direct routing.

### MCP management boundaries

Desktop and independently installed MCP hosts own separate private directories
and process lifetimes. Both use one tool registry, transaction validator and
authorization policy. Only the desktop HTTPS listener permits keyless status
access when both ends of the connection use loopback. This grant is separate
from the local stdio grant. All other HTTPS access requires a per-client
pre-shared key, including access to the independent service on loopback.
The OS-protected local adapter narrows delegated commands and
retains client attribution. Only the trusted desktop UI can approve an action.
The recovery supervisor is independent of the agent connection and managed
Ingress. It journals state before changes and restores owned state on loss
of contact.

Desktop remote MCP uses a dedicated TLS key pair per directory. The native
host owns generation and validation. The renderer can request the public
leaf certificate for independent verification. Local permission changes
apply only after confirmation and expire on disable or exit.

### Client and service ownership

An independent service belongs to its service manager. The desktop client
attaches read-only over local control and manages its own Ingress through
a dedicated child process and a private pipe. EOF requests graceful shutdown.
The renderer can invoke only named operations and cannot choose arbitrary
file paths or commands. Windows binds proxy recovery to the original account
and verifies the interactive owner, session and effective settings.

The desktop manages one graph in the active private directory. The native
folder picker binds confirmation to the destination settings, preferences
and identity. Each directory owns its credentials and runtime state. Switching
restarts a running owned service and preserves the stopped state otherwise.
Only a successful switch updates the remembered directory.

Android freezes profile, scope and rule revision before activation and
rechecks them after system consent. Clients distinguish capture scope,
listener readiness and Egress availability. Console reads are scoped to
the authenticated role and grants, track freshness independently and clear
prior data on principal changes. A resumed event stream triggers fresh
reads. Background observations cannot approve a change or clear a failed
start while the service remains stopped. The subscription HTTP client
initializes its trust store on demand. A missing CA bundle can prevent
subscription retrieval without blocking a local profile that uses no
subscription. Peer verification remains mandatory on every Path.

### Device enrollment and identity rotation

Public requests and connection cards use the same format in files and QR
symbols. Each peer retains its own private identity. The recipient verifies
the peer independently and an Egress administrator explicitly approves
enrollment. A single-use invitation permits submission only. Approval and
authorization commit together. Public exchange operations are isolated from
management credentials. Connection cards carry no routing rules. The desktop client binds a review
to a local device fingerprint and a verified HTTPS origin. Only its native
bridge holds the receipt. A delayed reply belongs to the originating review.
An offline card may be saved before approval. An invitation requires
approval and a second check of local identity and stored Egress pins before
saving. Adding a server preserves existing rules. A running desktop service
can apply the addition with explicit restart consent. The device ID survives
retries and camera failures within its directory. A stored fingerprint
conflict requires independent resolution outside the import flow.

The desktop client prioritizes public request JSON, file import and pasted
cards. An explicit image paste, a selected PNG or JPEG, and optional camera
frames share a local native decoder. The client accepts only a single QR
symbol and passes it through the same pairing review as text. The renderer
receives the reviewed fields and a local handle, never an invitation secret
decoded by the native bridge. Camera support is independent of clipboard and
file access. The client never monitors the clipboard or captures the screen.

One device can have a primary and one staged fingerprint. Runtime activity
is attributed to the authenticated fingerprint. Cancellation withdraws the
staged identity alone. Promotion withdraws the former primary alone.
Authorization, connectivity and observation freshness are independent.

## 12. Service artifacts

Each PathChord release provides three executables across its role artifacts.
`pathchord-ingressd` owns local listeners, Transit Proxy adapters,
subscriptions, DNS, policy, and transparent/TUN platform integration.
`pathchord-egressd` owns authenticated Path admission, target TCP/UDP
forwarding, authorization, and global resource limits. `pathchordctl` is the
role-neutral local management client. The service binaries run as separate
processes and use separate control sockets, identities, credentials, and state
roots. The management client never starts a service.

The management client reads authorized snapshots from each role's local
control service. Ingress owns the runtime views of Sessions, Paths, Streams,
listeners and subscriptions. Egress owns the enrollment records. The client
evaluates process activity, listener readiness and data connectivity separately
and preserves observation freshness. Waits and watches keep the selected
endpoint and read bounded snapshots serially without changing admission decisions.

Native package installations select one role per device. Ingress runs on the
client and Egress on the exit host. Each mutually exclusive role package contains
its selected daemon and `pathchordctl`, with only that role's service and
configuration. Unix uses the local non-login `pathchord` account. The deployment
does not require two default service accounts or simultaneous services on one
system; selecting another role requires explicit package replacement while
retaining operator-owned private state.

Linux containers isolate each role's filesystem and control socket. Separate
Ingress and Egress containers can share a host when they use distinct storage
and nonconflicting ports. Read-only resources describe the service. Each
private state volume has one writer and retains identity, authorization or
subscription data across replacements. A replacement recreates its management
socket and establishes fresh Sessions.

Network namespaces determine listener reachability and routing ownership.
A bridge can publish explicit TCP proxies. SOCKS5 UDP clients need a reachable
relay address and dynamic port, which the Linux host profile provides for
local clients. TUN capture applies in the namespace shared with selected
applications. Host gateways rely on administrator-owned packet delivery.
The [deployment contract](../../openspec/specs/deployment/spec.md#requirement-container-network-profiles)
defines the isolation and cleanup rules.

Ingress reads its complete policy resource graph from the Ingress source root.
Egress reads exactly one `EgressService` from its Egress source root and does
not load listener, Transit Proxy, subscription, routing, DNS, fallback, or
geodata resources. Egress has no TUN, TPROXY, eBPF, or system-proxy runtime
dependency and is packaged without network-administration capabilities. A
change to Egress startup fields is reported as restart required while the
active runtime keeps its original configuration.

## 13. Optional configuration synchronization

A role runs from its own validated graph and enrollment store. A Sync Server
holds portable changes and public evidence. It never carries Session traffic
or leases the right to open a Path. Losing connectivity delays observation of
new revocations. A role continues enforcing every denial it already knows.

The client separates local decisions from remote publication. Fetching stages an authorized view.
Applying a group changes local desired state under the existing reload rules.
Committing assigns an immutable work identity. Publication advances a remote
Revision only after a conditional transaction. Signing authorizes a specific
statement and never substitutes for publication or local enrollment.

Each Namespace has one active origin per device. Migration moves the complete
retained history while local trust, private bindings, unlink decisions and
outbox state remain on the device. Each device checks continuity and approves
the new destination before sending. A damaged store cannot bootstrap trust
from a server response. See the [protocol](../../openspec/specs/sync-protocol/spec.md),
[server](../../openspec/specs/sync-server/spec.md) and
[trust](../../openspec/specs/sync-trust/spec.md) contracts.

Namespace retirement invalidates access in one durable generation change. Bounded cleanup can continue after restart. Offline devices retain their own configuration and denials.

A trusted operator coordinates host handoff across two independent HTTPS sessions. Each host durably records its local phase. The old writer remains sealed through uncertainty. Device review remains independent.

The local recovery controller reads trusted evidence independently of remote storage. Binding, Epoch, catalog and outbox decisions share one transaction. An earlier Epoch retains its delivery identities for investigation.

Large Epoch recovery validates immutable segments against a single source generation. The destination Epoch isolates prepared indexes until one transaction publishes the head. Ordinary publishing retains its existing limits.

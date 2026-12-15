# PathChord protocol specification

**English** | [简体中文](spec.zh-CN.md)

## Purpose

Define the authenticated multipath behavior between one Ingress and one Egress, including TCP Streams, UDP Associations, control reliability, scheduling, authorization, and failure propagation. The accompanying wire profile owns the interoperable bytes.

## Requirements

### Requirement: Complete protocol contract

Implementations claiming v2 conformance SHALL satisfy the complete [detailed contract](#detailed-contract) and the [v2 wire profile](../wire-profile/spec.md#tls-13-wire-profile-v2) together. These requirements and scenarios supplement the detailed invariants, message semantics, and management boundaries.

#### Scenario: Last ready Path is lost

- **WHEN** a Session loses its last `PATH_READY` Path
- **THEN** each owner suspends only an eligible negotiated Session and otherwise retires it immediately with fresh mutual authentication required for replacement

### Requirement: Explicit trust and independent Path admission

The first Path SHALL establish a fresh Session through mutually authenticated hybrid key establishment bound to enrolled IngressID and EgressID. Each subsequent Path SHALL prove live Session membership in both directions without using long-term credentials again. Every Path SHALL install independent directional traffic keys before readiness. Implementations SHALL preserve explicit enrollment and SHALL NOT use TOFU or treat the Transit Proxy as an authenticated peer.

#### Scenario: Authenticated key lacks authorization

- **WHEN** Session establishment authenticates an initiator credential that has no enabled Egress authorization record
- **THEN** the Path is rejected before `PATH_READY` and carries no business traffic

#### Scenario: Authorization is disabled or revoked

- **WHEN** an Ingress authorization is disabled or revoked through an applied authorization generation
- **THEN** new Paths are rejected immediately and the matching live Paths, Sessions, Streams, and target connections are terminated

### Requirement: Ordered and idempotent TCP Streams

TCP Streams SHALL preserve ordered byte delivery, duplicate suppression, per-direction half-close, bounded flow control, and target FIN/RST semantics across eligible Path changes. Retried opens with the same RequestID SHALL create at most one Egress target connection; unacknowledged data SHALL retain its original Stream offsets when retransmitted.

#### Scenario: Open is retried on another Path

- **WHEN** an uncertain `STREAM_OPEN` result causes the same RequestID to be retried on another compliant Path
- **THEN** Egress applies the open idempotently and does not create a second target connection

#### Scenario: TCP ranges arrive out of order

- **WHEN** TCP ranges arrive out of order or are duplicated across Paths
- **THEN** the receiver delivers each byte once in offset order and applies backpressure when bounded buffering is exhausted

### Requirement: UDP socket identity and datagram boundaries

An Egress UDP Association SHALL retain one Egress-side socket context across Path migration and preserve application datagram boundaries. The aggregation layer SHALL NOT reliably retransmit ordinary application datagrams; reliable control operations retain their separate semantics.

#### Scenario: UDP traffic moves to another Path

- **WHEN** an open UDP Association sends a datagram over a different eligible Path
- **THEN** its Egress-side socket is not recreated or rebound and its target-visible address and port remain unchanged

### Requirement: Reliable control and flow Path restrictions

Session control SHALL use its Session-wide sequence space, duplicate suppression, dependency ordering, retention, and retransmission until acknowledged or the Session transport closes. Control and data SHALL use the common Egress Session Path pool without per-flow eligible subsets; cancellation SHALL preserve the opaque cancellation boundary.

#### Scenario: Flow loses all eligible Paths

- **WHEN** the last ready Path in a flow's common Session pool is lost
- **THEN** pending work remains bound to the same Session during eligible suspension and is discarded on closure, never migrated into a fresh Session

#### Scenario: One flow is cancelled while the Session remains live

- **WHEN** an opening or active flow is locally cancelled while other flows remain in the Session
- **THEN** the existing opaque cancellation encoding can replace or advance that flow's control sequence without revealing its target or business data, and other flows continue

### Requirement: Uniform Egress Session scheduling

All admitted Streams and UDP Associations SHALL use their Session's common Path pool and immutable Egress TrafficPolicy. Scheduling SHALL preserve relationship weights, directional effective capacity and quality inputs, and fair bounded service among backlogged flows. Public business-class policy and per-flow Path or policy overrides SHALL NOT be used.

#### Scenario: Several rules share one Session

- **WHEN** flows selected by different routing rules use the same Egress Session
- **THEN** both directions can schedule them over the same eligible pool under one policy, subject to Path lifecycle and per-resource flow control

#### Scenario: One Path fails

- **WHEN** a Path fails while another common ready Path remains
- **THEN** affected TCP data can be retransmitted over the remaining pool and UDP socket identity is preserved without selecting a different Egress

### Requirement: Replication uses one shared Session allowance

Each sender SHALL account optional copies for all flows and control against one outbound Session allowance bounded by the negotiated hard cap. Egress SHALL enforce that cap without policy identity. Required control and ordinary reliable retransmission SHALL take priority over optional copies. Optional-copy exhaustion SHALL NOT fail a flow or prevent its primary transmission.

#### Scenario: Optional replication exhausts its budget

- **WHEN** a sender has no remaining outbound Session replication allowance for an extra copy
- **THEN** the primary or ordinary retransmission remains eligible, the optional copy is skipped, and the Stream is not failed solely for lacking replication

#### Scenario: More flows or Paths are admitted

- **WHEN** another flow or Path is admitted to an existing Session
- **THEN** it shares the existing allowance without increasing the negotiated cap or resetting consumed usage

### Requirement: Egress hard failure closes the Session

An authenticated Egress hard-down report, authorization failure, or final Path loss ineligible for suspension SHALL close the related Session and business resources. A replacement connection SHALL use a new SessionID; `degraded` and stale status SHALL retain existing work unless a separate hard failure occurs.

#### Scenario: Egress reports down

- **WHEN** a fresh authenticated Egress report says `connected=0` and `service_state=down`
- **THEN** Ingress closes the related Paths, Session, Streams, UDP Associations, local connections, and target connections, then retires the SessionID

### Requirement: Stale health blocks new admission only

Ingress SHALL treat heartbeat liveness and Egress health freshness as independent. A Session with stale or missing Egress health SHALL reject new business admissions while retaining existing work when Path liveness remains healthy.

#### Scenario: Heartbeat is fresh but status is stale

- **WHEN** a Path continues to exchange heartbeat traffic but the newest Egress status exceeds the local freshness limit
- **THEN** the Path remains available for control and existing work, while new Streams and UDP Associations are rejected until a fresh status is accepted

### Requirement: Validated future ACKs are Session trust failures

Ingress SHALL validate ACK ranges against its own emitted Stream intervals before applying them. After that local invariant is verified, an authenticated future ACK SHALL close every Path in the Session, retire the SessionID, and trigger bounded new-Session recovery rather than only failing one Path.

#### Scenario: Future ACK follows a correct local frontier

- **WHEN** a peer sends an authenticated ACK beyond the locally recorded emitted intervals and local frontier accounting is valid
- **THEN** the Session is closed as a protocol trust failure, retained data is not released by the ACK, and a later Session uses a new SessionID

### Requirement: Session trust failures are circuit-broken

Automatic Session recovery after a protocol trust failure SHALL use bounded exponential backoff and SHALL open a circuit breaker after repeated failures within the configured failure window. The breaker SHALL stop new attempts without revoking authorization automatically.

#### Scenario: Repeated protocol violations occur

- **WHEN** the same Egress repeatedly causes Session trust failures inside the failure window
- **THEN** Ingress marks the Egress unavailable for new Sessions, preserves the diagnostic, and waits for cooldown or explicit recovery before retrying

### Requirement: Candidate failover ends at business admission

When a selected Egress candidate fails before `STREAM_OPEN` or `UDP_OPEN` is admitted, Ingress MAY try the next compliant candidate from the same generation. Once a target connection is admitted, Egress failure SHALL close the business resource and SHALL NOT transparently recreate the target connection.

#### Scenario: Path admission fails before Stream open

- **WHEN** the first Egress candidate cannot establish a compliant Path before `STREAM_OPEN`
- **THEN** Ingress tries the next compliant candidate or returns the typed admission failure without falling through to an unconfigured Proxy

#### Scenario: Egress fails after target admission

- **WHEN** an admitted Stream loses its Egress Session
- **THEN** the Stream and target connection close, and the application may retry; the proxy does not silently dial a replacement target

### Requirement: Egress does not interpret Ingress policy

Egress SHALL receive only the narrow Session resource limits and scheduler data required by the wire contract. It SHALL NOT receive or evaluate routing rules, Egress Transit selectors, TrafficPolicy identity, business-class policy, or Ingress demand metadata.

#### Scenario: Session carries a requested replication cap

- **WHEN** Ingress attaches a Session with a requested replication cap
- **THEN** Egress treats the value as an opaque resource limit and does not infer the Ingress rule or policy that produced it

### Requirement: Pipelined join preserves business semantics

Outside local suspension, Ingress MAY send an encrypted join request followed immediately by business frames after its TLS Finished. Egress SHALL verify Finished and commit admission before dispatching any such frame. When join confirmation is lost while the Session remains live, retries SHALL preserve RequestID, control sequence and Stream offsets. Ordinary UDP datagrams SHALL NOT be automatically retransmitted.

#### Scenario: Confirmation is lost after an open executes

- **WHEN** Egress dispatches a Stream open on a newly admitted Path and the confirmation is lost
- **THEN** retrying the open on a surviving eligible Path creates at most one target connection

#### Scenario: Rejected join carries business data

- **WHEN** buffered business frames follow a rejected join
- **THEN** Egress discards them without opening a target or changing business state

### Requirement: Stream admission across independent Paths

Egress SHALL gate downstream business bytes on confirmation of the Stream open by Ingress. Bounded retirement accounting SHALL preserve ACK validation without imposing a cumulative flow quota on a healthy Session. Target resets SHALL remain distinguishable from EOF by local clients.

#### Scenario: A server greets the client immediately

- **WHEN** the target sends data before Ingress processes STREAM_OPEN_OK
- **THEN** Egress holds those bytes until Ingress confirms readiness and delivers them once in order

#### Scenario: A long flow outlasts repeated short flows

- **WHEN** many TCP Streams finish while one Stream or UDP Association remains active
- **THEN** the cumulative number of finished Streams alone does not deny new TCP or UDP admission

### Requirement: Reliable delivery under control pressure

A receiver SHALL preserve every accepted TCP byte until local delivery or explicit Stream failure, including when its control window fills.

#### Scenario: A control receipt is delayed

- **WHEN** the sender of a Stream ACK has no free control slot
- **THEN** the receiver applies bounded backpressure or retains the delivery and resumes exactly once after capacity returns

### Requirement: Scheduling across Transit relationships

The scheduler SHALL account for service at the score in effect at dispatch. New Paths have no claim on prior traffic. Refill and planned drain SHALL prioritize quality and use Transit diversity only for comparable candidates. Replication SHALL continue to prefer distinct known Transit relationships within eligibility, capacity and replication limits.

#### Scenario: A Path joins a busy Session

- **WHEN** a new Path joins a Session after a large transfer
- **THEN** two equally weighted, equally capable writable Paths share subsequent service fairly from the current scheduling point

#### Scenario: A replica has a choice of Transit

- **WHEN** the primary uses Transit A and both A and B offer eligible non-draining Paths for an extra copy
- **THEN** Ingress prefers B and can still use another eligible Path on A if only A remains available

### Requirement: Subscription diversity during Path establishment

Ingress SHALL rank eligible candidates by recent quality before considering
relationship or subscription diversity. Within comparable quality it SHALL
prefer less occupied relationships and then less represented sources,
including reservations in this batch. Static candidates without a subscription
form one source. Unknown quality MAY be explored within existing limits.
Failures SHALL expire. Diversity SHALL NOT impose a subscription quota.

#### Scenario: Quality differs materially

- **WHEN** the better measured candidate belongs to a represented subscription and the other is materially worse
- **THEN** the better candidate is preferred even when the other would add a subscription

#### Scenario: A large subscription sorts first

- **WHEN** an empty pool has comparable eligible relationships from two subscriptions and can plan two attempts
- **THEN** Ingress plans one attempt from each subscription even if all IDs from one subscription sort first

#### Scenario: A missing source can supply a replacement

- **WHEN** all assigned Paths belong to one subscription and two comparable unused eligible relationships from different subscriptions can fill a vacancy
- **THEN** Ingress prefers the relationship from the unrepresented subscription

#### Scenario: Only one source is usable

- **WHEN** only one source has eligible candidates
- **THEN** Ingress can fill the baseline from that source and continues rotating among equally occupied relationships

#### Scenario: A preferred subscription cannot refill the pool

- **WHEN** a baseline refill has failed
- **THEN** Ingress may ignore existing source loads until a Path succeeds while still counting batch reservations and respecting quality differences

### Requirement: Preserve source diversity during Path pool maintenance

Ingress SHALL respect the existing single spare and backoff limits when
probing an unknown or comparable source. Planned scale-in SHALL prioritize
removing poorer Paths within the minimum and capacity guards. Among Paths
of comparable quality, drain duplicate carriers and surplus relationships
before removing the last representative of a source.

#### Scenario: A new subscription joins an occupied pool

- **WHEN** all baseline Paths use one source and another source of comparable quality becomes eligible
- **THEN** Ingress may probe a spare while preserving existing Paths and only remove surplus Paths under normal scale-in rules

#### Scenario: Scale-in can preserve two sources

- **WHEN** the target falls from three distinct relationships of comparable quality to two and one subscription owns two of the three
- **THEN** if either removal satisfies capacity and minimum checks, Ingress prefers removing a relationship from the subscription with two

#### Scenario: Scale-in must not immediately undo itself

- **WHEN** a node has just drained during planned scale-in
- **THEN** Ingress suppresses optional spare attempts for that node during the observation lifetime but may immediately use it for required recovery or demand growth

### Requirement: Reliable work survives only within its suspended Session

Peers SHALL preserve SessionID, policy, control sequences, request deduplication, TCP offsets, ACK and credit ledgers, half-closes and retained bytes during eligible suspension. They SHALL pause new business admission and apply backpressure within existing bounds. Recovery SHALL reconcile outstanding control and retransmit only outstanding reliable ranges under existing ordering, cancellation and retry rules.

#### Scenario: An ACK and an open confirmation were lost

- **WHEN** the same Session recovers after the peer executed an open and delivered bytes before the outage
- **THEN** retries reuse the original identifiers and offsets, create no second target connection and deliver no duplicate bytes.

#### Scenario: A target closes during suspension

- **WHEN** a retained target closes or a Stream deadline expires
- **THEN** the owner records the applicable terminal or half-close outcome, propagates it through normal reliable control when possible and never reopens the target automatically.

### Requirement: Suspended datagram handling

An owner SHALL preserve an unexpired UDP Association and its existing target socket within normal limits. It SHALL discard ordinary datagrams awaiting transmission at Path loss or arriving during suspension and SHALL NOT replay them on recovery.

#### Scenario: UDP arrives with no ready Path

- **WHEN** a packet arrives during suspension and the Association later recovers
- **THEN** only new datagrams can use the surviving socket and the outage drop is counted.

### Requirement: Bilateral standby and copy restrictions

Both senders SHALL filter the common Path pool by authenticated Path usage before scheduling primary traffic, retries or optional copies. A standby Path SHALL carry only bounded authentication, liveness, essential Path maintenance, promotion and closure traffic. Neither sender SHALL place Stream or UDP payload, retransmissions, application control or speculative copies on an unpromoted reserve.

#### Scenario: A faster standby has spare capacity

- **WHEN** Egress has a large download and the cellular reserve has the lowest RTT
- **THEN** Egress sends no business bytes there until explicit promotion, regardless of scheduler weight or congestion elsewhere.

#### Scenario: Optional copies are prohibited on one active Path

- **WHEN** the Session has a positive replication allowance but a Path forbids optional copies
- **THEN** neither sender uses it for copies, while ordinary primary traffic and necessary retransmission on the active Path remain subject to physical-network limits.

#### Scenario: A legacy peer cannot enforce the requested policy

- **WHEN** the peer cannot confirm standby restrictions or copy suppression
- **THEN** Ingress does not open an unrestricted reserve. For copy suppression it may use a confirmed zero Session replication cap, otherwise it excludes the affected Path.

## Detailed contract

The [wire profile](../wire-profile/spec.md) defines framing, admission and interoperability for TLS 1.3 over reliable ordered carriers.

### Abstract

This specification defines the PathChord protocol: an authenticated,
multipath logical channel between one Ingress and one Egress, carrying TCP
Streams, UDP Associations, control messages, and health reports over one or
more Transit Proxy Paths. It defines protocol behavior, lifecycle invariants,
failure propagation, scheduling responsibilities, and management boundaries.
The normative byte layouts and registries are defined by the companion
[wire profile](../wire-profile/spec.md).

### Status of This Specification

This document is the final behavioral contract for the PathChord protocol.
Implementations claiming conformance MUST implement the requirements in this
document and the wire profile selected for the Session together.

### Conventions and Requirements

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **NOT RECOMMENDED**, **MAY**, and
**OPTIONAL** in this document are to be interpreted as described in
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174). These terms have normative
force only when they appear in uppercase.

### Terminology

* **Ingress** is the local policy and traffic entry point.
* **Transit Proxy** is an uncontrolled transport used to reach an Egress.
* **Egress** is the authenticated final traffic exit.
* **Session** is the logical channel between exactly one Ingress and one Egress.
* **Path** is one independently authenticated, long-lived bidirectional byte stream in a Session. Several Paths can share an underlying transport connection.
* **Stream** is one ordered target TCP byte stream in a Session.
* **UDP Association** is one Egress-side UDP socket context in a Session.

### 1. Cryptography

Peers MUST establish a Session using TLS 1.3 and independently enrolled
ML-DSA-65 public-key fingerprints. Joins require single-use stateful tickets. Each Path
MUST negotiate fresh X25519MLKEM768 shares and independent directional keys.
Peers MUST verify possession of the enrolled keys. A Transit Proxy, an X.509
CA or a PGP signature cannot substitute for enrollment. Implementations MUST
NOT reuse WireGuard keys or accept TOFU. The cryptographic provider MUST
zeroize its private-key, key agreement and traffic-key buffers after use.

### 2. Protocol layers

```text
Ingress adapter / local socket
        |
Flow and policy layer
        |
Session / Stream layer
        |
Path framing and scheduling
        |
TLS 1.3 per Path
        |
Transit Proxy transport
```

### 3. Identity and attachment

Conceptual identifiers:

```text
IngressID
EgressID
SessionID
PathID
StreamID
RequestID
```

A Path performs its TLS handshake and sends protected HELLO and attach frames.
Egress MUST check that the peer identity and selected Egress match the live
Session and that current authorization permits the attachment.

### 4. Control messages

The canonical frame registry is defined by the lifecycle, TCP Stream, and UDP lists in sections 10 through 12. Session and Path control uses:

```text
PATH_HELLO
SESSION_ATTACH
SESSION_ATTACH_OK
SESSION_ATTACH_REJECT
PATH_READY_CAPABILITIES
PATH_DRAIN
PATH_CLOSE
STATUS_REPORT
HEARTBEAT
CONTROL_ACK
SESSION_CONTROL
SESSION_CONTROL_ACK
SESSION_CONTROL_CANCEL
TICKET_REFILL
PATH_PROMOTE
PATH_PROMOTE_ACK
SESSION_CLOSE
```

Version and capability negotiation is part of `PATH_HELLO` and follows the
[wire profile registry](../wire-profile/spec.md#frame-envelope). `STATUS_REPORT` is the
canonical Egress-status name, and `HEARTBEAT` provides Path liveness. Operations
with a result use their specific success and error frames, such as
`STREAM_OPEN_OK` and `STREAM_OPEN_ERR`, rather than a generic `ERROR` frame.

Control traffic has reserved capacity. Traffic requires a ready Path. Final ready Path loss terminates the Session unless negotiated suspension applies. Status reports and heartbeats use their own Path-local sequence. Session control messages use a Session-wide control sequence for duplicate suppression and MAY carry a dependency sequence number. Control and data exchanges use available, policy-compliant Paths.

Session control messages are replicated across multiple currently available, eligible Paths when the residual Session allowance permits; required control and ordinary retransmissions take priority over optional copies. The receiver applies each `control_seqno` at most once. `SESSION_CONTROL_ACK` reports the highest contiguous applied sequence without selective ranges. The sender retains unacknowledged Session control messages and retransmits them until acknowledged or until the Session transport closes. `CONTROL_ACK` acknowledges Path-local heartbeats.

All live business flows share the Egress Session Path pool. `SESSION_CONTROL_CANCEL`
remains a general flow teardown operation for local cancellation or timeout;
it advances or replaces its control sequence using only the opaque flow ID,
without carrying a target or business payload. It does not recover a private
flow Path subset or migrate an admitted flow to another Egress.

### 5. TCP Streams

A Stream represents one target TCP connection inside exactly one Ingress-to-Egress Session. Data is framed with a Stream offset and can be split across multiple bidirectional Paths. Frames MAY arrive out of order; the receiver reorders them by offset before writing contiguous bytes to the target connection. A Stream MAY migrate between Paths without changing its identity or target connection.

REQUIRED semantics:

- ordered byte delivery;
- half-close in each direction;
- target FIN/RST propagation;
- per-Stream and Session flow control;
- ACK ranges and duplicate suppression;
- cross-Path retransmission for unacknowledged data; retransmission MAY use any currently compliant Path and remains eligible when optional replication is exhausted;
- bounded reordering buffers;
- backpressure instead of silently dropping TCP bytes.

Exhaustion of the outbound control window MUST NOT close a healthy Path or
block processing of `SESSION_CONTROL_ACK`. Before advancing the receive offset,
the receiver MUST secure bounded storage for the accepted bytes through local
delivery or explicit Stream failure. Bytes that cannot be retained MUST remain
unacknowledged and eligible for retransmission. Once capacity returns, held
data and retries follow the same offset ordering and duplicate suppression.

A connect request carries a unique RequestID. Retrying the request on another Path MUST be idempotent at Egress so an uncertain response cannot create a second target connection. `STREAM_OPEN` carries the original hostname when available and MAY also carry resolved address candidates; Egress applies its configured DNS policy. If the Session is gone and the result is uncertain, fail the local connection and let the application retry.

Egress starts with zero downstream Stream credit. After applying
`STREAM_OPEN_OK`, Ingress installs the Stream and sends its initial
`STREAM_WINDOW`. Egress MAY read a greeting into bounded buffers before
that point. It MUST wait for the window before sending payload. An ordered
FIN follows any pending data. A reset terminates the Stream with an error
at the local application and MUST NOT be presented as a successful EOF.

Retain emitted intervals independently of diagnostic history until terminal
control is confirmed and one complete peer control window has passed.
A peer that resets a Stream or finishes receiving that direction MUST NOT
create fresh ACKs for it. Already applied controls are duplicates. A new
ACK without a valid emission record is a Session trust failure. Reset
accounting MUST release credit for unreceived bytes only once, reconcile
late acknowledgements and preserve the absolute window for surviving flows.

### 6. UDP sessions

This section describes UDP carried through a PathChord Egress. Ordinary
direct or third-party proxy UDP does not create a PathChord Session and follows
the [native UDP adapter contract](../transit-proxies/spec.md#udp-routing-boundaries).
An Egress UDP Session requires a usable byte-stream Transit Path, not native
UDP capability on that third-party node.

A UDP session is bound to one Egress and one Egress-side socket context. TCP and UDP are both independent of Path identity. Path migration does not recreate or rebind the Egress-side socket, so the target-visible address and port remain unchanged.

UDP preserves datagram boundaries. Ordinary application datagrams are not retransmitted by the aggregation layer and MAY be dropped when expired or over budget. Control messages remain reliable. If a reliable byte-stream transport carries the Path, its own head-of-line behavior is accepted as an implementation limitation.

### 7. Path scheduling

Ingress owns Path creation and admission. Path state is transparent to Streams and UDP sessions, so adding or removing a Path does not require overlay stream or socket-state synchronization. Each Path owns its congestion control and flow-control window and reports available capacity, quality, and scheduling state to the Session scheduler. Ingress schedules upstream data; Egress schedules downstream data over any existing compliant Paths.

Per-Path scheduling uses effective-capacity weighting: the configured Proxy-to-Egress relationship weight establishes the baseline, then each Path's reported effective capacity, congestion window, RTT, jitter, and loss adjust its current share. Multiple Paths through one Transit Proxy share the relationship weight, while their observed capacities determine how that relationship's share is distributed.

Replication is limited by one negotiated Session hard cap and one outbound
allowance per sender shared across all flows and Paths. The two directions are
bounded independently by the accepted scalar cap; there is no synchronized
combined bidirectional bucket. Required control and ordinary retransmission
take priority, while optional business and control copies consume only
residual allowance. Egress does not receive or interpret TrafficPolicy,
TrafficClass, rule, or demand identity. Per-flow queues remain bounded and
fairly serviced without a public business-class configuration.

Senders account for service by direction at the score used for dispatch.
New Paths have no claim on historical traffic. Ingress ranks eligible nodes per Egress by recent quality.
It compares RTT plus jitter adjusted for observed loss, favors healthy
candidates and treats costs within 20% of each band's lowest cost as comparable.
Path samples expire after five minutes and recent failures are penalized for
30 seconds. Among comparable candidates, prefer less occupied relationships,
then less represented subscriptions, counting batch reservations and rotating
among ties. Ingress divides a relationship's weight
among its usable Paths and recomputes shares on membership or eligibility
changes. Planned drains remove poorer Paths first and prefer duplicate
carriers within a band while preserving the minimum and required capacity. An extra copy prefers another known Transit
when available. The primary attempt can still rotate when the optional
copy budget is zero. Unknown Transit ownership conveys no independence.
Independently authenticated Paths may share a transport connection.
Admission continues to count usable Paths.

### 8. Versioning

Session creation negotiates `wire-profile-v2` and its registered capabilities,
including independently optional `session-suspend/1` and `path-usage/1`. REQUIRED capability mismatch rejects the Egress from the
effective rule set. All Paths in one Session use the same Session semantics.
Version, capability IDs, and rejection behavior are defined in
[wire-profile-v2](../wire-profile/spec.md).

### 9. Frame format and numbering

TLS protects the length-delimited [frames](../wire-profile/spec.md#frame-envelope).
Frame sequences are local to each direction of each Path. Retries on another
Path get a new frame sequence and preserve their Session control sequence or
Stream byte range. Frame sequences MUST NOT wrap.

The common frame header contains the fields specified by the profile:

~~~text
version        protocol version
type           frame type
flags          zero in v2
session_id     logical Session identifier
path_id        sending Path identifier
frame_seq      monotonically increasing sequence on this Path
payload_len    payload length
~~~

`session_id` identifies the Ingress-to-Egress logical channel. `path_id` identifies
one authenticated Path. `frame_seq` numbers frames independently of TLS record
sequences and Stream offsets. SessionID, PathID and RequestID are 128-bit random
values. StreamID is a 62-bit locally allocated value never reused within a Session.

TCP and other reliable byte streams use a separate data header:

```text
stream_id      Stream identifier within the Session
offset         first byte offset in this frame
stream_flags   FIN or RST bits
data_len       number of data bytes following this header
```

The direction is derived from the authenticated endpoint that sent the Path
frame; it is not encoded a second time in the v2 payload. `STREAM_ACK` confirms
ranges received from the peer, so its acknowledged direction is the opposite of
the authenticated sender direction. A peer MUST NOT supply a conflicting
direction field.

`STREAM_ACK` frames carry one or more inclusive offset ranges for the direction inferred
from the authenticated sender role. A receiver MAY acknowledge ranges out of
order. Duplicate ranges are harmless and MAY be repeated on multiple Paths.
The sender MUST validate each range against its locally emitted interval set
before releasing retained bytes. An authenticated range covering an unsent gap
or future offset is a Session trust failure: all Paths and business resources
close, the SessionID is retired, and recovery uses a new SessionID.

Retransmission does not allocate a new Stream offset. A retransmitted frame carries the same Stream range and MAY use a different `path_id`; replicated copies are deduplicated by the Stream range.

Session control frames use a Session-wide `control_seqno`. A control frame MAY include an OPTIONAL `depends_on` sequence number. Receivers discard an already applied sequence number, and defer a frame whose dependency has not been applied. Control frames are idempotent wherever possible.

Path management frames use a Path-local management sequence and are valid only for the Path that carries them. A Path management failure alone cannot invalidate Stream state while another Path remains available or the Session is validly suspended.

Flow-control frames report independent limits for Stream, Session, and Path scopes. Path-level limits are generated by the Path congestion controller; Session scheduling treats them as current admissible capacity and does not modify them directly.

### 10. Control message sequence

After the TLS handshake, Ingress sends PATH_HELLO with version 2, capabilities,
PathID and transport metadata. Bootstrap and unnegotiated joins use empty
metadata. A bit 3 join carries one usage byte. SESSION_ATTACH follows with both peer IDs,
the SessionID, initial control sequence zero and requested replication cap.
Egress either rejects the request with SESSION_ATTACH_REJECT or commits the Path
and sends SESSION_ATTACH_OK followed by PATH_READY_CAPABILITIES. Outside local
suspension only unrestricted joins may pipeline reliable retries. Egress MUST defer dispatch
until admission even when only Egress observed the outage.
Joining requires no replay of existing Stream state.

Path lifecycle messages are:

```text
PATH_HELLO
SESSION_ATTACH
SESSION_ATTACH_OK
SESSION_ATTACH_REJECT
PATH_READY_CAPABILITIES
PATH_DRAIN       stop admitting new data, finish acknowledged work
PATH_CLOSE       close this Path
SESSION_CLOSE    close the Session and all related Streams
STATUS_REPORT    Egress capacity and health report
HEARTBEAT        liveness and control sequence exchange
CONTROL_ACK      applied Path heartbeat sequence and selective ranges
SESSION_CONTROL  Session-scoped control operation and sequence
SESSION_CONTROL_ACK  highest contiguous applied Session control sequence
SESSION_CONTROL_CANCEL  opaque cancellation of a flow's control sequence
TICKET_REFILL    replenishment request on a surviving Path
PATH_PROMOTE     activate the carrying reserve
PATH_PROMOTE_ACK confirm promotion on that same Path
```

`PATH_DRAIN` is advisory and MAY be interrupted by an urgent failure. `PATH_CLOSE`
is final for that Path. `SESSION_CLOSE` is final for the Session; a new Session
is REQUIRED after terminal Path loss, suspension expiry or endpoint restart. Payload
layouts and drain reasons are defined by [wire-profile-v2](../wire-profile/spec.md#path-and-session-control).

#### Bilateral usage restrictions

Both senders MUST independently apply the authenticated usage filter before
selecting a carrier. An unpromoted reserve may carry only authentication and
join traffic, HEARTBEAT, CONTROL_ACK, STATUS_REPORT, TICKET_REFILL,
PATH_PROMOTE, PATH_PROMOTE_ACK, PATH_DRAIN and PATH_CLOSE. Receivers MUST
reject dispatch of business, Session control or its acknowledgements on a
reserve and close the offending Path. Status reports cannot confer business
capacity on a reserve. Peers exchange only usage permissions. Underlying
network identity and routing policy remain local.

Egress can schedule business only after queuing the acknowledgement on the
same ordered encrypted Path. Ingress can schedule business only after
authenticating that acknowledgement. Copy suppression excludes optional
copies, including control copies, even after promotion. Primary transmissions
and necessary retries follow ordinary rules. These restrictions are
independent of the Session replication allowance.

#### Suspension after final ready Path loss

Only a live, non-draining Session with mutually confirmed `SESSION_SUSPEND`
may enter `SUSPENDED` after involuntary transport loss. The owner MUST retain
the same Session slot and existing sockets only while business work,
authorization, resource capacity and an unexpired ticket or viable join remain.
The [lifecycle contract](../state-machines/spec.md) governs the transition.
Each owner measures 15 seconds from its own observation using a monotonic
clock. Retries cannot extend this deadline. Deliberate shutdown, authenticated
hard failure, lost trust, credential withdrawal and endpoint restart remain
terminal. Missing the deadline retires the SessionID and cancels pending joins.

The owner MUST block new business, respect all existing deadlines and charge
retained state to the existing limits. It MUST apply TCP backpressure, preserve
the original request, ACK, credit, data and close state, and discard queued
and newly arriving ordinary UDP datagrams. Reliable control stays queued.
A local recovery initiator MUST await authenticated readiness before business
transmission. Successful recovery reconciles outstanding work on the same
Session under the normal retry limits. New business still requires the
configured usable Path minimum and fresh admission status. If recovery fails,
no pending work or target socket can transfer to a fresh Session.

### 11. TCP Stream messages

```text
STREAM_OPEN      request_id, stream_id, target endpoint
STREAM_OPEN_OK   stream_id, target result metadata
STREAM_OPEN_ERR  stream_id, normalized error code
STREAM_DATA      stream_id, offset, stream flags, length-prefixed bytes
STREAM_ACK       stream_id, ACK ranges for the peer direction
STREAM_WINDOW    stream/session receive limits
STREAM_FIN       half-close one direction
STREAM_RST       abort the Stream with error code
```

`STREAM_OPEN` contains a unique RequestID. Retries with the same RequestID are idempotent at Egress. `STREAM_DATA` MAY be split across any number of Paths and MAY be sent concurrently for non-overlapping offsets. `STREAM_FIN` is ordered after all preceding bytes in its direction; `STREAM_RST` discards pending data and closes the target-side connection.

### 12. UDP messages

```text
UDP_OPEN         association identifier, target endpoint, options
UDP_OPEN_OK       association metadata
UDP_OPEN_ERR      normalized error code
UDP_DATAGRAM      association identifier, datagram sequence, payload
UDP_CLOSE         close association
```

UDP datagrams preserve boundaries and are independent of Path identity. A datagram MAY use any available Path, and Path migration does not recreate or rebind the Egress-side socket. Datagram sequence numbers are for diagnostics and OPTIONAL duplicate suppression; they do not imply reliable retransmission. The exact UDP payloads are defined in [wire-profile-v2](../wire-profile/spec.md#udp-session).

### 13. Error model

Errors are classified into five stable classes:

```text
LOCAL_POLICY       rejected by Ingress rules or listener policy
PATH_FAILURE       this Path cannot carry traffic
EGRESS_FAILURE     the Egress or Session is unavailable
TARGET_FAILURE     the Egress-to-target operation failed
RESOURCE_LIMIT     a bounded Egress or local resource is exhausted
```

Target FIN/RST and target connection errors are propagated as target results. A Path failure is not exposed as a target reset while another compliant Path remains available or the Session is validly suspended. An Egress or Session failure closes local connections so ordinary applications can retry.

Before a `STREAM_OPEN` or `UDP_OPEN` is admitted, Ingress MAY try another
compliant Egress candidate from the same captured generation after a Path or
resource failure. Once target admission succeeds, the Stream or Association is
bound to that Session; later Egress failure closes it and MUST NOT transparently
recreate the target connection. A stale Egress status blocks new business
admission but does not alone close existing work while Path heartbeat liveness
remains healthy.

### 14. Wire encoding defaults

The protocol uses a compact binary encoding with the following rules:

- integers use unsigned QUIC-style variable-length encoding;
- fixed-width integers, when REQUIRED, use network byte order;
- lengths count bytes, not encoded elements;
- strings are UTF-8 and are length-prefixed;
- endpoint addresses use an explicit address-family discriminator;
- v2 has no unregistered OPTIONAL fields or flags; future extensions require a
  profile-defined length-delimited extension;
- unknown mandatory frame types or malformed lengths terminate the Path;
- all length fields are checked before allocation;
- implementations MUST enforce both per-frame and aggregate Session limits;
- each frame is self-delimiting and cannot consume bytes belonging to the next frame.

Canonical encoding is REQUIRED for fields used in signatures, hashes, RequestID derivation, or control-message idempotency. Duplicate map keys and non-canonical integer encodings are rejected in those contexts.

The v2 hard caps, negotiated-limit rules, and conformance vectors are normative
in [wire-profile-v2](../wire-profile/spec.md#profile-limits). A peer MAY negotiate
values at or below those caps, never above them; every decoder enforces them
before allocation.

### 15. Protocol invariants

The following invariants are normative:

1. A Session has exactly one Ingress and one Egress.
2. A live Session has at least one `PATH_READY` Path except during bounded negotiated suspension.
3. A Stream belongs to exactly one Session for its entire lifetime.
4. A Stream offset is never reused for different bytes.
5. A Path failure cannot change a target socket's identity.
6. A target reset or FIN is propagated without being rewritten as a Path error.
7. A duplicate control message cannot execute its side effect twice.
8. A duplicate data range cannot be delivered twice to the target.
9. Session close prevents creation of new Streams.
10. Endpoint restart invalidates all prior Sessions and Paths.

### 16. Path transport abstraction

Each Transit adapter MUST supply a reliable ordered bidirectional byte stream
for TLS. A truncated frame or TLS error fails that Path. Independent Paths may
deliver frames in different orders. The Session preserves reliable control and
Stream data across surviving Paths. UDP_DATAGRAM preserves datagram boundaries
and has no Session-level retransmission.

### 17. Enrollment and authorization

Enrollment is an administrative operation performed separately on Ingress and Egress through a trusted local or out-of-band channel. PathChord does not use TOFU, automatic trust discovery, or an online third-party CA.

The enrollment record contains:

```text
IngressID
Ingress ML-DSA-65 public-key fingerprint
EgressID
Egress ML-DSA-65 public-key fingerprint
authorization state: enabled | disabled | revoked
OPTIONAL administrator labels
record generation
```

Ingress pins the canonical EgressID and its verified fingerprint. Egress maps
the authenticated Ingress fingerprint to its enabled IngressID. The encrypted
SESSION_ATTACH MUST match both logical IDs. A resumed join MUST bind to the
same live Session and its current authorization.

Authorization changes are generation-based:

- enabling an Ingress key permits new Paths and Sessions;
- disabling or revoking a key prevents new Paths immediately and closes all
  related Paths, Sessions, Streams, and Egress-to-target connections;
- existing authorization state is not silently upgraded after a failed configuration write;
- a changed static key requires the affected endpoint to restart;
- an Egress authorization-list update does not require Ingress restart when only the Egress-side list changes.

The enrollment control API is outside the data Path protocol. It MAY modify the Egress authorization database or configuration file, but MUST use atomic generation updates and preserve the previous valid record if validation or persistence fails.

### 18. Ingress control plane and management API

Ingress owns a typed command/query service for node metadata, subscriptions,
runtime snapshots, connections, metrics, and structured events. The service is
separate from the binary data Path and is the only component allowed to publish
mutable runtime snapshots.

The authoritative local management API is local-only:

```text
Linux   Unix domain socket
Windows named pipe
FreeBSD Unix domain socket
```

The `pathchord` CLI is the supported local management client. The API
authorizes callers through the operating-system ownership and permission model
of the socket or pipe. It is not exposed through the Transit Proxy or Egress
data Paths.

Management messages use a length-prefixed UTF-8 JSON envelope. The envelope
includes an API version, operation name, request ID, and typed request or
response body. Commands carry an actor, OPTIONAL expected generation, and
idempotency request ID. JSON is limited to management adapters; the data Path
continues to use the dedicated binary frame codec.

Ingress control operations include administrator node tag/label edits,
subscription creation/deletion, explicit subscription refresh, listener inventory
queries, and `system_proxy.get`, `system_proxy.enable`, and
`system_proxy.disable`. The get operation is a structured state query on every
platform. Enable and disable affect proxy settings only on Windows; Linux and
FreeBSD MUST return `UNSUPPORTED_OPERATION` for both mutations, while get
reports `enabled: false` and `platform_effect: unsupported`. The complete
operation, resource, response, error, pagination, and event registry is defined by the
[Ingress control-plane specification](../ingress-control-plane/spec.md); that document
is authoritative and this section MUST NOT be interpreted as a smaller subset.
Mutations publish dynamic snapshots atomically, require generation checks for
concurrent updates, retain the last successful subscription snapshot after
refresh failure, and produce structured audit events. `observed.*` and
runtime-owned quota fields cannot be written through administrator metadata
commands.

Ingress also publishes structured observation snapshots and bounded event
streams for nodes, Paths, Sessions, Streams, target connections, subscriptions,
and policy generations. Current state and metrics MUST be queryable without
parsing logs. `STATUS_REPORT` remains a compact authenticated data-Path health
message and is not the management or metrics API.

An OPTIONAL authenticated Web Gateway provides the frontend access point. It
calls the same typed command/query service and is disabled by default. The
selected built-in adapter exposes REST resources plus Server-Sent Events (SSE);
alternative adapters MUST preserve the same typed command/query, authorization,
redaction, audit, generation, and resource-limit contracts. The gateway MUST
NOT expose the local socket/pipe directly to a
browser, and it MUST NOT be reachable through a Transit Proxy or data Path. A
non-loopback bind requires explicit configuration, strong authentication,
origin controls, rate limits, redaction, and audit logging.

The running Egress process owns the Egress authorization store. The Ingress
control service owns Ingress node/subscription snapshots. Clients never edit a
database, configuration file, or subscription cache directly; they submit a
typed operation to the owning service.

Enrollment operations are transactional:

1. CLI submits an enrollment, disable, revoke, or delete request.
2. Egress validates identifiers, key encoding, duplicate identities, and policy constraints.
3. Egress writes the new authorization generation atomically to its database or configuration store.
4. Egress replaces its in-memory authorization snapshot without restarting.
5. Egress applies revocation or disable effects to live Paths, Sessions, and
   related target connections.
6. The API returns the applied generation and effective state.

If persistence succeeds but the in-memory update fails, Egress MUST roll back the persistent generation where possible; otherwise it reports the generation as `pending_apply`, rejects further mutations, and exposes the mismatch through status. If validation or persistence fails, no generation change is published.

Authorization changes that revoke or disable an Ingress are applied to new
handshakes immediately and then terminate all matching live Paths, Sessions,
Streams, and target connections.

### Security Considerations

Egress MUST validate the enrolled identity, current authorization and Session
binding before any business dispatch. Never trust a Transit Proxy as a peer
or use TOFU. Management interfaces MUST NOT expose private keys, handshake
material, bearer tokens, subscription credentials, ciphertext or application
payloads. Implementations SHOULD test bounded allocation, ticket invalidation,
key erasure and cleanup after termination or transport loss.

### Registry and Extension Policy

`wire-profile-v2` owns frame type, capability, error, and numeric-limit
registries. An implementation MUST NOT assign an unregistered value locally.
New values or payload fields require a new versioned profile or a profile-defined
length-delimited extension; an extension MUST define its negotiation, bounds,
unknown-value behavior, and security impact.

### Session authentication with TLS v2

In v2, Bootstrap binds the enrolled peer identities once per Session. A
candidate Path binds its TLS ticket to that Session and uses independent
transport keys. The protected attach carries the logical identities and
limits and remains subject to current Egress authorization. The Transit
Proxy carries bytes and does not participate in peer authentication.
Reliable work queued behind a failed attach has no business effects.
Cross-Path retries preserve RequestID, Session control sequence and TCP
offsets. The wire formats are defined in the [wire profile](../wire-profile/spec.md).

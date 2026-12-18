# PathChord state-machine specification

**English** | [简体中文](spec.zh-CN.md)

## Purpose

Define externally observable lifecycle states, transition ownership, admission guards, resource cleanup, retries, and scheduler controls for Egress relationships, Paths, Sessions, TCP Streams, UDP Associations, subscriptions, authorizations, and system-proxy state.

## Requirements

### Requirement: Complete lifecycle and admission contract

Lifecycle owners SHALL enforce all state graphs, guards, actions, failure reasons, timers, and retry rules in the [detailed contract](#detailed-contract). A Path SHALL become ready only after authentication, identity/authorization checks, capability negotiation, and limit negotiation; internal connecting or closed records SHALL NOT be exposed as usable resources.

#### Scenario: Path has not completed admission

- **WHEN** a Path has not completed the checks and negotiation required for `PATH_READY`
- **THEN** it is not reported as ready or admitted for business traffic

### Requirement: Draining and terminal Session cleanup

Draining Paths and Sessions SHALL reject new business work while retaining existing work according to their deadlines. Final Path loss outside negotiated suspension, whole-Egress restart, hard failure or authorization failure SHALL close affected resources and retire the SessionID. Failure or administrative drain of one configured Egress endpoint SHALL only affect Paths using that endpoint while another ready endpoint-backed Path remains eligible.

#### Scenario: Only draining Paths remain

- **WHEN** a Session contains ready draining Paths but no `ACTIVE` or `DEGRADED` Path
- **THEN** existing work may finish while new Streams and UDP Associations are rejected

#### Scenario: Last ready Path disappears

- **WHEN** the Session loses its last ready Path without meeting suspension guards
- **THEN** business resources close, the SessionID is retired, and any later Session uses a new SessionID

#### Scenario: One configured endpoint fails

- **WHEN** a listener or transport endpoint fails while another endpoint-backed Path remains `ACTIVE` or `DEGRADED`
- **THEN** only Paths using the failed endpoint enter failure or replacement, the Session remains alive, and existing business work on healthy Paths is retained

#### Scenario: The whole Egress runtime restarts

- **WHEN** all configured Egress listeners and the shared runtime restart or lose authorization state
- **THEN** the affected Session closes according to the existing endpoint-restart rule and recovery creates a fresh SessionID

### Requirement: Stream and association resource ownership

An opening TCP Stream SHALL use one idempotent RequestID and create at most one target connection; FIN SHALL follow preceding bytes and RST SHALL discard pending bytes. An open UDP Association SHALL own exactly one Egress-side socket context, retain datagram boundaries, and release its socket on its documented close transitions. A stalled Egress target write SHALL reset its Stream after a bounded no-progress interval.

#### Scenario: UDP drain deadline is reached

- **WHEN** a draining UDP Association reaches its deadline
- **THEN** its socket closes at the deadline without waiting for unfinished queued datagrams, and no new datagrams are admitted

#### Scenario: Target stops consuming an active write

- **WHEN** an Egress target blocks a pending Stream write beyond the no-progress deadline
- **THEN** Egress reports a target failure for that Stream and releases the target connection while other Streams continue

#### Scenario: Slow target continues consuming data

- **WHEN** a target accepts successive portions of a pending write within each no-progress deadline
- **THEN** the write continues until the complete byte sequence is delivered or the target reports an error

### Requirement: Atomic subscription refresh and failure retention

Subscription refresh SHALL evaluate the current revision and atomically publish successful dynamic generations. Refresh failure SHALL retain the last successful node snapshot, record a typed failure, and use bounded backoff; disabled or deleted sources SHALL obey their documented refresh and drain rules.

#### Scenario: Subscription refresh fails

- **WHEN** an enabled subscription's current refresh fails
- **THEN** the last successful snapshot remains available, a typed failure is recorded, and retry follows bounded backoff

### Requirement: Authorization transitions affect all matching resources

Disabled and revoked authorization records SHALL immediately reject new handshakes and terminate all matching live resources. Revocation SHALL be terminal for the record identity; re-enabling a disabled record SHALL require a new generation without resurrecting old Sessions.

#### Scenario: Disabled authorization is re-enabled

- **WHEN** a disabled authorization becomes `ENABLED` through a new generation
- **THEN** new Sessions can be admitted but an old SessionID is not restored

### Requirement: Platform scoped system-proxy restoration

The system-proxy owner SHALL validate the Windows listener, preserve exact previous settings, make repeated selection idempotent, and retain restoration state on failure. Linux and FreeBSD mutations SHALL return `UNSUPPORTED_OPERATION` while their state queries report an unsupported platform effect.

#### Scenario: Windows proxy restoration fails

- **WHEN** disabling an applied Windows system proxy cannot restore the saved values
- **THEN** the switch enters `FAILED`, keeps the saved values, and does not report `DISABLED`

### Requirement: Bounded scheduling and autoscaling guards

Scheduling SHALL preserve one immutable Egress Session policy snapshot, bounded fair service, relationship and directional quality weighting, and per-sender shared replication accounting. Capacity autoscaling SHALL use hysteresis, incremental-capacity exclusion, and counter resets. Planned capacity scale-in SHALL preserve the effective baseline and common minimum after all selected drains; every Path removed by planned capacity scale-in SHALL enter `DRAINING` first.

#### Scenario: Autoscaler scales a Path in

- **WHEN** surplus persists for the configured non-zero scale-in window and removing every selected drain candidate preserves sufficient capacity, another compliant usable Path, the effective baseline, and the Egress minimum
- **THEN** the selected Path enters `DRAINING` before removal, preserving the documented hysteresis and budget guards

#### Scenario: A draining Path cannot justify another drain

- **WHEN** the common minimum is two, two Paths are usable, and one additional Path is already draining
- **THEN** the owner rejects a planned drain of either usable Path and subtracts concurrently selected drain candidates when checking the minimum

#### Scenario: Spare capacity still belongs to the baseline

- **WHEN** the minimum is one, the effective baseline is three, three usable Paths remain, and business demand is zero
- **THEN** capacity scale-in retains all three Paths rather than shrinking to the admission minimum

#### Scenario: Several drains would cross the baseline

- **WHEN** the effective baseline is three and four usable Paths plus one draining Path exist
- **THEN** at most one additional usable Path may be selected for capacity scale-in and the already draining Path cannot justify a second selection

### Requirement: One owner validates lifecycle transitions

One Session/Path lifecycle owner SHALL validate every Path and Session transition, update the state, and emit its transition event. Protocol handlers, schedulers, and control adapters SHALL request transitions through that owner and SHALL NOT mutate lifecycle state directly.

#### Scenario: A peer requests an invalid transition

- **WHEN** a peer message would move a draining Session back to active
- **THEN** the lifecycle owner rejects the request, preserves the current state, and emits a typed diagnostic rather than applying a direct assignment

### Requirement: Service state and admission state are independent

The Egress service state SHALL express lifecycle and health, while a separate admission state SHALL express whether new target connections are currently accepted. `degraded` MAY allow or deny new work; `draining` and `down` SHALL deny it, with `down` closing related resources.

#### Scenario: Capacity is exhausted while a Session remains healthy

- **WHEN** Egress has ready Paths but no target-connection headroom
- **THEN** it reports `service_state=degraded` and `admission_allowed=false`, retains existing work, and returns a typed resource-limit result for new opens

### Requirement: Reconnected Sessions start fresh

When a Session closes because of Egress failure, Path loss, authorization failure, or protocol trust failure, its replacement SHALL use a new SessionID and capture the configured Egress policy. It SHALL recompute the requested and effective Path baselines from configuration and current ceilings while resetting demand targets, replication usage, retry/hysteresis state as allowed by trust guards, and Session lifecycle observations.

#### Scenario: Egress recovers after Session closure

- **WHEN** Ingress reconnects to the same configured Egress after the old Session was retired
- **THEN** the new Session uses its configured minimum and requested baseline with fresh demand observations, does not inherit the old load-expanded target, and does not reuse old Session state

#### Scenario: A busy Session reconnects while idle

- **WHEN** a Session previously expanded to six Paths with a configured baseline of three closes and its replacement starts without business demand
- **THEN** the replacement attempts to maintain the bounded baseline of three rather than inheriting six or falling back to one

### Requirement: Egress Session Path pool lifecycle

The Ingress owner SHALL maintain one authenticated Path pool per Egress relationship, independently of routing matches or business connections. Planned maintenance SHALL preserve eligibility and hard ceilings. A shortfall below the requested baseline SHALL not alone degrade service or deny admission while the minimum is met. Falling below the minimum SHALL deny new work without closing existing work solely for that shortfall; final Path loss SHALL retire the Session unless suspension applies.

#### Scenario: Ready Paths fall below the configured minimum

- **WHEN** an Egress requires two usable Paths and a failure leaves one authenticated non-draining ready Path
- **THEN** the Session is degraded, new Streams and UDP Associations are denied, existing work can continue on the remaining Path, and bounded recovery attempts restore the common minimum

#### Scenario: Draining Paths do not count toward the pool minimum

- **WHEN** a Session has only authenticated draining Paths
- **THEN** existing work follows drain deadlines, new business admission is denied, and no draining Path counts toward the minimum for new admission

#### Scenario: Last ready Path is lost

- **WHEN** the last ready Path in the common pool fails without suspension eligibility
- **THEN** all related business resources close and the retired SessionID is not reused

#### Scenario: A baseline Path fails above the minimum

- **WHEN** the minimum is one, the requested baseline is three, and a failure leaves two otherwise healthy usable Paths
- **THEN** existing and new business work remain permitted by the count guard while bounded maintenance attempts to replenish the third Path

#### Scenario: No business resources are open

- **WHEN** a configured Egress has an eligible candidate and permits new Path attachment but no Stream or UDP Association exists
- **THEN** the owner establishes or refills the bounded baseline without waiting for a business open or synthesizing a target connection

### Requirement: Endpoint failure preserves shared lifecycle ownership

Endpoint-specific Path failure SHALL be processed by the existing Session/Path lifecycle owner. Endpoint selection, listener accept loops, and endpoint health observations SHALL request transitions through that owner and SHALL not mutate Session or Path state directly. A replacement Path SHALL use a new PathID, while a whole Egress runtime restart remains a Session restart.

#### Scenario: A failed endpoint is replaced

- **WHEN** bounded recovery establishes a replacement Path through another configured endpoint
- **THEN** the lifecycle owner records the new Path under the existing Session or a fresh Session as required by the current Session state, with no reuse of a retired PathID

#### Scenario: All endpoint-backed Paths are draining

- **WHEN** every ready Path is associated with an endpoint that is draining or failed
- **THEN** the Session denies new business admission and follows the normal drain or last-ready-Path transition instead of treating a merely configured endpoint as ready

### Requirement: Directional Path capacity drives scaling

Ingress SHALL maintain upstream and downstream Path observations separately. The current Session target SHALL cover the effective baseline and the larger direction-specific Path requirement, bounded by hard resource ceilings. Each direction SHALL retain its own scheduler inputs, and demand changes SHALL recompute the target without making a past expansion the new baseline.

#### Scenario: Downstream is the bottleneck

- **WHEN** upstream demand fits one Path but downstream demand requires three
- **THEN** the physical Path target is at least three within hard ceilings and the upstream and downstream schedulers use their respective observations

#### Scenario: Capacity demand exceeds the baseline

- **WHEN** the effective baseline is three, fresh downstream capacity observations require five Paths, and the hard ceiling permits five
- **THEN** sustained demand can expand the pool to five without changing the configured baseline of three

#### Scenario: Demand falls after expansion

- **WHEN** a five-Path pool has a baseline of three and fresh directional observations show sustained spare capacity
- **THEN** the computed demand target can fall to three and the owner gradually drains surplus Paths subject to the scale-in guards

### Requirement: Autoscaling remains bounded and low-frequency

Path sampling, Session demand aggregation, and baseline maintenance SHALL use bounded counters and low-frequency work. Capacity expansion and contraction SHALL use independent hysteresis, and planned contraction SHALL preserve the effective baseline and common minimum. A known candidate capacity below scheduling overhead SHALL remain excluded; unknown capacity SHALL not prevent bounded baseline maintenance by being treated as zero.

#### Scenario: Unknown capacity at startup

- **WHEN** a Session has not collected enough fresh measurements for effective capacity
- **THEN** Ingress uses the configured Egress cap as a provisional scheduling ceiling, marks the observation provisional, and does not create unbounded extra Paths

#### Scenario: Idle startup has no measured Path capacity

- **WHEN** business demand is zero and Path capacity is unknown at startup
- **THEN** Ingress can establish the bounded configured baseline without fabricating a zero-capacity or measured-capacity sample and without repeatedly expanding beyond it

#### Scenario: No candidate can satisfy the target

- **WHEN** a requested baseline cannot be reached because every eligible attachment attempt fails
- **THEN** maintenance retains surviving Paths, exposes the shortfall, and uses bounded retries with backoff rather than a busy loop or repeated target connections

### Requirement: A single owner orders Path joins and terminal transitions

The Session owner SHALL serialize Path commitment with final ready Path loss, shutdown and authorization withdrawal. Ingress SHALL receive readiness confirmation before deliberately closing the last old ready Path during replacement. Terminal cleanup SHALL retire the SessionID, invalidate every ticket, cancel pending joins and release associated business resources immediately.

#### Scenario: Last ready Path fails while a candidate is joining

- **WHEN** final ready Path loss commits before candidate admission and suspension is unavailable
- **THEN** the Session closes immediately, the late completion is rejected and recovery requires a fresh SessionID and full mutual authentication

#### Scenario: Replacement commits first

- **WHEN** the replacement has committed locally before the old ready Path fails
- **THEN** the local owner retains the Session and its business resources on the surviving ready Path

### Requirement: Ticket exhaustion delays only joins

The endpoints SHALL maintain bounded Session-scoped ticket inventories and support replenishment over a ready Path. While a ready Path survives, exhaustion SHALL preserve the live Session and existing business traffic while delaying further joins.

#### Scenario: Failed joins consume the remaining tickets

- **WHEN** the last ticket is spent and a ready Path survives
- **THEN** Ingress requests replenishment on a ready Path and retries with a fresh ticket when available

#### Scenario: Last Path fails while awaiting refill

- **WHEN** the last ready Path is lost before replenishment completes and no valid ticket or viable join remains
- **THEN** terminal cleanup takes precedence and a late refill cannot restore the Session

### Requirement: Stream recovery follows contiguous acknowledgment progress

Each sender SHALL use bounded exponential retry backoff with jitter for retained TCP data. A fixed retry count alone SHALL NOT reset the Stream. While data remains outstanding, 30 seconds without an advance of the contiguous acknowledged prefix SHALL reset only that Stream. A fully covering queued ACK MAY suppress a timer retry but SHALL NOT release credit, extend the deadline or bypass ordered control processing.

#### Scenario: A delayed ACK arrives after several retries

- **WHEN** a Stream has retried a range three times and its contiguous ACK prefix advances before the deadline
- **THEN** the Stream stays open and any remaining data receives a fresh no-progress interval

#### Scenario: A control gap delays a covering ACK

- **WHEN** a valid ACK waits behind an earlier control
- **THEN** the sender retains its bytes and credit until ordered application or Stream termination

#### Scenario: A hole persists while later bytes are acknowledged

- **WHEN** the contiguous ACK prefix remains unchanged for 30 seconds with retained data
- **THEN** the sender resets the stalled Stream and preserves other Streams and Paths

### Requirement: Bounded suspension after involuntary final Path loss

The Session owner SHALL enter `SUSPENDED` only on involuntary transport loss of the last ready Path of a live, non-draining Session with negotiated suspension, retained business work, valid authorization, available resources and an unexpired ticket or viable authenticated join in progress. It SHALL set a local monotonic deadline 15 seconds from observing the loss. Existing shorter deadlines SHALL prevail.

#### Scenario: A retry races expiry

- **WHEN** a replacement is still handshaking or commits at or after the deadline
- **THEN** expiry wins, the owner releases all retained resources and invalidates tickets, and late callbacks cannot restore the retired SessionID.

#### Scenario: A replacement commits in time

- **WHEN** the owner validates the same Session and commits a fresh ready Path strictly before expiry
- **THEN** it cancels suspension, resumes existing work under normal admission guards and ignores stale timers from that suspension.

#### Scenario: Authorization changes during suspension

- **WHEN** authorization is withdrawn, trust fails, an endpoint restarts, an authenticated hard-down or close arrives, or the owner stops the service
- **THEN** terminal cleanup takes precedence immediately even if a recovery handshake is pending.

### Requirement: Suspended resource accounting

Suspended Sessions SHALL continue to consume all applicable Session, socket, buffer and peer quotas. Owners SHALL keep flow, progress, idle and ticket timers running, never extend the grace interval on failed attempts and retire on resource exhaustion, loss of all recovery credentials or release of the last business resource. They SHALL report suspension, duration, recovery or terminal reason without exporting secrets.

#### Scenario: Resource pressure while offline

- **WHEN** a suspended Session cannot retain required state under its limits
- **THEN** the owner closes it, releases the charges exactly once and permits only fresh authenticated bootstrap if policy allows.

### Requirement: Authenticated reserve lifecycle

A negotiated standby SHALL count against Path and resource ceilings and remain ready for Session liveness. It SHALL contribute zero business capacity and SHALL NOT satisfy the usable minimum or target before promotion. In hot standby Ingress SHALL maintain at most one cellular reserve per Session by default. A reserve SHALL NOT cause scale-in of the last business Path.

#### Scenario: Only the reserve remains

- **WHEN** the last business Path fails while the reserve remains authenticated
- **THEN** the Session stays live, new opens wait for ordinary admission conditions and only explicit permitted promotion enables data transfer. If promotion fails, close the reserve after bounded retries and apply normal final-Path rules.

#### Scenario: Metered permission disappears during promotion

- **WHEN** the user withdraws permission while a promotion acknowledgement is pending
- **THEN** Ingress stops using the affected socket immediately and retires it. A late acknowledgement cannot restore eligibility.

#### Scenario: No spare capacity for a reserve

- **WHEN** the hard Path ceiling leaves no slot after satisfying required active capacity
- **THEN** Ingress reports hot standby unavailable without evicting required active Paths or exceeding the ceiling.

### Requirement: Withdraw a staged identity independently

An Egress authorization SHALL accept at most one distinct staged fingerprint. Promotion SHALL retire the previous primary. Cancellation SHALL retire only the staged fingerprint. Either withdrawal SHALL invalidate matching tickets, stop pending admissions, close affected Sessions and report cleanup while preserving the retained fingerprint and record state. Revocation SHALL remain terminal.

#### Scenario: Cancellation with both identities active

- **WHEN** a staged fingerprint is cancelled while both fingerprints have live Sessions
- **THEN** only staged Sessions and their dependent resources are retired and new authentication with the staged identity fails

#### Scenario: Revoked during review

- **WHEN** revocation commits before a pending key action
- **THEN** neither promotion nor cancellation can reactivate the record

### Requirement: Single-use invitation lifecycle

An invitation SHALL bind one Egress and an expiry. Only one unexpired submission may atomically move it from issued to pending. Explicit approval of the verified device SHALL atomically commit enrollment and mark the invitation approved. Expiry or cancellation from issued or pending and rejection from pending SHALL be terminal. Restart SHALL preserve consumption and expiry. Idempotent replay SHALL NOT create additional grants.

#### Scenario: Concurrent submissions

- **WHEN** two devices submit the same invitation simultaneously
- **THEN** at most one request becomes pending and neither device gains access through submission

#### Scenario: Expired pending review

- **WHEN** the deadline passes before approval commits
- **THEN** approval fails and no authorization is created

## Detailed contract

This document defines externally observable lifecycle states and the guards and
actions that make a transition valid. A manager MAY keep an internal record in a
connecting or closed phase, but it MUST NOT expose that record as a usable
Session, Path, Stream, or association.

The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** in
this document are to be interpreted as described by [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119)
and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174). They have normative
force only when written in uppercase.

### Shared rules

`PATH_READY` is the protocol admission point. Egress signals it with
`PATH_READY_CAPABILITIES`. A Path is **ready** only after the TLS handshake,
identity and authorization checks, capability negotiation,
and limit negotiation have succeeded. `ACTIVE` and `DEGRADED` Path states are
ready states; `DRAINING` is still authenticated and MAY finish existing work,
but it is not eligible for new business work.

Except during bounded `SUSPENDED` retention, a protocol-live Session MUST contain
at least one ready Path, including a draining Path. A Session MAY admit a new Stream or UDP Association only when it
contains at least one business-eligible `ACTIVE` or `DEGRADED` Path. A Session with only draining
Paths is a closing Session and MUST reject new business operations.

Every transition has one owner. The Ingress Session manager owns Session and
Path admission; the Egress owns target and authorization effects; the Stream or
association owner owns byte/datagram completion. A peer message can request a
transition, but the owner validates its guard before applying the action.

### Egress relationship and service state

The relationship state graph is:

```text
CONFIGURED → CONNECTING → CONNECTED
CONNECTING → DOWN
CONNECTED → DEGRADED
DEGRADED → CONNECTED
CONNECTED/DEGRADED → DRAINING
CONNECTED/DEGRADED/DRAINING → DOWN
DOWN → CONNECTING
```

`CONNECTED` means `connected=true`: at least one authenticated,
bidirectional, ready Path exists. The externally reported service state is
derived as follows:

| Service state | Guard |
|---|---|
| `up` | `connected=true`, not draining, and all current admission requirements are met |
| `degraded` | `connected=true`, not draining, but capacity, the common admission minimum, or capability requirements are not met |
| `draining` | administrative drain is active; new flows are rejected while existing work finishes |
| `down` | no ready Path or administrative shutdown/authorization failure is active |

`CONNECTED` and `DEGRADED` are relationship-manager states; `up` and
`degraded` are service-state values. During suspension, local connectivity
is false and new work is unavailable. This observation alone MUST NOT trigger
a terminal relationship transition. An authenticated hard-down report still
terminates the Session immediately. Terminal `DOWN` closes related Sessions,
Streams, UDP Associations, local connections, and Egress target connections.
The manager MAY retry `DOWN → CONNECTING` with bounded exponential backoff
when configuration and authorization permit it.

Egress authored resource limits are global aggregate wire capacity and global
inbound target-connection capacity. Pending target dials reserve a slot before
the dial and release it on success, failure, timeout, or reset. Resource
exhaustion reports degraded service with denied admission and a stable
`RESOURCE_LIMIT`/connection-limit reason; it does not close existing work.

### Path

```text
DISCOVERED → PROBING → ACTIVE
PROBING → FAILED
ACTIVE ↔ DEGRADED
ACTIVE/DEGRADED → DRAINING → CLOSED
ACTIVE/DEGRADED → FAILED → CLOSED
PROBING/FAILED → CLOSED
```

`ACTIVE` means the Path has reached `PATH_READY` and is eligible for new
business traffic. `DEGRADED` remains ready but receives reduced allocation
because its quality or capacity is below policy. `DRAINING` stops new
admission, retains existing work until acknowledged or a drain deadline, and
then becomes `CLOSED`. A failed TLS handshake, a TLS record authentication failure, or
an authorization disable/revoke is a `FAILED` transition and does not become a
target error by itself.

The Path owner MUST emit a change event for every state transition. A quality
sample MAY move `ACTIVE ↔ DEGRADED`; recovery allocation MUST be stabilized by
the scheduler. A drain deadline or transport failure closes the Path even when
outstanding work remains.

### Session

```text
CONFIGURED → CONNECTING → ACTIVE
ACTIVE ↔ DEGRADED
ACTIVE/DEGRADED → SUSPENDED → ACTIVE
SUSPENDED → CLOSED
ACTIVE/DEGRADED → DRAINING
CONNECTING → CLOSED
CONFIGURED → CLOSED
ACTIVE/DEGRADED/DRAINING → CLOSED
```

`ACTIVE` requires at least one business-eligible `ACTIVE` or `DEGRADED` Path and permits new
business operations. `DEGRADED` has at least one ready Path but fails a current
capacity, common-minimum, or capability requirement. Falling below the
requested baseline alone does not make the Session degraded. `DRAINING` rejects new
Streams and associations and waits for existing work; it MAY contain ready
draining Paths. On final ready Path loss the owner MUST apply the suspension
guards below. If any guard fails, it closes all business resources, retires
the SessionID and permits a new `CONFIGURED` record with a fresh SessionID.

#### Reserve promotion

The `path-usage/1` reserve flag is independent of Path health. Authenticated
reserves count toward total readiness and hard ceilings. Exclude them from
usable counts, baselines, demand targets, Transit weight divisors, capacity
and scale-in headroom. A reserve-only Session stays live, denies new business
and does not enter `SUSPENDED` solely because the usable count is zero.
Retain TCP work within ordinary deadlines and buffer limits. Discard ordinary
UDP datagrams during the pause. Last ready Path loss independently invokes
the suspension guards.

Ingress can request promotion only on an authorized non-draining reserve.
Each Path permits one outstanding promotion. Retry at one-second intervals
for at most three total sends and retire the Path one second after the final
send without an ACK. Closure, timeout, withdrawal of permission or cancellation
prevents late ACKs from reactivating it. Egress re-acknowledges duplicates
on the same Path without a second transition. On promotion both sides
recompute usable capacity and still check minimum admission and health.
Returning to standby requires a new independent restricted join.

#### Suspension guards and recovery

Only a live `ACTIVE` or `DEGRADED` Session with negotiated `SESSION_SUSPEND`
(bit 2) can enter `SUSPENDED`. Transport failure or heartbeat timeout must
remove the final non-draining ready Path. Planned drain or closure, invalid
authentication, protocol failure, administrative shutdown and idle maintenance
alone MUST NOT trigger suspension. The owner must retain business work, valid
authorization, sufficient quota and an unexpired unused ticket or a viable
in-flight join holding an unexpired ticket claim.

During suspension the ready and usable counts are zero. Keep the Session slot,
its SessionID, local and target sockets and reliable state charged to normal
limits. Reject new opens, apply TCP backpressure, preserve ACK progress,
RequestIDs, offsets, credits, cancellation and half-closes. Drop queued and
new ordinary UDP datagrams without replay. Keep unexpired associations and
their existing target socket identities. Flow, progress, ticket and idle timers
continue. Losing the last business resource, exhausting all recovery credentials
or failing to retain state within limits ends suspension immediately.

Each endpoint uses its own monotonic observation time plus 15 seconds.
Neither retries nor duplicate loss events move the deadline. The owner MUST
recheck the ticket claim, binding, authorization and expiry at commit. A timely
authenticated join with a fresh PathID and independent keys restores the same
Session. Re-evaluate normal capacity and admission guards immediately and
resume only outstanding work. Ignore obsolete timers. At or after expiry,
cleanup wins even over a pending handshake. Retire all tickets and pending
claims and release resources exactly once. Any replacement after retirement
requires fresh mutual authentication and a new SessionID.

#### Terminal events

Endpoint restart, Egress hard failure, or authorization disable/revoke closes
the Session and all related target resources. Endpoint restart and
authorization failure MUST NOT automatically resume the old SessionID.
Heartbeats and their acknowledgements are Path-local. Session control
retransmissions use ready, policy-compliant Paths and are deduplicated by the
Session control sequence.

An authenticated future Stream ACK that covers bytes outside the locally
emitted interval set is a Session trust failure, not an isolated Path failure.
The owner closes every Path and business resource, retires the SessionID, and
permits bounded recovery with a new SessionID. Repeated trust failures within
the configured window open a circuit breaker without automatically revoking
authorization.

### TCP Stream

```text
NEW → OPENING → OPEN
NEW/OPENING → CLOSED
NEW/OPENING → RESET
OPEN → HALF_CLOSED_LOCAL
OPEN → HALF_CLOSED_REMOTE
HALF_CLOSED_LOCAL/HALF_CLOSED_REMOTE → CLOSED
HALF_CLOSED_LOCAL/HALF_CLOSED_REMOTE → RESET
OPEN → RESET
```

`OPENING` owns one idempotent RequestID and creates at most one target
connection. A successful target dial enters `OPEN`; a policy, Egress, or target
failure enters `RESET` or `CLOSED` with a normalized error. FIN is ordered
after preceding bytes and changes only its direction. RST discards pending
bytes and closes the target connection. A Stream remains bound to its Egress
and Session while its data MAY move between eligible Paths.

Each Stream direction starts its 30-second ACK progress timer when the first
chunk is retained and stops it when no retained data remains. Only an applied
ACK advancing the contiguous prefix renews it. Duplicate, sparse and queued
ACKs cannot renew it. Timer retries use the Path estimate with a floor based
on recent unretried data ACK latency and bounded exponential backoff with
jitter, capped at five seconds. A lost Path can trigger immediate failover.
A local queue refusal consumes no retry.

Egress starts the no-progress timer when a target write is pending and renews it after each successful partial write. A pending write shutdown also has a deadline. On expiry, Egress resets the affected Stream, releases the target reservation and returns the Session receive credit consumed by its discarded bytes.

### UDP Association

```text
NEW → OPENING → OPEN
NEW/OPENING → CLOSED
NEW/OPENING → RESET
OPEN → DRAINING → CLOSED
OPEN → RESET
```

An `OPEN` association owns exactly one Egress-side socket context. Datagrams
preserve boundaries and are not reliably retransmitted by the aggregation
layer. `DRAINING` rejects new datagrams, allows already accepted datagrams to
expire or complete, and closes the socket at its deadline. Session close,
target failure, endpoint restart, and authorization disable/revoke close the
association and release the socket context.

### Subscription refresh

```text
DISABLED → ENABLED
ENABLED → REFRESHING
REFRESHING → ENABLED
REFRESHING → FAILED
FAILED → REFRESHING
ENABLED → DISABLED
ENABLED/DISABLED/FAILED → DELETED
```

`REFRESHING` evaluates the current subscription revision. Success atomically
publishes one dynamic generation and returns to `ENABLED`; failure retains the
last successful node snapshot, records a typed failure, and uses bounded
backoff before retry. `DISABLED` subscriptions do not refresh. Deletion
removes the source from future refreshes and drains nodes imported solely from
that source.

Document fetch/parse failures and individual node failures are distinct.
Valid siblings may publish while invalid or unsupported nodes remain visible
and unselectable with redacted diagnostics. Bounded provider expansion may
retain failed providers' prior nodes while other providers succeed. Cache
reload preserves these failure states; the [Transit Proxy contract](../transit-proxies/spec.md)
defines normalization, validation, and metadata ownership.

### Authorization record

```text
PENDING → ENABLED
PENDING → DISABLED
PENDING → REVOKED
ENABLED → DISABLED
ENABLED → REVOKED
DISABLED → ENABLED
DISABLED → REVOKED
```

`PENDING` is used only while a validated generation is being committed. An
`ENABLED` record permits new Paths. Both `DISABLED` and `REVOKED` immediately
reject new handshakes and terminate every matching live Path, Session, Stream,
UDP Association, and Egress-to-target connection. `REVOKED` is terminal for
the record identity; a new enrollment record is REQUIRED. `DISABLED` MAY be
returned to `ENABLED` through a new generation, which permits new Sessions but
does not resurrect an old SessionID.

### Windows system-proxy switch

The switch is owned by the control plane and is independent of Listener
lifecycle:

```text
DISABLED → APPLYING
APPLYING → APPLIED
APPLYING → FAILED
APPLIED → RESTORING → DISABLED
APPLIED → FAILED
FAILED → APPLYING
```

`APPLYING` MUST verify that the requested `listener_id` resolves to an HTTP, SOCKS, or Mixed Listener on Windows. Enabling the already-selected listener is idempotent
and MUST return the current applied state without rewriting saved values.
`APPLIED` MUST record the exact previous environment and operating-system proxy
values. Disable MUST restore those values; a restore failure enters `FAILED`,
retains the saved values, and MUST NOT report `DISABLED`. Linux and FreeBSD MUST reject
enable/disable as `UNSUPPORTED_OPERATION` and MUST NOT enter this state machine.
Their `system_proxy.get` response MUST report `enabled: false` and
`platform_effect: unsupported`.
Every transition emits `system_proxy.changed` with the listener ID, platform
effect, and error or restoration state.

### Scheduler and autoscaling guards

Each admitted Stream and UDP Association uses the immutable TrafficPolicy
snapshot captured by its Egress Session. Business-class priority/share is not a
public configuration surface. The scheduler gives bounded fair service and
rotates among backlogged Streams. A Stream's FIN is emitted only after its
queued DATA is sent and acknowledged; a closed Stream observation may remain in
the bounded recent history.

For each eligible Path, the scheduler computes:

```text
score(path) = relationship_weight
              × billing_multiplier
              × advertised_effective_capacity
              × quality_factor
```

`quality_factor` is bounded and derived from congestion window, RTT, jitter,
loss, and reordering. Its coefficients are configuration, but it MUST be
monotonic so worse quality cannot increase a Path score. A relationship's
weight is shared by all its Paths before Path scores distribute that share.
Required control and ordinary retransmission are reserved before optional
business replication. Each sender's optional copies MUST NOT consume more than
the remaining outbound Session allowance; upstream and downstream are bounded
independently by the accepted scalar cap.

Let `R` be the configured requested baseline (the explicit target, or the
common minimum plus one when omitted), `H` the current hard runtime/negotiated
Path ceiling, and `B = min(R, H)` the effective baseline. The current
demand-derived target is `min(H, max(B, directional capacity need))`; it is
recomputed from current observations rather than retained as a historical
peak. A runtime ceiling that prevents reaching `R` is observable and does
not rewrite the configuration or lower the common minimum. A ceiling below
the common minimum retains the existing admission-shortfall behavior.

The autoscaler MUST use hysteresis: capacity scale-out MAY add a Path after
aggregate capacity is below demand or the current target exceeds the usable
count for a configured consecutive sample window. Baseline refill and failed
Path recovery MAY start without the capacity shortfall window, independently
of business connections, but MUST respect bounded attempts/backoff,
authorization, admission, eligibility, candidate exclusions, in-flight
attachments, and hard ceilings. Zero idle demand alone is not a reason to
exclude an eligible baseline Path or invent a capacity measurement.

Capacity scale-in MAY remove a Path only after surplus persists for a
separate non-zero low-utilization window, stabilized recovery, and cooldown.
It MUST remove at most one Path per decision, enter `DRAINING` first, and
verify that all selected capacity drains leave the effective baseline, common
admission minimum, and enough usable Path capacity for current directional
demand. Draining Paths and unpromoted reserves do not count toward these thresholds. Mandatory hard
failure, authorization, trust, administrative, or resource-limit transitions
retain their existing priority and may reduce the pool below its requested
baseline.

A Path MUST be excluded when its known incremental capacity is below
scheduling overhead, with a bounded reason exposed in observations. Unknown
capacity MUST NOT be represented as measured zero or prevent bounded baseline
maintenance. Opposite-direction counters MUST reset after a scaling
transition or failed probe. Thresholds and windows MAY be configured, but
these guards, hysteresis, drain action, and budget accounting are normative.

### Transition effects and failure reasons

| Trigger | Required guard and action |
|---|---|
| Path authentication and attach succeed | identity, EgressID, capability, and limits match. Create or join one Session and emit `SESSION_ATTACH_OK` followed by `PATH_READY_CAPABILITIES` |
| Last ready Path lost | emit `session.changed`, suspend only when all guards pass, otherwise retire immediately |
| Recovery join committed before expiry | retain SessionID, resume existing work and check new admission separately |
| Suspension expires or retention becomes impossible | release business resources, invalidate tickets, retire SessionID and allow fresh bootstrap only under policy |
| Path drain | no new work on that Path; finish acknowledged work until deadline, then close |
| Authenticated Egress hard failure or endpoint runtime restart | close all related resources and retire the SessionID |
| Authorization disable/revoke | atomically publish the authorization generation, reject new handshakes, close all matching live resources |
| Subscription refresh failure | retain last successful snapshot, emit `subscription.changed` with failure, retry with bounded backoff |
| Resource limit | reject the new operation or apply backpressure according to its resource class; never silently drop accepted TCP bytes |

Close reasons are stable identifiers: `last_path_lost`, `egress_unavailable`,
`endpoint_restart`, `authorization_disabled`, `authorization_revoked`,
`drain_deadline`, `target_failure`, `local_policy`, `path_failure`, and
`resource_limit`. Every close event includes the reason and the generation that
caused it.

Session observations expose `suspension_count`, `suspension_recoveries`,
`suspension_expired`, `suspension_rejected` and `suspension_udp_drops`.
Count entry once, classify its outcome once as recovered, expired or otherwise
terminated and count discarded datagrams independently. Report elapsed or
last duration as `suspension_duration_ms` and the bounded outcome as
`suspension_last_reason`. Preserve role totals after retirement without double
counting. Suspended Session counts are a subset of live Sessions. No observation
may contain tickets, key material or payloads.

### Timers and retries

Handshake, attach, target-open, heartbeat, drain, subscription refresh, and
control retransmission timers are bounded configuration values. A timeout MUST
produce a typed failure and a state transition; it MUST NOT leave a half-open
resource. Retries use bounded exponential backoff with jitter, reset after a
successful transition, and are suppressed after endpoint restart or terminal
authorization revocation.

### TLS v2 join and terminal order

The Session owner orders Path commitment and final ready Path loss. If the
replacement commits first it counts as ready. If the last ready Path is lost
first, the owner checks suspension guards before deciding whether to retire.
A late completion cannot restore a retired Session. No ticket refill is
possible at zero ready Paths. A failed join spends its ticket. During
planned rotation Ingress waits for readiness confirmation before closing the
last old ready Path. Ticket exhaustion delays joins while a ready Path
continues business and can carry a refill request.

### Invitation and key transitions

An Egress permits at most 128 open invitations. Each expires 600 seconds
after issuance. Submission consumes the token and moves `issued` to `pending`
with one device ID, fingerprint and independent receipt digest. Approval
matches both device fields and commits authorization with `approved` in
one transaction. Rejection changes only `pending` to `rejected`.
Cancellation and expiry take `issued` or `pending` to `cancelled` or
`expired`. Terminal states cannot be reopened. Restart, replay and failed
approval cannot extend the deadline or restore a consumed token.

Staging, promotion and cancellation preserve the authorization state.
A stale generation or different staged fingerprint aborts the mutation.
Retiring a fingerprint removes its pending admissions and tickets and
closes only its Sessions and dependent Paths, Streams, UDP Associations
and targets. Record-wide disable or revoke applies to both identities.

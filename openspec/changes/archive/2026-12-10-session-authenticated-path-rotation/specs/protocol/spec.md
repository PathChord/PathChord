# Protocol delta

## MODIFIED Requirements

### Requirement: Complete protocol contract

Implementations claiming protocol conformance SHALL satisfy the complete detailed contract and the referenced `wire-profile-v2` contract together. These requirements and scenarios supplement the detailed invariants, message semantics, and management boundaries.

#### Scenario: Last ready Path is lost

- **WHEN** a Session loses its last `PATH_READY` Path
- **THEN** both roles retire the Session on observing the loss, release its business resources and require fresh mutual authentication for its replacement

### Requirement: Explicit trust and independent Path admission

The first Path SHALL establish a fresh Session through mutually authenticated hybrid key establishment bound to enrolled IngressID and EgressID. Each subsequent Path SHALL prove live Session membership in both directions without using long-term credentials again. Every Path SHALL install independent directional traffic keys before readiness. Implementations SHALL preserve explicit enrollment and SHALL NOT use TOFU or treat the Transit Proxy as an authenticated peer.

#### Scenario: Authenticated key lacks authorization

- **WHEN** Session establishment authenticates an initiator credential that has no enabled Egress authorization record
- **THEN** the Path is rejected before `PATH_READY` and carries no business traffic

#### Scenario: Authorization is disabled or revoked

- **WHEN** an Ingress authorization is disabled or revoked through an applied authorization generation
- **THEN** new Paths are rejected immediately and the matching live Paths, Sessions, Streams, and target connections are terminated

### Requirement: Reliable control and flow Path restrictions

Session control SHALL use its Session-wide sequence space, duplicate suppression, dependency ordering, retention, and retransmission until acknowledged or the Session transport closes. Control and data SHALL use the common Egress Session Path pool without per-flow eligible subsets; cancellation SHALL preserve the opaque cancellation boundary.

#### Scenario: Flow loses all eligible Paths

- **WHEN** the last ready Path in a flow's common Session pool is lost
- **THEN** the Session closes and its pending work cannot migrate into a fresh Session

#### Scenario: One flow is cancelled while the Session remains live

- **WHEN** an opening or active flow is locally cancelled while other flows remain in the Session
- **THEN** the existing opaque cancellation encoding can replace or advance that flow's control sequence without revealing its target or business data, and other flows continue

### Requirement: Egress hard failure closes the Session

An authenticated Egress hard-down report, authorization failure, or loss of the last ready Path SHALL close the related Session and business resources. A replacement connection SHALL use a new SessionID; `degraded` and stale status SHALL retain existing work unless a separate hard failure occurs.

#### Scenario: Egress reports down

- **WHEN** a fresh authenticated Egress report says `connected=0` and `service_state=down`
- **THEN** Ingress closes the related Paths, Session, Streams, UDP Associations, local connections, and target connections, then retires the SessionID

## ADDED Requirements

### Requirement: Pipelined join preserves business semantics

Ingress MAY send an encrypted join request followed immediately by business frames after its TLS Finished. Egress SHALL verify Finished and commit admission before dispatching any such frame. When join confirmation is lost while the Session remains live, retries SHALL preserve RequestID, control sequence and Stream offsets. Ordinary UDP datagrams SHALL NOT be automatically retransmitted.

#### Scenario: Confirmation is lost after an open executes

- **WHEN** Egress dispatches a Stream open on a newly admitted Path and the confirmation is lost
- **THEN** retrying the open on a surviving eligible Path creates at most one target connection

#### Scenario: Rejected join carries business data

- **WHEN** buffered business frames follow a rejected join
- **THEN** Egress discards them without opening a target or changing business state

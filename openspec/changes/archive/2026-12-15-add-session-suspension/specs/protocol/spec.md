# Session suspension in protocol

## MODIFIED Requirements

### Requirement: Complete protocol contract

Implementations claiming v2 conformance SHALL satisfy the complete [detailed contract](../../../../../specs/protocol/spec.md#detailed-contract) and the [v2 wire profile](../../../../../specs/wire-profile/spec.md#tls-13-wire-profile-v2) together. These requirements and scenarios supplement the detailed invariants, message semantics, and management boundaries.

#### Scenario: Last ready Path is lost

- **WHEN** a Session loses its last `PATH_READY` Path
- **THEN** each owner suspends only an eligible negotiated Session and otherwise retires it immediately with fresh mutual authentication required for replacement

### Requirement: Reliable control and flow Path restrictions

Session control SHALL use its Session-wide sequence space, duplicate suppression, dependency ordering, retention, and retransmission until acknowledged or the Session transport closes. Control and data SHALL use the common Egress Session Path pool without per-flow eligible subsets; cancellation SHALL preserve the opaque cancellation boundary.

#### Scenario: Flow loses all eligible Paths

- **WHEN** the last ready Path in a flow's common Session pool is lost
- **THEN** pending work remains bound to the same Session during eligible suspension and is discarded on closure, never migrated into a fresh Session

#### Scenario: One flow is cancelled while the Session remains live

- **WHEN** an opening or active flow is locally cancelled while other flows remain in the Session
- **THEN** the existing opaque cancellation encoding can replace or advance that flow's control sequence without revealing its target or business data, and other flows continue

### Requirement: Egress hard failure closes the Session

An authenticated Egress hard-down report, authorization failure, or final Path loss ineligible for suspension SHALL close the related Session and business resources. A replacement connection SHALL use a new SessionID; `degraded` and stale status SHALL retain existing work unless a separate hard failure occurs.

#### Scenario: Egress reports down

- **WHEN** a fresh authenticated Egress report says `connected=0` and `service_state=down`
- **THEN** Ingress closes the related Paths, Session, Streams, UDP Associations, local connections, and target connections, then retires the SessionID

## ADDED Requirements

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

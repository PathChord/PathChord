# Wire-profile delta

## MODIFIED Requirements

### Requirement: Complete canonical wire contract

A v2 implementation SHALL satisfy every layout, registry, limit, failure rule, and conformance-vector obligation in the detailed contract. The v2 registry SHALL use the finalized Session budget, status, and admission layouts and SHALL NOT expose provisional PathRebind or TrafficClass extensions.

#### Scenario: Provisional frame is presented

- **WHEN** a peer presents a frame code reserved for the removed `PathRebind`, `PathRebindAck`, `STREAM_OPEN_CLASS`, or `UDP_OPEN_CLASS` extensions
- **THEN** the receiver treats the code as unassigned v2 input and closes only the carrying Path according to malformed-frame rules

#### Scenario: Deterministic vector round trip

- **WHEN** an implementation encodes and decodes a published v2 conformance vector
- **THEN** both operations reproduce the exact canonical bytes, including the establishment and join transcript vectors

### Requirement: Profile identity and capability negotiation

Peers SHALL use protocol version 2, authenticated role and enrolled peer identifiers, and one negotiated capability set across a Session. Unknown capability bits SHALL be ignored; an absent configured REQUIRED capability SHALL reject attachment with `EGRESS_FAILURE`.

#### Scenario: Required capability is absent

- **WHEN** the peer's capability set omits a configured REQUIRED capability
- **THEN** the attachment is rejected with `SESSION_ATTACH_REJECT` and `EGRESS_FAILURE`

#### Scenario: Unsupported version is presented

- **WHEN** a peer presents a protocol version other than 2
- **THEN** the Path is rejected before `PATH_READY`

## ADDED Requirements

### Requirement: Establishment and Path join bind distinct transcripts

Session establishment SHALL provide hybrid key exchange and mutual post-quantum credential authentication. Every subsequent Path SHALL use a fresh, mutually confirmed Session-secret exchange bound to both roles, the selected profile, SessionID, new PathID and fresh contributions from both peers. Joins SHALL yield independent directional keys, preserve Session-wide limits and reject application data before admission.

#### Scenario: Entire Path set turns over

- **WHEN** both endpoints retain an authorized Session and a new transport through another Transit Proxy completes a join
- **THEN** each accepts the new Path without the original Path or long-term credential operations

#### Scenario: Recorded join arrives on another transport

- **WHEN** a candidate supplies an old confirmation, an unknown SessionID or an already committed PathID
- **THEN** it cannot become ready, advance Session state or close a retained Session

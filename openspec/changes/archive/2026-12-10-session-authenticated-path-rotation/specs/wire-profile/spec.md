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

### Requirement: Independent authenticated nonce and replay state

Each ordered Path SHALL use TLS 1.3 records directly with independent directional keys and TLS sequence state. Frame boundaries SHALL survive TLS record fragmentation and coalescing. Cross-Path duplicate suppression SHALL use Session control sequences and Stream offsets.

#### Scenario: Authenticated record is duplicated

- **WHEN** ciphertext previously accepted on a Path is repeated at a later TLS sequence position
- **THEN** TLS authentication fails and no duplicate payload reaches Session processing

#### Scenario: Nonce and frame sequence disagree

- **WHEN** a sender protects a record using a nonce inconsistent with the expected TLS record sequence
- **THEN** TLS rejects it before decoding any enclosed PathChord frame

#### Scenario: A TLS record fails authentication

- **WHEN** TLS reports an invalid record
- **THEN** the carrying Path fails without dispatching its unauthenticated payload

### Requirement: Ordered Session control envelopes

Session control SHALL use the registered envelope, per-sender sequence space, dependency ordering, acknowledgement rules, and idempotent opaque cancellation encoding. Encoders SHALL emit an empty eligible-Path list for new operations; receivers SHALL reject retired non-empty open restrictions before target admission. Replicated copies SHALL preserve their control sequence and payload while using independent TLS record protection on each Path.

#### Scenario: Control operation is replicated

- **WHEN** copies of one `SESSION_CONTROL` operation arrive over multiple eligible Paths
- **THEN** the receiver applies its control sequence once, after its dependency, and acknowledges it through the Session control sequence space

#### Scenario: A new open uses the Session pool

- **WHEN** a sender encodes `STREAM_OPEN` or `UDP_OPEN` in a Session-control envelope
- **THEN** it writes `eligible_path_count=0` with no PathID entries and the admitted flow uses the Session pool in both directions

#### Scenario: A peer supplies a retired per-flow list

- **WHEN** an otherwise valid Stream or UDP open carries a non-empty canonical eligible-Path list
- **THEN** the receiver rejects that open with the operation-specific error and `LOCAL_POLICY`, creates no target connection, and processes the rejection and control acknowledgement idempotently without narrowing the pool

## ADDED Requirements

### Requirement: Length-delimited frames inside TLS

Each frame SHALL start with a two-byte big-endian length that excludes the prefix, followed by the canonical version 2 header and payload. The decoder SHALL verify canonical encoding, exact payload length and per-type limits before dispatch.

#### Scenario: Length exceeds the frame envelope

- **WHEN** the prefix declares fewer than 37 bytes or more than the negotiated maximum frame payload plus 72 bytes
- **THEN** the receiver rejects the frame before allocating the body

#### Scenario: Incomplete frame reaches EOF

- **WHEN** EOF occurs partway through a prefix or body
- **THEN** the receiver rejects the truncated frame

#### Scenario: Heartbeat vector is decoded

- **WHEN** either v2 TLS cipher suite delivers the following plaintext
- **THEN** the frame decodes as a heartbeat with control sequence 7, SessionID 91, PathID 92 and frame sequence 2

~~~text
00 26 02 0a 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 5b
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 5c
02 01 07
~~~

#### Scenario: Heartbeat vector is malformed

- **WHEN** the prefix is replaced with `00 24` or the version byte `02` is replaced with `01`
- **THEN** the receiver rejects the short length before reading the body or reports an unsupported version, respectively

### Requirement: TLS profile for establishment and resumed Paths

Peers SHALL use TLS 1.3, fresh X25519MLKEM768 shares on every Path, and either TLS_AES_128_GCM_SHA256 or TLS_CHACHA20_POLY1305_SHA256 according to local preference. Bootstrap SHALL mutually authenticate ML-DSA-65 credentials. Each join SHALL resume with a single-use stateful TLS ticket and fresh hybrid key agreement. TLS early data, PSK-only key exchange and certificate fallback on a join SHALL be disabled.

#### Scenario: Invalid ticket on a candidate transport

- **WHEN** the ticket is unknown, expired, spent or belongs to a retired Session
- **THEN** the join ends on that transport without establishing a new Session or altering any surviving Path

### Requirement: Opaque one-use ticket presentation

Egress SHALL issue independent opaque random ticket identities using TLS NewSessionTicket. Egress SHALL associate tickets with their live Session and atomically consume them at most once. Ingress SHALL spend a distinct ticket for each attempt, even after failure. Peers SHALL keep stable Session identifiers out of cleartext handshake fields and confirm the Session binding and fresh PathID within the encrypted channel.

#### Scenario: Parallel joins present the same ticket

- **WHEN** two candidates present the same valid ticket
- **THEN** at most one can join and neither can change the ticket's parent Session

#### Scenario: All original Paths rotate with overlap

- **WHEN** successive replacements join before their predecessors close
- **THEN** each handshake exposes a fresh ticket identity and establishes independent keys without repeating long-term credential authentication

### Requirement: Bounded ticket lifetime and inventory

Each Egress Session SHALL hold at most eight unspent tickets. Each ticket SHALL use a 32-byte random identity. Egress SHALL advertise a 120-second lifetime in NewSessionTicket and enforce it with a monotonic clock.

#### Scenario: Ticket issuance exceeds inventory

- **WHEN** a committed Session already holds eight unspent tickets
- **THEN** ordinary replenishment waits for a vacant slot. An explicit recovery request can replace the full inventory.

#### Scenario: Ticket lifetime ends

- **WHEN** Egress receives a ticket at or after its 120-second expiry
- **THEN** it rejects the ticket and releases its inventory slot

### Requirement: ALPN distinguishes bootstrap and join

Ingress SHALL offer one ALPN value per connection. Egress SHALL select `pathchord/2/bootstrap` or `pathchord/2/join` from ClientHello and require that value in the handshake. Ingress SHALL disable SNI and scope its ticket store to one Session.

#### Scenario: Carrier offers an unknown or ambiguous mode

- **WHEN** the ClientHello omits ALPN, offers an unknown mode or offers more than one mode
- **THEN** Egress rejects the carrier before Path admission

### Requirement: Ticket refill uses a surviving encrypted Path

Ingress SHALL send TICKET_REFILL as v2 frame type 16 with an empty payload. Egress SHALL answer with standard TLS NewSessionTicket messages on the carrying Path. Egress SHALL coalesce pending refill work and cap full inventory replacement at once per second per Session.

#### Scenario: Transport failures strand all previously issued tickets

- **WHEN** Ingress requests refill on a ready Path and the server inventory is still full
- **THEN** Egress can discard the stranded tickets and issue a fresh bounded batch while business on the ready Path continues

### Requirement: Protected attach layout

Use the existing payload field orders. PATH_HELLO SHALL use sequence 0, payload version 2, a matching PathID and empty metadata. SESSION_ATTACH SHALL use sequence 1, matching frame IDs and control sequence zero. Egress SHALL verify the identity and ticket scope before admission.

#### Scenario: Candidate commits

- **WHEN** Egress commits the authorized Path
- **THEN** it sends SESSION_ATTACH_OK and PATH_READY_CAPABILITIES at outbound sequences 0 and 1

#### Scenario: Ticket Session differs from the protected request

- **WHEN** a resumed carrier supplies a PATH_HELLO for a different SessionID
- **THEN** Egress closes the candidate before processing the attach or business data

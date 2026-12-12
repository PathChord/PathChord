# PathChord wire profile v1

**English** | [简体中文](spec.zh-CN.md)

## Purpose

Define the byte-exact `wire-profile-v1` record and frame envelopes, payload registries, identifiers, capabilities, limits, errors, and deterministic conformance vectors needed for independent interoperability.

## Requirements

Both profiles use the common frame and payload registries. The configured identity selects the profile for the Session. The Noise record envelope, explicit nonce and EgressID prologue apply to v1. The TLS record, Session establishment, ticket and join requirements apply to v2. A v1 implementation MUST reproduce the published Noise compatibility vector byte for byte.

### Requirement: Complete canonical wire contract

A v2 implementation SHALL satisfy every layout, registry, limit, failure rule, and conformance-vector obligation in the detailed contract. The v2 registry SHALL use the finalized Session budget, status, and admission layouts and SHALL NOT expose provisional PathRebind or TrafficClass extensions.

#### Scenario: Provisional frame is presented

- **WHEN** a peer presents a frame code reserved for the removed `PathRebind`, `PathRebindAck`, `STREAM_OPEN_CLASS`, or `UDP_OPEN_CLASS` extensions
- **THEN** the receiver treats the code as unassigned v2 input and closes only the carrying Path according to malformed-frame rules

#### Scenario: Deterministic vector round trip

- **WHEN** an implementation encodes and decodes a published v2 conformance vector
- **THEN** both operations reproduce the exact canonical bytes, including the establishment and join transcript vectors

### Requirement: Canonical bounded decoding

Decoders SHALL enforce shortest-form QUIC-style varints, complete payload consumption, registered flags and mandatory frame types, negotiated limits, and profile hard caps before allocation. Malformed frames SHALL produce the specified protocol error and close the Path.

#### Scenario: Unknown flag or trailing bytes

- **WHEN** a decrypted frame has a non-zero unknown flag or bytes beyond its canonical payload
- **THEN** the receiver discards the frame, emits a diagnostic event, and closes the Path

#### Scenario: Negotiated limit exceeds hard cap

- **WHEN** a peer proposes a `PATH_READY` limit above the profile hard cap
- **THEN** the limit is rejected rather than increasing the decoder's allocation allowance

### Requirement: Independent authenticated nonce and replay state

Each ordered v2 Path SHALL use TLS 1.3 records directly with independent directional keys and TLS sequence state. Frame boundaries SHALL survive TLS record fragmentation and coalescing. Cross-Path duplicate suppression SHALL use Session control sequences and Stream offsets.

#### Scenario: Authenticated record is duplicated

- **WHEN** ciphertext previously accepted on a Path is repeated at a later TLS sequence position
- **THEN** TLS authentication fails and no duplicate payload reaches Session processing

#### Scenario: Nonce and frame sequence disagree

- **WHEN** a sender protects a record using a nonce inconsistent with the expected TLS record sequence
- **THEN** TLS rejects it before decoding any enclosed PathChord frame

#### Scenario: A TLS record fails authentication

- **WHEN** TLS reports an invalid record
- **THEN** the carrying Path fails without dispatching its unauthenticated payload

### Requirement: Profile identity and capability negotiation

v2 peers SHALL use protocol version 2, authenticated role and enrolled peer identifiers, and one negotiated capability set across a Session. Unknown capability bits SHALL be ignored; an absent configured REQUIRED capability SHALL reject attachment with `EGRESS_FAILURE`.

#### Scenario: Required capability is absent

- **WHEN** the peer's capability set omits a configured REQUIRED capability
- **THEN** the attachment is rejected with `SESSION_ATTACH_REJECT` and `EGRESS_FAILURE`

#### Scenario: Unsupported version is presented

- **WHEN** a peer presents a frame version other than 2 on a v2 Path
- **THEN** the Path is rejected before `PATH_READY`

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

### Requirement: Typed Stream and UDP payload semantics

Stream and UDP payloads SHALL use the registered field order, target forms, address families, range and offset bounds, and error classes. Stream direction SHALL derive from the authenticated endpoint role; the payload SHALL NOT supply a second conflicting direction field. UDP payloads SHALL retain datagram boundaries without aggregation-layer application retransmission.

#### Scenario: Stream acknowledgement direction is inferred

- **WHEN** a peer sends `STREAM_ACK` on an authenticated Path
- **THEN** its ranges acknowledge bytes received from the peer, in the direction opposite to the authenticated sender direction

### Requirement: Sequenced and fresh status reports

`STATUS_REPORT` SHALL include the complete v1 schema, consistent connection/service state, bounded basis-point ratios, sequencing, and freshness fields. Receivers SHALL ignore duplicate or older report sequences and SHALL prevent stale reports from admitting new flows or triggering scale-in.

#### Scenario: Status sample is stale

- **WHEN** `sample_age_ms` exceeds `expires_after_ms`
- **THEN** Ingress treats the report as stale and does not use it to admit a new flow or trigger scale-in

### Requirement: Session replication cap is negotiated during attachment

`SESSION_ATTACH` SHALL carry the Egress policy's requested replication cap and `SESSION_ATTACH_OK` its accepted cap as wire byte rates. Disabled replication SHALL request zero; allowed replication SHALL request the policy bit rate divided by eight and rounded down within profile limits. The accepted cap SHALL NOT exceed the request or either peer's limit. Each sender SHALL enforce it across outbound Session traffic; every Path SHALL retain that negotiation.

#### Scenario: Egress accepts a lower cap

- **WHEN** the Egress cannot accept the requested cap but can admit the Session with a lower cap
- **THEN** it returns the lower effective cap, and both peers use that value as the Session hard ceiling while ordinary reliability remains available

#### Scenario: Replication is disabled with a positive configured budget

- **WHEN** the Egress policy sets `retransmissionReplication: disabled` and a positive `sessionReplicationBudgetBps`
- **THEN** Ingress requests zero, Egress accepts zero, and neither sender emits optional business or control copies while primary traffic, necessary control, and ordinary reliable retransmission remain available

#### Scenario: A later Path joins the Session

- **WHEN** another Path attaches after flows have consumed replication allowance
- **THEN** it uses the Session's captured request and effective cap without replacing the policy, broadening the cap, or resetting accounting

### Requirement: Global status carries explicit capacity and admission state

`STATUS_REPORT` SHALL distinguish configured wire capacity, effective capacity, current aggregate wire rate, capacity state, service state, and global new-admission state. Effective capacity SHALL be explicitly unknown, provisional, measured, or stale; `admission_allowed` SHALL be independent of `service_state`.

#### Scenario: Capacity has not been measured

- **WHEN** Egress has insufficient fresh measurements for effective capacity
- **THEN** it reports an unknown or provisional capacity state while Ingress may use the configured hard cap as a provisional scheduling ceiling

### Requirement: ACK ranges cannot confirm unsent bytes

A receiver of `STREAM_ACK` SHALL validate every acknowledged range against the sender's locally recorded set of emitted Stream offset intervals before releasing retransmission data. A range covering an unsent gap or future offset SHALL be a protocol violation.

#### Scenario: Future ACK is authenticated

- **WHEN** an authenticated ACK range covers an offset that the local sender has not emitted
- **THEN** the receiver rejects the ACK as a Session semantic violation and does not release any retained range based on it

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

### Requirement: Stream identifiers and bounded control history

The sender SHALL allocate strictly increasing StreamIDs for distinct new TCP opens in Session control order. Retries SHALL preserve their original identities. Each sender SHALL limit outstanding Session controls to 4096. The receiver SHALL discard already applied control sequences before interpreting a repeated STREAM_ACK.

#### Scenario: An open is older than the replay cache

- **WHEN** a peer presents a previously used StreamID after its request and emission records expire
- **THEN** Egress rejects the open without creating a second target connection

## Detailed contract

The following sections define the v1 baseline. For v2, apply the framing, identity, registry and admission rules in [TLS 1.3 wire profile v2](#tls-13-wire-profile-v2) to the shared payload encodings. Each profile MUST reject a mismatched frame version before PATH_READY.

The [protocol specification](../protocol/spec.md) defines the behavioral model. This
document defines the bytes, registries, limits, and failure handling needed to
implement that model.

### Abstract

This document defines the canonical `wire-profile-v1` representation of a
PathChord record, frame, payload, identifier, capability, and error. It is
intended to make independent implementations byte-for-byte interoperable.

### Status of This Specification

This document is the final v1 wire contract. A conforming implementation MUST
use the registries and layouts here; it MUST NOT substitute an implementation-
specific envelope, field order, numeric code, or extension rule.

### Conventions and Requirements

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **NOT RECOMMENDED**, **MAY**, and
**OPTIONAL** are to be interpreted as described in
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174). They have normative force
only when written in uppercase.

### Registry Ownership

The PathChord protocol registry is maintained by the PathChord specification
maintainer. Frame type codes, capability bits, error codes, and profile limits
are assigned only by a new versioned profile. A v1 implementation MUST treat
unassigned codes and bits according to the unknown-value rules in this document.

### Encoding primitives

- Unsigned integers use the canonical QUIC-style 62-bit variable-length
  integer. The shortest representation is REQUIRED.
- Fixed-width integers use network byte order.
- Lengths count bytes. A length is checked against its profile limit before any
  allocation.
- Strings are UTF-8 bytes preceded by a varint byte length. REQUIRED
  identifiers and hostnames are non-empty.
- A v1 payload has no implicit fields or trailing extension bytes. A decoder
  MUST consume the complete payload. Future fields require a new profile or a
  negotiated, length-delimited extension defined by that profile.

### Noise record envelope

Every Path record contains exactly one encrypted Path frame. The canonical
record envelope is:

~~~text
nonce             8 bytes, unsigned big-endian transport nonce
ciphertext_len    2 bytes, unsigned big-endian length
ciphertext        exactly ciphertext_len bytes
~~~

The ciphertext includes the 16-byte ChaCha20-Poly1305 authentication tag.
ciphertext_len is in 16..=65535; the complete envelope is therefore at most
65545 bytes. The plaintext is the encoded Path frame and is at most 65519
bytes. The nonce is not implicit, and the record envelope has no alternative
clear-header or associated-data layout in v1. A truncated, oversized, or
trailing-byte envelope is rejected before decryption allocation.

The Noise pattern is Noise_IK_25519_ChaChaPoly_SHA256. Each direction owns an
independent nonce sequence beginning at zero after the handshake. A sender MUST
never encrypt two different plaintexts with the same directional key and nonce.
A retransmission of the same sealed record reuses the complete original
envelope. A semantic retransmission MAY create a new frame and nonce while
retaining its control sequence or Stream range identity.

The Noise provider MUST zeroize private-key, DH, and traffic-key buffers,
including resolver-owned state, when those values leave active use. The record
layer MUST NOT share transport cipher state between Paths.

After authentication, a receiver applies a 64-record replay window per
direction. Duplicate or stale nonces are discarded before Session processing.
Authentication failure, a nonce/frame mismatch, or a malformed frame MUST NOT
advance the replay window. Nonce exhaustion closes the Path and requires a new
Noise handshake.

### Frame envelope

The decrypted frame is self-delimiting and has this exact layout:

~~~text
version           varint, exactly 1
frame_type        varint, registered value below
flags             varint, zero in v1
session_id        16 bytes, opaque random identifier
path_id           16 bytes, opaque random identifier
frame_seq         varint, 0..=(2^62 - 1)
payload_len       varint
payload           exactly payload_len bytes
~~~

frame_seq equals the outbound record nonce for the same direction. session_id
and path_id are authenticated by Noise and the frame header. A frame with a
non-zero unknown flag, an unknown mandatory type, a non-canonical varint, a
payload over the applicable limit, or trailing bytes MUST close the Path.

The frame type registry is:

| Code | Frame type | Payload class |
|---:|---|---|
| 1 | PATH_HELLO | control |
| 2 | SESSION_ATTACH | control |
| 3 | SESSION_ATTACH_OK | control |
| 4 | SESSION_ATTACH_REJECT | control |
| 5 | PATH_READY | control |
| 6 | PATH_DRAIN | control |
| 7 | PATH_CLOSE | control |
| 8 | SESSION_CLOSE | control |
| 9 | STATUS_REPORT | control |
| 10 | HEARTBEAT | control |
| 11 | CONTROL_ACK | control |
| 12 | PATH_READY_CAPABILITIES | control |
| 13 | SESSION_CONTROL | control |
| 14 | SESSION_CONTROL_ACK | control |
| 15 | SESSION_CONTROL_CANCEL | control |
| 32 | STREAM_OPEN | control |
| 33 | STREAM_OPEN_OK | control |
| 34 | STREAM_OPEN_ERR | control |
| 35 | STREAM_DATA | bulk |
| 36 | STREAM_ACK | control |
| 37 | STREAM_WINDOW | control |
| 38 | STREAM_FIN | control |
| 39 | STREAM_RST | control |
| 64 | UDP_OPEN | control |
| 65 | UDP_OPEN_OK | control |
| 66 | UDP_OPEN_ERR | control |
| 67 | UDP_DATAGRAM | bulk |
| 68 | UDP_CLOSE | control |

The v1 capability bitset carried by PATH_HELLO assigns bits as follows:

| Bit | Capability |
|---:|---|
| 0 | TCP_STREAM |
| 1 | UDP_SESSION |

Unknown capability bits are ignored. A configured REQUIRED capability that is
absent causes SESSION_ATTACH_REJECT with EGRESS_FAILURE; OPTIONAL capabilities
are the intersection of both peers. All Paths in a Session use the same
negotiated set.

### Profile limits

The v1 hard limits and default negotiated values are:

| Name | Value | Applies to |
|---|---:|---|
| max_frame_payload | 64512 bytes | STREAM_DATA and UDP_DATAGRAM payloads |
| max_control_payload | 4096 bytes | all control payloads |
| max_target_name | 255 bytes | hostname and identifier strings |
| max_stream_reordering | 4194304 bytes | one Stream reorder buffer |
| max_session_buffering | 33554432 bytes | one Session aggregate buffer |
| max_endpoint_addresses | 16 | target address candidates |
| max_ack_ranges | 256 | one ACK payload |

Peers MAY negotiate lower frame, control, and Session buffering limits in
PATH_READY; they MUST NOT exceed these values. The control limit MUST NOT
exceed the frame limit, and Stream reordering MUST NOT exceed Session
buffering. Limits are enforced before allocation. A limit violation is a
protocol error and closes the Path; a local resource limit on a valid frame is
handled by the state-machine and flow-control rules rather than silent drop.

### Identifier and prologue rules

SessionID, PathID, and RequestID are 128-bit random values encoded as 16 raw
bytes. StreamID is a locally allocated 62-bit varint and is never reused in a
Session. control_seqno is a Session-scoped monotonically increasing varint and
is never reused in that Session. A new Session uses a new SessionID and a new
control sequence space.

New TCP opens MUST allocate increasing StreamIDs in Session control order.
A retry reuses the same StreamID and RequestID. Neither a retired record nor
a replay cache eviction authorizes a fresh open with an old identifier.
Each direction has a window of 4096 outstanding Session control sequences.
Already applied sequences are discarded before Stream ACK validation.

The canonical EgressID grammar is:

~~~text
[A-Za-z0-9][A-Za-z0-9._-]{0,127}
~~~

The Noise prologue is the ASCII bytes
PathChord/wire-v1/egress/, followed by the EgressID UTF-8 bytes exactly as
configured. No Unicode normalization, case folding, or trailing NUL is applied.
Both peers MUST use the same non-empty EgressID and profile string.

### Payload registry

All fields below are encoded in the listed order. bytes(max) means a varint
length followed by exactly that many bytes, bounded by max. id128 is 16 raw
bytes. A decoder rejects missing fields, invalid enum values, invalid address
families, non-canonical ranges, or trailing bytes.

#### Path and Session control

PATH_HELLO:

~~~text
version              varint, exactly 1
capabilities         varint bitset
path_id              id128; MUST equal the frame header PathID
transport_metadata   bytes(max_control_payload)
~~~

SESSION_ATTACH:

~~~text
ingress_id           bytes(max_target_name), non-empty UTF-8
session_id           id128; MUST equal the frame header SessionID
egress_id            bytes(max_target_name), non-empty UTF-8
control_seqno        varint
replication_budget_bytes_per_second  varint
~~~

SESSION_ATTACH_OK:

~~~text
authorization_generation  varint
replication_budget_bytes_per_second  varint
~~~

The requested attachment budget is a bounded byte rate. Egress MAY return a
lower effective value, including zero. Both peers apply the returned effective
value as one Session hard ceiling shared by every Path; it is not a rule or
TrafficClass identifier.

SESSION_ATTACH_REJECT:

~~~text
error_class          u8, error registry below
reason               bytes(max_control_payload), diagnostic only
~~~

PATH_READY:

~~~text
max_frame_payload        varint
max_control_payload      varint
max_session_buffering    varint
~~~

Each value is positive and no greater than the profile limit. PATH_READY is the
first state in which business frames are permitted.

PATH_READY_CAPABILITIES extends PATH_READY with one capability bitset:

~~~text
max_frame_payload        varint
max_control_payload      varint
max_session_buffering    varint
capabilities             varint bitset
~~~

PATH_DRAIN:

~~~text
drain_reason          varint (0=scale_in, 1=administrative, 2=transport)
deadline_ms           varint (0 means no deadline)
~~~

PATH_CLOSE:

~~~text
error_class           u8
reason                bytes(max_control_payload), diagnostic only
~~~

SESSION_CLOSE has the same two fields as PATH_CLOSE. It is final for the
SessionID.

HEARTBEAT:

~~~text
control_seqno         varint
~~~

CONTROL_ACK:

~~~text
highest_contiguous   varint
range_count          varint, at most max_ack_ranges
ranges               repeated inclusive [start, end] varint pairs
~~~

`CONTROL_ACK` acknowledges the Path-local `HEARTBEAT` sequence on the same
Path. Its ranges are ordered and non-overlapping.

SESSION_CONTROL carries one Session-scoped operation:

~~~text
control_seqno         varint
dependency_present    varint (0 or 1)
depends_on            varint, present only when dependency_present = 1
inner_frame_type      varint
eligible_path_count   varint, 0..=256
eligible_paths        repeated PathID, sorted and unique
inner_payload         bytes(max_control_payload)
~~~

`inner_frame_type` is one of SESSION_CLOSE, STREAM_OPEN, STREAM_OPEN_OK,
STREAM_OPEN_ERR, STREAM_ACK, STREAM_WINDOW, STREAM_FIN, STREAM_RST, UDP_OPEN,
UDP_OPEN_OK, UDP_OPEN_ERR, or UDP_CLOSE.
`inner_payload` is its canonical payload without a frame header. The complete
SESSION_CONTROL payload, including this envelope, is bounded by
`max_control_payload`. A dependency MUST be less than the control sequence.
Senders MUST encode `eligible_path_count=0` and no PathID entries. For
STREAM_OPEN and UDP_OPEN, zero means the common Session Path pool in both
directions, subject to authentication, readiness, draining, and flow-control
constraints. A well-formed non-empty list is a retired per-flow restriction;
the receiver MUST reject the open with STREAM_OPEN_ERR or UDP_OPEN_ERR and
LOCAL_POLICY before target dialing, acknowledge the applied control sequence,
and return the same idempotent rejection for duplicate copies. It MUST NOT
narrow the pool or block later valid control operations.
Each sender has an independent Session-wide control sequence starting at zero.
The receiver applies operations in sequence order and discards duplicates;
an operation is not applied before its dependency. The sender retains and
retransmits the operation until acknowledged. Copies on other eligible Paths
use new Path frame sequences and Noise nonces, while preserving the control
sequence and payload. Path HELLO, attach, readiness, DRAIN, CLOSE, STATUS_REPORT,
HEARTBEAT, and CONTROL_ACK remain Path-local and are never wrapped.

SESSION_CONTROL_ACK has the same payload encoding as CONTROL_ACK, but ranges
refer to the authenticated sender's peer direction and Session control sequence
space. `highest_contiguous` acknowledges all sequences through that value;
selective ranges are optional. A receiver does not send an ACK before it has
applied at least sequence 0. ACKs are sent on a Path on which a copy arrived.
Closing a Session retains the receiver long enough to acknowledge a retried
SESSION_CLOSE, and the initiating endpoint closes after receiving its ACK or
losing the Session transport.

SESSION_CONTROL_CANCEL may replace an unacknowledged operation for a flow at
the same control sequence. It may also use a new sequence when no operation for
that flow remains unacknowledged:

~~~text
control_seqno         varint
flow_kind             varint (0=TCP Stream, 1=UDP Association)
flow_id               varint
~~~

It contains only the Session-local opaque flow ID, never a target, credentials,
or business bytes, and may travel on any ready authenticated Path of that
Session. A receiver processes the cancellation in the same sequence space,
replacing a queued operation of the same sequence and flow. If the original
operation was already applied, cancellation tears down that flow. Duplicates
are idempotent; ACKs cover canceled sequences just as for other operations.

#### Status report

STATUS_REPORT is an authenticated Egress-to-Ingress health sample. Its v1
payload is:

~~~text
connected                    u8 (0 or 1)
service_state                u8 (0=down, 1=up, 2=degraded, 3=draining)
admission_allowed            u8 (0 or 1)
admission_reason             u8 (stable reason registry)
load_basis_points            u16, 0..=10000
connection_utilization_bp    u16, 0..=10000
bandwidth_utilization_bp     u16, 0..=10000
active_sessions              varint
active_streams               varint
active_target_connections    varint
configured_capacity_bps      varint
effective_capacity_bps       varint (zero only when unknown or stale)
current_wire_rate_bps        varint
replication_allowance_bps    varint
capacity_state               u8 (0=unknown, 1=provisional, 2=measured, 3=stale)
report_seqno                 varint
sample_age_ms                varint
expires_after_ms             varint, positive
~~~

`connected` MUST be equivalent to `service_state != down`: `connected=0` iff
`service_state=down`, and every other service state MUST use `connected=1`.
`admission_allowed` MUST be true exactly when `admission_reason` is NONE (0).
A receiver MUST reject a report that denies admission with NONE or allows
admission with a nonzero reason.
Ratios are basis points, not floating-point values. `effective_capacity_bps`
may be zero only for `unknown` or `stale` capacity. The replication allowance
MUST NOT exceed the configured capacity. Ingress treats a report as stale when
sample_age_ms > expires_after_ms; stale reports cannot admit a new flow or
trigger scale-in. Reports are applied in report_seqno order and duplicate or
older reports are ignored. A status payload that omits the v1 service state,
capacity, admission, utilization, sequencing, and freshness fields is not a v1
payload and is not interoperable with this profile.

Admission reasons are stable status values:

| Code | Name |
|---:|---|
| 0 | NONE |
| 1 | RESOURCE_LIMIT |
| 2 | CONNECTION_LIMIT |
| 3 | BANDWIDTH_LIMIT |
| 4 | ADMINISTRATIVE_DRAIN |
| 5 | AUTHORIZATION_FAILURE |

#### TCP Stream

STREAM_OPEN:

~~~text
request_id                 id128
stream_id                  varint
hostname                   bytes(max_target_name), MAY be empty
port                       u16, 1..=65535
resolved_address_count     varint, at most max_endpoint_addresses
resolved_addresses         repeated endpoint values
~~~

At least a hostname or one address candidate is REQUIRED. An endpoint value is
address_family u8 (4 or 6) followed by 4 or 16 address bytes.

STREAM_OPEN_OK is stream_id followed by result_metadata.
STREAM_OPEN_ERR is stream_id, error_class, and reason.

STREAM_DATA:

~~~text
stream_id              varint
offset                 varint
stream_flags           varint (FIN=1, RST=2; other bits reserved)
data                   bytes(max_frame_payload)
~~~

offset + data length MUST NOT exceed the 62-bit Stream offset space. FIN is
ordered after preceding bytes; RST discards pending bytes and closes the target
connection.

The direction of STREAM_DATA, STREAM_FIN, STREAM_RST, and STREAM_WINDOW is the
authenticated sender direction of the Path and is not duplicated in the
payload. STREAM_ACK is stream_id, range_count, and ordered inclusive offset
ranges for bytes received from the peer; its direction is therefore the
opposite of the authenticated sender direction. Implementations MUST derive
direction from the authenticated endpoint role and MUST NOT accept a second,
conflicting direction field.
STREAM_WINDOW is stream_id, absolute stream_receive_limit, and absolute
session_receive_limit. STREAM_FIN is stream_id and stream_flags. STREAM_RST is
stream_id, error_class, and reason.

#### UDP Session

UDP_OPEN:

~~~text
association_id           varint
target_flags             varint (HOSTNAME=1, CANDIDATES=2)
hostname                 bytes(max_target_name), present when HOSTNAME set
port                     u16, 1..=65535
candidate_count          varint, at most max_endpoint_addresses
candidates               repeated endpoint values
~~~

The flags and fields MUST agree, and at least one target form is REQUIRED.
UDP_OPEN_OK is association_id and target_visible_port (u16, non-zero).
UDP_OPEN_ERR is association_id, error_class, and reason.

UDP_DATAGRAM is association_id, datagram_seq (varint), and payload
(bytes(max_frame_payload)). Datagram boundaries are preserved; the aggregation
layer does not retransmit application datagrams. UDP_CLOSE is association_id,
error_class, and reason.

### Error registry and malformed input

Error classes are stable profile values:

| Code | Name | Use |
|---:|---|---|
| 1 | LOCAL_POLICY | Ingress listener or rule rejection |
| 2 | PATH_FAILURE | This Path cannot carry traffic |
| 3 | EGRESS_FAILURE | Egress or Session unavailable, including authorization/capability rejection |
| 4 | TARGET_FAILURE | Egress-to-target operation failed |
| 5 | RESOURCE_LIMIT | A bounded Egress or local resource is exhausted |

The reason bytes are diagnostic and MUST NOT be used as a branching API. A
malformed frame, unknown mandatory type, unsupported version, invalid error
class, or limit violation is a protocol error: discard the frame, emit a
diagnostic event, and close the Path. A valid STREAM_OPEN or UDP_OPEN that
cannot be admitted returns its corresponding *_ERR frame. TCP flow-control
exhaustion applies backpressure; it never silently drops bytes. UDP over-budget
datagrams MAY expire or be dropped according to policy.

### Conformance vectors

An implementation claiming v1 conformance MUST publish deterministic vectors for
the common frame header, the Noise record envelope, every payload in the
registry, each error class, and the EgressID prologue. Tests MUST cover
truncated input, trailing bytes, non-canonical varints, unknown types and flags,
invalid address families, zero ports, oversized lengths, replay-window
duplicates/stale records, nonce/frame-sequence mismatch, and stale status
reports. A vector is valid only when both encoding and decoding reproduce the
exact bytes.

The canonical IK compatibility vector uses
`Noise_IK_25519_ChaChaPoly_SHA256`, prologue
`PathChord/wire-v1/egress/egress-id`, initiator static private key `01` repeated
32 times, responder static private key `02` repeated 32 times, and initiator
and responder ephemeral private keys `04` and `05` repeated 32 times. Handshake
payloads are empty. The transport plaintext is ASCII
`PathChord transport vector` under initiator-to-responder nonce 7.

```text
message_1 = ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10b5ff672297d0d3ade1dd319d94628c4340bb85d86f62343c56fe841734b841fb6026f297def6e19ed47946e13d165de43d0225e93eb0f307b235dc8a202b3603b
message_2 = 50a61409b1ddd0325e9b16b700e719e9772c07000b1bd7786e907c653d20495dc5e12927491c58f5730f88bf3154bd48
transport_nonce_7 = d8cd46c9df78dbd4bc8cebae020320f9bde5dba394c98104938b74b93ba7c5b808580283263e7b5df5ac
```

### Security Considerations

The record nonce is explicit and authenticated through the frame sequence. A
sender MUST NOT reuse a nonce with a different plaintext under the same
directional key. A receiver MUST authenticate a record before committing replay
state, and MUST bound every allocation by the profile limits. Implementations
MUST zeroize provider-owned key material, MUST use independent transport state
per Path, and MUST reject a prologue or authorization mismatch before
`PATH_READY`.

### IANA Considerations

This document has no IANA actions. The PathChord maintainer owns the private
registries in this profile; new assignments require a new versioned profile and
an explicit update to the conformance vectors.

### TLS 1.3 wire profile v2

A local v2 identity selects TLS 1.3 on a reliable ordered Path carrier. Ingress
offers one ALPN, either `pathchord/2/bootstrap` for Session establishment or
`pathchord/2/join` for replacement. Egress selects the mode before its TLS
handshake proceeds. Ingress disables SNI. Each handshake uses a fresh
X25519MLKEM768 exchange and either TLS_AES_128_GCM_SHA256 or
TLS_CHACHA20_POLY1305_SHA256. Bootstrap authenticates both enrolled ML-DSA-65
credentials. Join requires an unspent stateful TLS ticket and never falls
back to certificate authentication. TLS early data is disabled.

The TLS plaintext stream carries the frame envelope and payload registry
above, with header version 2. Every frame is prefixed by a two-byte
big-endian unsigned length covering the frame alone. An implementation
rejects lengths below 37 or above the negotiated maximum frame payload plus
72 before allocation. It validates the canonical header, the exact payload
length and the per-type limit. Partial prefixes and partial frames at EOF
fail the Path. The TLS record layer owns per-Path record sequencing and
authentication.

PATH_HELLO is the first Ingress frame, uses payload version 2 and empty
transport metadata, and binds the same PathID as its frame. SESSION_ATTACH
is the second frame. It binds both peer IDs, the SessionID and the same
PathID and precedes any eligible reliable retry. Its control sequence is
zero. Egress commits the Path before dispatch and sends SESSION_ATTACH_OK
and PATH_READY_CAPABILITIES as its first two frames. Their fields retain the
existing payload encodings. Ordinary UDP datagrams are never part of the
reliable retry batch.

Egress issues standard TLS NewSessionTicket messages for committed Sessions.
A ticket has a random 32-byte identity, a 120-second lifetime and one atomic
take. Egress stores at most eight outstanding tickets per Session. Ingress
sends the empty TICKET_REFILL frame, v2 type 16, on a surviving ready Path.
Egress can replace a full inventory after an explicit refill request at most
once per second per Session. Final Path loss or credential withdrawal
invalidates the corresponding tickets.

The following heartbeat vector is the same plaintext under both supported TLS cipher suites. The prefix declares 38 bytes.

~~~text
00 26 02 0a 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 5b
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 5c
02 01 07
~~~

The [establishment and join transcript vectors](../../../crates/pathchord-path/tests/fixtures/tls-v2/README.md) cover both cipher suites. Each set contains a complete mutually authenticated handshake, the issued NewSessionTicket, and the resumed handshake that presents that ticket. The vectors preserve the TLS handshake message types, lengths and bodies.

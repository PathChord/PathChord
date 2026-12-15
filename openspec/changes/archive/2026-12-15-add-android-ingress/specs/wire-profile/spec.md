# Android Path usage in wire profile

## MODIFIED Requirements

### Requirement: Protected attach layout

Use the existing payload field orders. PATH_HELLO SHALL use sequence 0, payload version 2, a matching PathID and empty metadata except for the one-byte usage field on joins negotiated under `path-usage/1`. SESSION_ATTACH SHALL use sequence 1, matching frame IDs and control sequence zero. Egress SHALL verify the identity and ticket scope before admission.

#### Scenario: Candidate commits

- **WHEN** Egress commits the authorized Path
- **THEN** it sends SESSION_ATTACH_OK and PATH_READY_CAPABILITIES at outbound sequences 0 and 1

#### Scenario: Ticket Session differs from the protected request

- **WHEN** a resumed carrier supplies a PATH_HELLO for a different SessionID
- **THEN** Egress closes the candidate before processing the attach or business data

## ADDED Requirements

### Requirement: Optional v2 Path usage negotiation

The versioned v2 extension profile `path-usage/1` SHALL assign optional bit 3 and frame types 17 and 18. Peers SHALL negotiate `PATH_USAGE` independently of suspension. Bootstrap SHALL retain its ordinary active layout. Negotiated joins SHALL use one authenticated PATH_HELLO transport_metadata byte. Otherwise metadata SHALL stay empty. Both peers SHALL apply restrictions before dispatch, including pipelined frames.

#### Scenario: Restricted join is attempted

- **WHEN** an authenticated join in a supporting Session requests a standby Path
- **THEN** both endpoints apply standby before readiness and reject pipelined business on that Path. No OS network handle, carrier or route identity is transmitted.

#### Scenario: A peer sends malformed usage metadata

- **WHEN** usage is missing on a negotiated join, unnegotiated, has reserved bits or has the wrong length
- **THEN** the receiver rejects that Path before business dispatch and leaves unrelated Paths unchanged.

### Requirement: Path-local promotion handshake

With bit 3 negotiated, Ingress SHALL request promotion on the reserve itself. Egress SHALL acknowledge only a valid authenticated promotion and queue the acknowledgement before business traffic. Ingress SHALL wait for the acknowledgement before scheduling business. Retries SHALL be bounded and idempotent within the same live SessionID and PathID. Closing the Path SHALL cancel promotion.

#### Scenario: A promotion acknowledgement is lost

- **WHEN** the same request is repeated on the same eligible Path
- **THEN** Egress repeats the acknowledgement without creating new state or relaxing the original copy restriction.

#### Scenario: A promotion names a different Path

- **WHEN** the encrypted frame binding disagrees with the carrying Path
- **THEN** the receiver rejects the invalid promotion and no other Path changes eligibility.

#### Negotiated encoding

The usage byte is an unsigned bit mask. Bit 0 marks standby and bit 1 forbids
optional copies on this Path for its lifetime. Bits 2 through 7 MUST be zero.
The ordinary v2 envelope carries control frame 17 `PATH_PROMOTE` from Ingress
and 18 `PATH_PROMOTE_ACK` from Egress, each with an empty payload and a fresh
Path-local sequence on each transmission. Only the original standby can make
this one-way transition. Wrong direction, unsolicited acknowledgement,
nonempty payload or absent negotiation MUST fail the offending Path. Duplicate
acknowledgements for a completed promotion on the same live Path are harmless.
Returning to standby requires a fresh restricted join. A bootstrap that needs
copy suppression MUST negotiate a zero Session replication cap before business.

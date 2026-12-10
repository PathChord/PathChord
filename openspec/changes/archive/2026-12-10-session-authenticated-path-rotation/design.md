# Design

## Establish the Session

Ingress opens a reliable ordered carrier through an eligible Transit Proxy. Both endpoints use TLS 1.3, send a fresh X25519MLKEM768 share and authenticate with ML-DSA-65 CertificateVerify and self-signed certificates. Each verifier checks proof of possession and maps the exact enrolled public key to the expected peer role and logical ID. Provision keys explicitly and allow bounded overlap for rotation. Bind the credential used at each endpoint to the Session so withdrawal can close the affected Sessions.

Use the TLS application channel to confirm v2, peer IDs, SessionID, first PathID and negotiated limits. Issue usable tickets only for an authorized and committed Session. Prefer Rustls for both roles. Permit TLS_AES_128_GCM_SHA256 and TLS_CHACHA20_POLY1305_SHA256, ordered locally for hardware performance. Send the hybrid key share on the first flight. Disable TLS 0-RTT.

## Join and replenish

Egress issues standard TLS NewSessionTicket messages over an existing ready Path. Store each opaque random identity and its TLS resumption state in bounded volatile storage indexed by ticket and scoped to its parent Session. Bind issuance to the Session owning the issuing connection, including when that connection was itself resumed. Ingress keeps its own bounded Session-scoped inventory and consumes one distinct ticket per attempt, including failed attempts. Expose no fixed Session identifier in the clear. Traffic timing and transport addresses may still correlate Paths.

Reserve the ticket atomically at Egress. Require a resumed handshake with fresh X25519MLKEM768 key agreement and independent directional traffic keys. A join that cannot resume fails on that carrier. Distinguish join from bootstrap before certificate fallback and enforce the distinction at both endpoints. The encrypted join supplies a fresh PathID and the intended Session binding. Under the Session owner, check Finished, membership, current authorization, readiness of the parent Session, PathID uniqueness and negotiated limits before publishing the Path or dispatching subsequent frames.

Ingress may send its join request and first business frames in order immediately after its Finished. Egress sends PATH_READY after admission. The sender can use this pipeline for business without an extra confirmation round trip. For planned drain it must wait for confirmation before closing the last old ready Path. If confirmation is lost, retransmit reliable work under original identifiers on an eligible surviving Path. Each Path uses TLS records directly. Cross-Path ordering and deduplication remain Session and Stream responsibilities.

Request replenishment over an existing ready Path when inventory is low. Coalesce requests and bound outstanding tickets, in-flight attempts and expiry. At zero tickets keep existing traffic running and delay new joins. Extend the vendored Rustls ticket emitter narrowly to issue on an established connection. Preserve TLS ticket nonce uniqueness across initial and later issuance on the same connection. A recipient must be able to use simultaneously outstanding tickets independently.

## Close the Session

The Session owner serializes the final ready Path loss, revocation and join commitment. If the candidate commits first it counts as ready at that endpoint. If the last ready Path disappears first, retire the SessionID immediately, release Streams, associations and target sockets, invalidate all tickets and cancel pending joins. Late completions and queued data cannot resurrect retired state. Process restart discards ticket and Session state. The next bootstrap authenticates both peers with a fresh SessionID.

## Implementation boundaries

Freeze the encrypted message layouts, inventory limits, refill threshold, ticket lifetime and Rustls integration against the first prototype. Verify that ticket issuance follows application admission and that failed joins cannot negotiate a full handshake. Compare carrier-to-first-admitted-byte latency and steady-state CPU per GiB with v1. The measurements and sources behind the provider selection are in the [selection note](research/2026-12-05-session-handshake-selection.md).

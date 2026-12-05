# Design

## Context

Today the role daemons construct a v1 EgressID prologue, the Noise adapter authenticates a static key on every Path, and the Ingress test `only_the_last_ready_path_closes_the_session` codifies immediate teardown. Both endpoint listeners and routes can change while the two enrolled peers remain the same.

## Goals

Authenticate logical peers once per live Session. Allow every Path, including the bootstrap Path, to disappear. Keep per-Path record keys, replay protection and readiness independent. The trust boundary ends at Ingress and Egress. This design covers in-memory continuity across transport outages. Process restart creates a fresh Session.

## Decisions

### Establishment and enrollment

Ingress opens any eligible transport and starts a v2 Session establishment. Both endpoints authenticate their enrolled logical IDs and credentials, confirm a fresh hybrid key exchange and bind roles, version, SessionID, first PathID and negotiated limits to the authenticated transcript. On success each endpoint installs a Session join secret and distinct first-Path directional traffic keys. The first Path can then become ready. Failure discards provisional state. No early application data or v1 fallback is accepted.

Keep credential identifiers separate from logical IDs. Administrators may pre-enroll replacement credentials under the same logical ID. Track the credential that authenticated each live Session so an emergency withdrawal invalidates matching Sessions, including suspended ones. Re-enabling a credential permits fresh establishment. Each endpoint enforces its own authorization state.

### Join over any eligible transport

Ingress identifies the live Session and proposes a fresh PathID on the candidate transport. Each endpoint contributes freshness and verifies role-specific confirmation covering both contributions, both IDs, the v2 profile and this join attempt before admitting peer traffic. A public SessionID only selects candidate state. All joining traffic travels on the candidate Path. The original Path can already be gone.

Use the selected profile's analyzed key schedule and exporter with separate purposes for Session membership and directional traffic. A Path worker receives only its own record keys. Every Path has independent sequence and replay state. Capturing or compromising one Path traffic key must not authorize another join. Protect the Session secret as a capability to impersonate the endpoint for the remaining Session lifetime. Destroy it on closure. Concurrent joins commit unique PathIDs under the Session owner and existing pool limits. Failed or abandoned attempts have bounded state and time.

### Losing all ready Paths

The Session owner enters a suspended state when the ready count first reaches zero. Each peer starts a local monotonic deadline. The proposed v2 profile uses 30 seconds per continuous outage, with no clock synchronization or configuration knob. A confirmed ready Path before the local deadline cancels that timer. A later outage starts its own interval. Stale timers identify the outage they belong to. Each endpoint must complete its own admission checks. A peer that already expired cannot be made to resume by the other peer.

Keep Session control sequence space, deduplication, Stream offsets, unacknowledged ranges, half-close state, sockets and negotiated limits. Deny new business opens, backpressure TCP at existing bounds, drop undeliverable ordinary UDP datagrams and continue resource-specific deadlines. Bounded background Path establishment continues even for idle Sessions. Once a Path joins, retry retained reliable work with original identifiers. Apply normal freshness, capacity and minimum-Path guards before admitting new work.

Serialize expiry, administrative close, applied authorization changes and join commitment in the Session owner. Check the current monotonic time and authorization at commitment. Expiry wins at the deadline. Retire the SessionID, erase secrets, release all business resources and reject late completions. An unauthenticated unknown-Session or failure response can fail the candidate attempt only. An endpoint that cannot authenticate the peer's loss of state waits at most its own retention deadline during the outage.

## Risks and trade-offs

Suspension occupies sockets and buffers and exposes an outage to applications as a bounded stall. Existing resource and drain limits still apply. Thirty seconds is a design starting value for process tests and deployment measurements. A single fixed v2 profile simplifies downgrade handling and requires coordinated upgrades and explicit credential provisioning.

## Wire profile selection

Evaluate reviewed hybrid exchanges providing classical and post-quantum confidentiality, mutual post-quantum authentication, a Session exporter, and a reviewed PSK-based join with fresh mutual confirmation. X25519 plus ML-KEM-768 is a candidate key exchange. Selection depends on a complete construction, available Rust support, handshake size over supported transports and deterministic interoperability vectors. This design specifies the security properties and state machine. Algorithm identifiers, canonical messages, numeric caps and byte-level vectors require profile selection before interoperable implementation.

# Session suspension in configuration

## MODIFIED Requirements

### Requirement: Session maintenance per Egress

Ingress SHALL maintain one Session slot per configured Egress, best-effort maintain its requested usable-Path baseline without business connections, reuse live idle Sessions for subsequent Streams and UDP Associations, and destroy the Session and related business connections on terminal Egress failure or expiry of negotiated suspension. Baseline shortfall alone SHALL NOT degrade service or deny admission while the common minimum is met.

#### Scenario: Egress recovers after hard failure

- **WHEN** an Egress becomes online after its previous Session was destroyed by hard failure
- **THEN** Ingress creates a new Session and Path set instead of resurrecting the old Session

#### Scenario: Egress warms before a business match

- **WHEN** Ingress starts with a valid Egress binding and no business flow has matched a route
- **THEN** it can establish that Egress's initial Paths without synthesizing a target, listener, flow tag, or geodata match

#### Scenario: Only destination-specific routing rules exist

- **WHEN** Ingress starts with a valid Egress binding and no business flow has matched a rule
- **THEN** it can establish that Egress's initial Paths without synthesizing a target, listener, flow tag, or geodata match

#### Scenario: An idle Egress has an unmet usable-Path baseline

- **WHEN** an eligible Egress has no business connections and usable Paths are below its effective baseline
- **THEN** Ingress makes bounded background establishment attempts toward that baseline without waiting for a route match

#### Scenario: The minimum is met while the baseline is short

- **WHEN** the common minimum is one, the requested baseline is three, and two usable Paths remain
- **THEN** Ingress continues best-effort baseline recovery without degrading service or denying new business solely because the third Path is missing

#### Maintaining the idle Path baseline

Egress `pathPool.minUsablePaths` is the common count-based admission
minimum. `pathPool.targetUsablePaths` sets the requested steady-state usable-Path
baseline; omission resolves to the minimum plus one, and an explicit target
receives no additional implicit reserve. The baseline belongs to the
Ingress-side Egress configuration, not an EgressService recommendation or a
routing-rule requirement.

Maintenance operates on each configured Egress binding independently of
listeners, business matches, active Streams, UDP Associations, and DNS traffic.
It best-effort establishes Paths toward the runtime-bounded baseline with
bounded backoff and the existing eligibility, authorization, capacity,
incremental-overhead, and lifecycle guards. Unavailable candidates and
establishment failures SHALL NOT trigger unbounded retries, an implicit Direct
route, or a different Egress.

A baseline shortfall is desired-state information. It SHALL NOT independently
change service health, admission permission, or the common minimum. Existing
capability, authorization, resource, freshness, and hard-failure checks remain
independent and can still deny admission. A shortfall below the common minimum
continues to deny new business while preserving existing work on remaining
ready Paths; final Path loss retires the Session unless eligible for negotiated suspension.

## ADDED Requirements

### Requirement: Suspended slots retain immutable admission policy

Ingress SHALL keep the existing Egress slot occupied during suspension. It SHALL attempt only eligible same-peer joins within existing backoff, network policy, ticket, resource and Path limits. It SHALL neither bootstrap a competing Session for the slot nor use a different Egress or implicit Direct route to rescue admitted work.

#### Scenario: Policy forbids the only remaining network

- **WHEN** no network is permitted during the grace interval
- **THEN** maintenance waits without dialing, the deadline continues and terminal expiry releases the slot.

#### Scenario: One replacement Path restores a two-Path minimum only partially

- **WHEN** a valid recovery join becomes ready below the admission minimum
- **THEN** existing work can progress and new admission remains blocked until normal count, health and authorization checks pass.

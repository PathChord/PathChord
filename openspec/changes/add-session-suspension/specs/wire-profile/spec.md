# Session suspension in wire profile

## ADDED Requirements

### Requirement: Optional v2 Session suspension negotiation

The versioned v2 extension profile `session-suspend/1` SHALL assign optional bit 2 to `SESSION_SUSPEND` in the existing capability intersection. The result SHALL remain immutable across Paths. Only a mutually confirmed bit permits the fixed 15-second recovery window. Existing frame layouts, version, ALPNs and ticket lifetimes SHALL remain unchanged.

#### Scenario: One peer omits the capability

- **WHEN** either peer omits bit 2 or the intersection lacks it
- **THEN** final ready Path loss causes immediate retirement and no suspension-specific bytes appear on the wire.

### Requirement: Authenticated recovery joins

Suspension SHALL preserve only unexpired Session tickets under the existing inventory limits. Recovery SHALL use an ordinary one-use TLS join with independent keys, a fresh PathID, encrypted binding and current authorization. No SessionID alone, bootstrap, replayed ticket or late refill SHALL reclaim retained state. Recovery initiators SHALL wait for authenticated readiness before sending business frames.

#### Scenario: A ticket is used twice

- **WHEN** two recovery attempts present one ticket
- **THEN** at most one consumes it successfully and a failed attempt cannot renew a deadline or replenish the inventory.

#### Scenario: Only one endpoint still retains state

- **WHEN** the other endpoint has retired the Session or restarted
- **THEN** the join fails, any definitive retirement triggers cleanup and no retained bytes enter a new Session.

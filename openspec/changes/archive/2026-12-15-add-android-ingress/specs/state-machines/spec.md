# Android Path usage in state machines

## ADDED Requirements

### Requirement: Authenticated reserve lifecycle

A negotiated standby SHALL count against Path and resource ceilings and remain ready for Session liveness. It SHALL contribute zero business capacity and SHALL NOT satisfy the usable minimum or target before promotion. In hot standby Ingress SHALL maintain at most one cellular reserve per Session by default. A reserve SHALL NOT cause scale-in of the last business Path.

#### Scenario: Only the reserve remains

- **WHEN** the last business Path fails while the reserve remains authenticated
- **THEN** the Session stays live, new opens wait for ordinary admission conditions and only explicit permitted promotion enables data transfer. If promotion fails, close the reserve after bounded retries and apply normal final-Path rules.

#### Scenario: Metered permission disappears during promotion

- **WHEN** the user withdraws permission while a promotion acknowledgement is pending
- **THEN** Ingress stops using the affected socket immediately and retires it. A late acknowledgement cannot restore eligibility.

#### Scenario: No spare capacity for a reserve

- **WHEN** the hard Path ceiling leaves no slot after satisfying required active capacity
- **THEN** Ingress reports hot standby unavailable without evicting required active Paths or exceeding the ceiling.

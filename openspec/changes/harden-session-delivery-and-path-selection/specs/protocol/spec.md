# Spec delta

## ADDED Requirements

### Requirement: Reliable delivery under control pressure

A receiver SHALL preserve every accepted TCP byte until local delivery or explicit Stream failure, including when its control window fills.

#### Scenario: A control receipt is delayed

- **WHEN** the sender of a Stream ACK has no free control slot
- **THEN** the receiver applies bounded backpressure or retains the delivery and resumes exactly once after capacity returns

### Requirement: Scheduling across Transit relationships

The scheduler SHALL account for service at the score in effect at dispatch. New Paths have no claim on prior traffic. During refill, planned drain and replication, Ingress SHALL prefer distinct known Transit relationships within eligibility, capacity and replication limits.

#### Scenario: A Path joins a busy Session

- **WHEN** a new Path joins a Session after a large transfer
- **THEN** two equally weighted, equally capable writable Paths share subsequent service fairly from the current scheduling point

#### Scenario: A replica has a choice of Transit

- **WHEN** the primary uses Transit A and both A and B offer eligible non-draining Paths for an extra copy
- **THEN** Ingress prefers B and can still use another eligible Path on A if only A remains available

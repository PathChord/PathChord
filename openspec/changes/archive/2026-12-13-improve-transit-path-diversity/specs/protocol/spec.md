# Transit source selection delta

## ADDED Requirements

### Requirement: Subscription diversity during Path establishment

Ingress SHALL rank eligible candidates by recent quality before considering
relationship or subscription diversity. Within comparable quality it SHALL
prefer less occupied relationships and then less represented sources,
including reservations in this batch. Static candidates without a subscription
form one source. Unknown quality MAY be explored within existing limits.
Failures SHALL expire. Diversity SHALL NOT impose a subscription quota.

#### Scenario: Quality differs materially

- **WHEN** the better measured candidate belongs to a represented subscription and the other is materially worse
- **THEN** the better candidate is preferred even when the other would add a subscription

#### Scenario: A large subscription sorts first

- **WHEN** an empty pool has comparable eligible relationships from two subscriptions and can plan two attempts
- **THEN** Ingress plans one attempt from each subscription even if all IDs from one subscription sort first

#### Scenario: A missing source can supply a replacement

- **WHEN** all assigned Paths belong to one subscription and two comparable unused eligible relationships from different subscriptions can fill a vacancy
- **THEN** Ingress prefers the relationship from the unrepresented subscription

#### Scenario: Only one source is usable

- **WHEN** only one source has eligible candidates
- **THEN** Ingress can fill the baseline from that source and continues rotating among equally occupied relationships

#### Scenario: A preferred subscription cannot refill the pool

- **WHEN** a baseline refill has failed
- **THEN** Ingress may ignore existing source loads until a Path succeeds while still counting batch reservations and respecting quality differences

### Requirement: Preserve source diversity during Path pool maintenance

Ingress SHALL respect the existing single spare and backoff limits when
probing an unknown or comparable source. Planned scale-in SHALL prioritize
removing poorer Paths within the minimum and capacity guards. Among Paths
of comparable quality, drain duplicate carriers and surplus relationships
before removing the last representative of a source.

#### Scenario: A new subscription joins an occupied pool

- **WHEN** all baseline Paths use one source and another source of comparable quality becomes eligible
- **THEN** Ingress may probe a spare while preserving existing Paths and only remove surplus Paths under normal scale-in rules

#### Scenario: Scale-in can preserve two sources

- **WHEN** the target falls from three distinct relationships of comparable quality to two and one subscription owns two of the three
- **THEN** if either removal satisfies capacity and minimum checks, Ingress prefers removing a relationship from the subscription with two

#### Scenario: Scale-in must not immediately undo itself

- **WHEN** a node has just drained during planned scale-in
- **THEN** Ingress suppresses optional spare attempts for that node during the observation lifetime but may immediately use it for required recovery or demand growth

## MODIFIED Requirements

### Requirement: Scheduling across Transit relationships

The scheduler SHALL account for service at the score in effect at dispatch. New Paths have no claim on prior traffic. Refill and planned drain SHALL prioritize quality and use Transit diversity only for comparable candidates. Replication SHALL continue to prefer distinct known Transit relationships within eligibility, capacity and replication limits.

#### Scenario: A Path joins a busy Session

- **WHEN** a new Path joins a Session after a large transfer
- **THEN** two equally weighted, equally capable writable Paths share subsequent service fairly from the current scheduling point

#### Scenario: A replica has a choice of Transit

- **WHEN** the primary uses Transit A and both A and B offer eligible non-draining Paths for an extra copy
- **THEN** Ingress prefers B and can still use another eligible Path on A if only A remains available

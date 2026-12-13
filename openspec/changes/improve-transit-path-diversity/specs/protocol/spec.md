# Transit source selection delta

## ADDED Requirements

### Requirement: Subscription diversity during Path establishment

For bootstrap and refill, Ingress SHALL prefer eligible Transit relationships
with fewer Paths on this Egress, then less represented subscriptions. Both
counts SHALL include earlier batch reservations. Static nodes without a
subscription SHALL form one group. Ties SHALL rotate. Diversity SHALL NOT
impose quotas, change admission limits or force draining healthy Paths.

#### Scenario: A large subscription sorts first

- **WHEN** an empty pool has eligible relationships from two subscriptions and can plan two attempts
- **THEN** Ingress plans one attempt from each subscription even if all IDs from one subscription sort first

#### Scenario: A missing source can supply a replacement

- **WHEN** all assigned Paths belong to one subscription and two unused eligible relationships from different subscriptions can fill a vacancy
- **THEN** Ingress prefers the relationship from the unrepresented subscription

#### Scenario: Only one source is usable

- **WHEN** only one source has eligible candidates
- **THEN** Ingress can fill the baseline from that source and continues rotating among equally occupied relationships

#### Scenario: A preferred subscription cannot refill the pool

- **WHEN** a baseline refill has failed
- **THEN** Ingress may ignore existing source loads until a Path succeeds while still counting batch reservations and preferring unused relationships

### Requirement: Preserve source diversity during Path pool maintenance

Ingress SHALL respect the existing single spare and backoff limits when
probing a missing subscription. During planned scale-in, Ingress SHOULD
drain surplus relationships of a source before its last one whenever
duplicate-carrier, minimum and capacity constraints allow.

#### Scenario: A new subscription joins an occupied pool

- **WHEN** all baseline Paths use one source and another source becomes eligible
- **THEN** Ingress may probe a spare while preserving existing Paths and only remove surplus Paths under normal scale-in rules

#### Scenario: Scale-in can preserve two sources

- **WHEN** the target falls from three distinct relationships to two and one subscription owns two of the three
- **THEN** if either removal satisfies capacity and minimum checks, Ingress prefers removing a relationship from the subscription with two

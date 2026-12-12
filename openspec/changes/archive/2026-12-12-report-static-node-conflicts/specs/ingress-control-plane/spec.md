## ADDED Requirements

### Requirement: Subscription static node conflicts

Ingress SHALL report non-draining imports rejected because a declared node owns their ID in the source's `static_node_conflict_count`. It SHALL exclude those imports from `imported_node_count` and preserve the declared node's metadata and health.

#### Scenario: A subscription contains a single colliding node

- **WHEN** the subscription publishes one node with the same ID as a declared node
- **THEN** the subscription list reports one static node conflict and zero imported nodes, and the declared node retains its own observation

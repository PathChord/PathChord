# Spec delta

## ADDED Requirements

### Requirement: Durable subscription cache ownership

Ingress SHALL restore cached nodes only with evidence that the current subscription instance owns that publication. Deletion SHALL invalidate the previous instance's receipt.

#### Scenario: Recreation while the provider is offline

- **WHEN** an administrator deletes and recreates a subscription with identical settings and the provider cannot refresh
- **THEN** previously cached nodes cannot admit new traffic

# Android management delta

## ADDED Requirements

### Requirement: Private Android management

Android management SHALL use the shared typed service with actor, capability, generation, idempotency and redaction checks. It SHALL expose profile activation, public identity fingerprint, subscription refresh, eligible node selection, latency checks, connection summaries and traffic counters to the hosting app without opening a management port. Observation queues SHALL be bounded. Explicit peer verification and enrollment SHALL remain mandatory for Egress use.

#### Scenario: Stale selection after subscription refresh

- **WHEN** a refresh removes a node before a pending selection using the old generation
- **THEN** selection fails without changing routing and the UI can retrieve the new eligible set.

#### Scenario: Observe an active connection

- **WHEN** the user views connections, traffic and probe outcomes
- **THEN** current summaries are available without private keys, provider credentials or complete engine documents.

#### Scenario: Operate without Egress

- **WHEN** a valid profile uses only direct and ordinary Transit Proxy routes
- **THEN** the user can start capture and manage subscriptions without enrolling an Egress.

### Requirement: Android physical network usage and policy feedback

The app SHALL expose requested and effective mode, per-network sent and received transport bytes, metering and roaming status, remaining allowance, standby and promotion state, and reasons for restrictions. It SHALL distinguish these counters from TUN payload and carrier billing. Controls SHALL disclose cellular charges before opt-in and permit returning to system default.

#### Scenario: An idle reserve uses maintenance traffic

- **WHEN** only heartbeat and required control bytes cross the cellular reserve
- **THEN** cellular usage increases while application payload remains unchanged and the UI reports the reserve as standby.

#### Scenario: A peer or device lacks required support

- **WHEN** simultaneous networks or bilateral restrictions cannot be provided
- **THEN** the client reports unavailable protection and the effective mode without silently enabling aggregation or opening a forbidden route.

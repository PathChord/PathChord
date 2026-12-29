# Sync deployment and recovery

## ADDED Requirements

### Requirement: Optional synchronization and independent delivery

PathChord SHALL support standalone roles with no Sync Server dependency, discovery or mandatory lease. The separately versioned TypeScript and Hono service `pathchord-sync` SHALL ship shared API behavior and Web assets on Node.js with SQLite in Docker and on Cloudflare Workers with D1. Rust daemon builds SHALL remain independent of server build tooling. Releases SHALL provide GHCR images for linux/amd64 and linux/arm64, a Workers package and one-click deployment entry, migrations and OpenAPI.

#### Scenario: No reachable Sync Server

- **WHEN** a device starts or restarts with its sources offline
- **THEN** independently valid local configuration and authorizations still permit forwarding, new Paths and Sessions without renewal or an online management check.

#### Scenario: Equivalent deployments

- **WHEN** identical authorized clients use either supported deployment
- **THEN** registration by invitation, incremental reads, conflict outcomes and recovery use the same protocol without deployment-specific client settings.

### Requirement: Per-source reachability and scheduling

Each source SHALL default to direct HTTPS and a five-minute polling interval with immediate checks at startup and network recovery, explicit manual checks and jittered exponential retry. Clients SHALL support system and explicit HTTP or SOCKS5 proxies and Ingress SHALL also support its active routing policy. Clients SHALL prevent loops, avoid silently falling back to direct access and keep connectivity settings local.

#### Scenario: Configured proxy unavailable

- **WHEN** a source needs an unavailable proxy or a route that recursively depends on the same sync request
- **THEN** the client reports that source unavailable, retries with backoff and sends no direct fallback request.

#### Scenario: Multiple sources after reconnection

- **WHEN** the network returns with two enabled automatic sources and an offline queue
- **THEN** each source checks its own current state before processing its queue and one failure does not block the other.

### Requirement: Single active binding and portable migration

Clients SHALL bind each stable Namespace UUID to one active server. Clients SHALL support platform-neutral export, import and reconstruction from multiple device copies. Migration SHALL preserve verifiable history, signatures, trust continuity and permanent revocations, require new Tokens and explicit local endpoint confirmation, and report incomplete or conflicting evidence. Automatic failover and implicit trust in restored state SHALL be prohibited.

#### Scenario: Divergent old server

- **WHEN** an old instance offers later independent changes after a manual cutover
- **THEN** the client handles them through recovery review without silently changing the active endpoint or accepting a fork.

#### Scenario: Partial device reconstruction

- **WHEN** recovered devices hold different subsets of the Namespace
- **THEN** absence never deletes a resource, unverifiable content waits for review and uncertain identity authority stays disabled.

### Requirement: Local recovery mode

Clients SHALL persist and back up trust decisions separately from ordinary synchronization data. On database corruption they SHALL preserve original files, suspend automatic synchronization and signing, retain independently verifiable configuration, deny uncertain grants and offer recovery of pending work. They SHALL NOT bootstrap trust or erase revocations automatically.

#### Scenario: Corruption at restart

- **WHEN** the workspace database is unreadable and some local configuration is independently valid
- **THEN** the role retains that configuration where its graph validates, reports recovery mode and refuses to infer missing trust from a remote snapshot.

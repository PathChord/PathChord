# Optional configuration and identity synchronization

## Context

PathChord already validates a graph of local resources, keeps private credentials outside configuration discovery and enforces enrollment at each Egress. Manual configuration and fingerprint exchange remain valid without any synchronization. The optional Sync Server shares changes between devices while each device controls application. The [proposal](proposal.md) lists affected contracts and [tasks](tasks.md) order future work.

## Goals / Non-Goals

Support offline editing, cross-device review, portable configuration, independent public identities, scoped access, verifiable history and recovery across two deployment targets. Preserve local authority and explicit enrollment even when the service is unavailable or compromised.

Exclude traffic relay, public hosting, user accounts, mandatory online checks, private key synchronization, application-layer content encryption, full branch management, automatic failover and server-to-server mirrors. Future notifications, hardware keys, threshold approval and post-quantum signatures need separate validation. No first-use trust or remote control socket exposure is introduced.

## Decisions

### Subsystem guide

| Design | Question answered |
| --- | --- |
| [Architecture](design/architecture.md) | Which operations require a server and who decides what takes effect? |
| [Protocol](design/sync-protocol.md) | How do identities, conditional commits, filtered proofs and incremental reads fit together? |
| [Server](design/server.md) | Which operations must be atomic on both stores and which history survives cleanup? |
| [Access control](design/access-control.md) | Who can issue Tokens and invitations and which revisions are visible? |
| [Signing and trust](design/signing-and-trust.md) | Who approves changes and how do clients detect forks and preserve trust? |
| [Resource synchronization](design/resource-sync.md) | How are fields, version constraints, dependencies, merges and deletions evaluated? |
| [Identity synchronization](design/identity-sync.md) | When does a key become trusted, replaced, disabled or permanently revoked? |
| [Local workspaces](design/local-workspace.md) | How do external edits, offline queues and atomic activation coexist? |
| [Client management](design/client-management.md) | Which operations belong to each client and how are sources reached? |
| [Recovery](design/recovery.md) | What survives loss of a device database or the entire server? |
| [Packaging](design/packaging.md) | What ships independently on Docker and Cloudflare Workers? |

### Decision sequence

1. Select a source and authenticate storage access. A Namespace isolates stored data. It conveys no connectivity. A device may use multiple independent sources.
2. Check the separate permanent revocation directory before applying ordinary changes. Stage only authorized resource objects. Verify proof and trust continuity separately from storage revision checks. An unsigned candidate can receive local approval. A failed signature cannot silently fall back to that path.
3. Enforce permanent denials, local overrides, scope, compatibility, dependency and credential policies. A valid signature skips only the locally delegated review. It cannot override any of these checks.
4. Select complete compatible atomic groups within the authorized view. Materialize eligible configuration through existing graph validation and restart rules. Apply device grants separately through the owning role. Track pending work independently of running state.
5. Publish local changes using explicit ownership, direction and signing rules. Assign identities before offline signing. Track each destination independently. An unsigned proposal may await review without displacing the trusted head.

### Contract map

The new [protocol](specs/sync-protocol/spec.md), [server](specs/sync-server/spec.md) and [trust](specs/sync-trust/spec.md) capabilities define exchange, storage and acceptance. Existing capabilities gain deltas for [authorization](specs/configuration/spec.md), [configuration resources](specs/configuration-schema/spec.md), [local management](specs/ingress-control-plane/spec.md) and [deployment](specs/deployment/spec.md). The [dated research](research/2026-12-29-compatibility.md) records interoperability and advisory references.

## Risks / Trade-offs

- Offline availability permits delayed revocation. Clients report their observed state. A server can conceal unseen events even with signed checkpoints.
- Readers and the server can see explicitly shared secrets. A Token scope reduction cannot recall previously disclosed values. Operators must rotate compromised credentials at their origin.
- Restricted access can omit required dependencies. Pause only incomplete groups. References inside readable objects and proof structure remain visible. Omit supplementary data about hidden objects.
- Maintaining writable YAML alongside durable metadata requires coordinated publication and crash recovery. Protect local edits before replacing generated files.
- Storage cleanup can remove merge bases. Keep protected evidence and require manual resolution when ancestry is insufficient.

## Migration plan

Start with no sources and no changes to existing local resources. Enabling a source requires explicit local scope and trust decisions. Preview ownership collisions before activation. Preserve existing role data and authorization generations. Attribute existing grants to Local without re-enabling disabled or revoked entries. A server migration preserves verified Namespace state, pauses the outbox and requires a fresh Token and explicit review of destination-specific permissions. Never create a second active binding.

For rollback, pause publication and preserve unsent changes, trust evidence and compatible storage backups. Detach with separate configuration and grant choices. Validate a standalone graph and verify continuing denials before switching to an earlier runtime. Never discard revocations to obtain an older schema or rewrite user-owned YAML during rollback.

## Open questions

Measure common request and proof bounds, emergency storage reserves, retention defaults and retry ceilings on both deployment targets. Freeze exact API schemas, signature encodings and CLI arguments against interoperability fixtures. These implementation parameters do not change the accepted trust, offline or ownership policies.

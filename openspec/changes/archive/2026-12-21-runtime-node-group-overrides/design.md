# Design

## Context

See proposal.md and the ingress-control-plane contract. The current runtime exposes individual node preference but does not model the ordinary Proxy groups consumed by policy evaluation.

## Goals / Non-Goals

**Goals:**

- Provide one typed runtime representation shared by local control, UI, and MCP.
- Make pinning generation checked, auditable, idempotent, and safe across reload and restart.
- Keep active Sessions and Streams stable while changing future flow selection.

**Non-Goals:**

- Editing static routing rules or subscription documents.
- Selecting Direct, Transit Proxy, or an arbitrary node outside a compiled group.
- Migrating existing `nodes.prefer` semantics.

## Decisions

1. Derive group membership from the compiled ordinary Proxy rules and expose a stable group ID. This avoids duplicating rule definitions in management state. Egress rules remain outside this group model. A shared group abstraction was rejected because it would require a new configuration resource and cross-rule lifecycle semantics.
2. Store only a group/node override intent with profile revision and generation metadata. Recomputing eligibility on publication and restart lets removal, disablement, and subscription replacement clear invalid pins safely.
3. Apply the override at new-flow selection. Existing Session and Stream assignments are immutable, which avoids mid-stream transport changes and preserves TLS and Path invariants.
4. Route all adapters through the existing typed command service and MCP scope matrix. Separate UI or MCP implementations were rejected because they would diverge on authorization, redaction, and audit.
5. Use the existing request-key receipt and runtime write recovery mechanisms. A group pin is a runtime mutation, so remote writes follow the same confirmation and rollback policy as other connectivity-affecting actions.

## Implementation approach

The current `ProxyRule` model already owns the candidate selector and rule identity. Runtime state will store a temporary override keyed by the ordinary Proxy rule ID and node ID. Existing `any`, selector, and `direct` rules continue to parse and evaluate unchanged. Egress rules remain outside this override model.

## Risks / Trade-offs

- [Risk] A subscription refresh can invalidate a pin between inspection and apply → generation checks and typed eligibility errors leave the previous state unchanged.
- [Risk] A pinned node may degrade after selection → health remains observable and automatic failover is not implicit; an operator can unpin or pin another eligible member.
- [Risk] Many groups increase snapshot size → use bounded pagination and the existing runtime view limits.

## Migration Plan

Add the operation and projection fields compatibly. Existing clients continue using node preference. On upgrade, no group pins exist until explicitly created by an operator. On downgrade, discard only the runtime override records and retain static configuration.

# Coordinate a durable writer handoff

## Context

`sync/tools/import.ts` stages complete backups. `sync/tools/verify-cutover.ts` compares retained history on two reachable hosts. Neither provides a durable writer fence.

## Goals / Non-Goals

Allow a trusted operator to advance or resume one handoff while keeping each origin and credential independent.

Out of scope are automatic failover, server-to-server mirroring and changing local trust from an Admin Token.

## Decisions

Use a local coordinator with separate HTTPS clients and private Token files. Obtain independent confirmations before export, transfer and activation. Use a random handoff ID and persist only public commitments, request IDs and phase receipts locally.

Add prepare, seal, inspect, activate and abort operations. Bind the source generation and complete manifest to both origins. Sealing drains or rejects racing changes, including proposals, retention, grant edits and cleanup. Keep the seal outside portable history so the archive remains comparable. Use a dedicated fence because a Genesis freeze has different recovery semantics.

The coordinator independently reads the seal and staged target before activation. Activation consumes the matching destination reservation once. A lost reply requires querying the destination. Abort may release the source only after a durable target cancellation rules out activation. After activation, reversing direction requires a fresh handoff.

If the old host is missing, quarantine it operationally and use the existing disaster recovery plan. Never infer a final Revision from cached observations. Require a fresh Epoch for incomplete history or fresh enrollment if Genesis is unrecoverable.

## Risks / Trade-offs

- A network partition can leave both sides paused. Preserve the journal and prefer explicit reconciliation to automatic reopening.
- An unreachable independent host cannot be fenced remotely. Document isolation as an operator responsibility.

## Migration plan

Require both hosts to advertise handoff support. Keep the existing manual procedure available for older hosts. Reject rollback to binaries that ignore an active seal.

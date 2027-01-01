# Retire a Namespace before reclaiming storage

## Context

`sync/openapi.yaml` declares DELETE with Root, If-Match and Idempotency-Key. The inventory in `sync/src/limits.ts` includes a generation-sensitive validator. Namespace middleware otherwise expects a device Token.

## Goals / Non-Goals

Stop access at a single durable boundary and make cleanup retryable on SQLite and D1.

Out of scope are device-local deletion, withdrawal of traffic grants, erasing backups and destruction of frozen evidence.

## Decisions

Route DELETE through the Root handlers before Namespace authentication. The console must display UUID, name, usage, backup warning and a separate confirmation. Recheck Root authority before resolving a retry. Return 428 without If-Match, 412 on stale state and 409 on frozen history or an incompatible in-flight handoff.

In one conditional batch record the retired UUID, request fingerprint and cleanup cursor, invalidate the current generation and remove the Namespace from active discovery. Check retirement on every data path including invitation exchange, exports, import activation, provisioning and late transaction guards. A single unbounded cascade could exceed Worker limits.

Purge children in bounded foreign-key order, including chunks, receipts, policy, audit payloads and credentials. Keep only the retirement marker and minimal Root audit evidence. Match retries by request identity and original precondition before acknowledging 204. A changed request conflicts.

## Risks / Trade-offs

- A crash may leave private rows on disk. Resume cleanup on restart and expose progress only to Root.
- An old binary could ignore retirement markers. Reject incompatible schemas before serving traffic.

## Migration plan

Upgrade both adapters before exposing deletion. Back up the store first. Restoring a pre-deletion snapshot requires reapplying the retirement ledger before reopening access.

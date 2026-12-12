# Design

## Context

Path writers are ordered individually. Control ordering does not order data arriving over another Path. Durable subscription state, adapter admissions and observations have distinct owners.

## Goals / Non-Goals

Restore application semantics and availability while retaining independent Path protection, one live Session slot per Egress, explicit enrollment and bounded queues. Keep native protocols and the existing deployment roles.

## Decisions

- Use existing control confirmation for initial downstream credit. Track terminal errors across the in-memory bridge. Reclaim retired state only with an explicit safety rule for late ACKs. Check reset accounting with delayed data.
- Check source identity after asynchronous operations. Retain pending publication across ticks, isolate slow providers, and use batch inventory changes to bound time under the control lock.
- Include provider ownership in the stable identifier before truncation. Reject ambiguous old ownership, remote direct routing and invalid normalized options on both import and restore.
- Retain package defaults for installed configurations while keeping authored fields authoritative. Treat any UDP smoke failure as a failed check.

## Risks / Trade-offs

Waiting for opening credit can delay a greeting by one round trip. Changed ambiguous imported IDs can require reassignment of preferences. Test ordinary local direct routes, single and multiple Paths, close and reset ordering, concurrent edits, and upgrade path selection separately.

## Retirement proof

The terminal control must be confirmed before the sender starts expiring history. A peer cannot generate fresh data ACKs for a finished direction. Its older controls fit within one bounded control window. Keep retired emission intervals through that window and validate any new ACK, even after removal from diagnostic history. Discard duplicate control sequences first. A high-water mark prevents expired StreamIDs from being allocated again. No frame field changes.

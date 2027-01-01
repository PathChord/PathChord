# Review recovery independently on each device

## Context

`TrustStore::accept_epoch` checks the reviewed plan. The coordinator in `control/remote.rs` currently rejects an unfamiliar Epoch. The native bridge permits a narrower action set than the CLI.

## Goals / Non-Goals

Make paused sources actionable from the CLI, desktop-owned Ingress and Android VPN. Keep independently valid forwarding available while the operator reviews.

Out of scope are generic Web signing, server-side trust decisions and silent recovery of a lost trust root.

## Decisions

Extend the existing sync.preview and sync.recover envelopes with inspect, defer and confirm actions. Restrict execution to authorized local callers with sync:admin, sync:trust and affected resource permissions. Keep external attachments read-only. Return redacted, paged differences and opaque evidence handles.

Derive choices from verified evidence. An intact original permits exact Genesis restoration. An incomplete history with a valid root requires covered heads and explicit Epoch confirmation. An irrecoverable Genesis leaves the old source frozen and requires separate enrollment under a new UUID. Never copy grants or dispatch old work to the replacement.

Journal the reviewed digest, actor, source, generations and owner acknowledgements before changing the trust store, catalog or outbox. Recheck evidence on resume. Keep the old queue available for receipt queries, switch catalog and binding only after trust confirmation, then reconcile the authorized baseline. A single UI success flag cannot recover a crash between stores.

## Risks / Trade-offs

- Conflicting heads or missing evidence keep the affected source paused. Show exactly which proof is missing.
- Profile changes can invalidate a preview. Bind it to the current profile and reject stale execution.

## Migration plan

Support existing single-request Epoch records first. Consume segmented evidence through the same review model once available. Preserve pending reviews across upgrades and fall back to paused inspection on incompatible versions.

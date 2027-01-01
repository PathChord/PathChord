# Recover large graphs with bounded segments

## Context

`sync/src/epochs.ts` carries the entire current graph in one request. The archive chunk importer and Rust verifier assume complete publications. Raising the ordinary limit would move the same memory pressure into proof generation and replay.

## Goals / Non-Goals

Keep memory and transaction work bounded with a single logical recovery decision and one visible Revision.

Out of scope are larger ordinary Commits, bypassing quotas, splitting activation groups and automatic client upgrades.

## Decisions

Negotiate a separate segmented format. Keep each request within 1 MiB and each leaf segment within 1,024 changes. Commit to ordered segment descriptors with index, byte length, count and SHA-256. Page the descriptor list under a top-level root so the manifest itself remains bounded. Reject a single change too large to encode safely.

Bind the root, total count, format, candidate and complete transition to distinct Commit and Checkpoint statements. Define domain-separated proofs for descriptor membership and member inclusion, including odd levels. Preserve the exact old statement encoding for small requests. Restricted readers receive only necessary sibling commitments.

Stage immutable rows under a reservation keyed by actor, Namespace, old generation and manifest digest. Verify all resource UUIDs, predecessor links, tombstones, group completeness and denial coverage against a consistent snapshot. Use bounded validation passes with durable progress and charge temporary space separately.

Prepare indexes under an invisible generation. Recheck generation, authority, quota and expiry inside a short final transaction that publishes the head, index pointer, receipt and audit together. Readers, archives and cleanup must resolve the same visible generation.

## Risks / Trade-offs

- Partial uploads can exhaust capacity. Limit outstanding reservations, expire abandoned rows and isolate emergency recovery capacity.
- A modified segment can invalidate earlier progress. Make accepted bytes immutable and require a new reservation for a changed manifest.

## Migration plan

Deploy schema and compatible readers on both adapters before enabling writers. Refuse unsupported formats explicitly. Retain old history and prohibit downgrading a store with committed segmented records to an unaware reader.

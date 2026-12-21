# Tasks

## 1. Runtime model and control service

- [x] 1.2 Implement pin and unpin commands with request-key idempotency, profile-revision metadata, restart clearing, and invalidation, and audit records, then verify stale, duplicate, and removal tests pass.
- [x] 1.4 Apply rule overrides only during new-flow policy selection and verify active Sessions and Streams retain their assignments in integration tests.

## 2. Adapters and user-facing management

- [x] 2.1 Register local control and REST resources for Proxy rules and verify read/write authorization and typed response schemas.
- [x] 2.2 Add desktop management projections and pin/unpin actions using the shared service, then verify shared Web assets parse and the automatic/pinned/cleared states are rendered.
- [x] 2.3 Add established-flow provenance projections linking connections, Streams, Sessions, Paths, nodes, matched rules, and selection reasons, then verify bounded redaction and path-transition fixtures.
- [x] 2.4 Add authenticated MCP tools, scope discovery, approval binding, audit attribution, and redaction, then verify MCP tests cover read-only denial, approved writes, and replayed request keys.

## 3. Documentation and validation

- [x] 3.1 Update the canonical English and Simplified Chinese ingress-control-plane specifications and affected design documents with the archived contract, then verify language switches, links, and strict OpenSpec validation.
- [x] 3.2 Run `cargo fmt --all -- --check`, targeted control-plane and policy tests, and the full workspace quality gates, recording results in `openspec/implementation-status.md`.

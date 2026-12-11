# Local control mutation deadlines

## MODIFIED Requirements

### Requirement: Local request stages are time-bounded

Unix socket and Named Pipe adapters SHALL bound prefix reads, payload reads, dispatch and response writes. A deadline SHALL close the connection, release its permit and emit a sanitized diagnostic. A deadline before durable commit SHALL publish no mutation. A lost response after commit SHALL allow idempotent recovery at the original endpoint.

#### Scenario: A client sends a partial length prefix

- **WHEN** a local client stops sending before a complete canonical length prefix arrives
- **THEN** the adapter times out and releases the concurrency slot without blocking later management requests

#### Scenario: Mutation response is lost after commit

- **WHEN** the service durably commits a mutation and response delivery fails
- **THEN** the client can inspect the resource or replay the same request, including its original generation precondition, to the same endpoint and recover the outcome without applying a second change

# Mutation deadlines and conformance repairs

## Decisions

Use the durable transaction as the mutation visibility boundary. If the server
commits before response loss, the client may inspect the resource or replay the
original request on the same endpoint with its original actor, body and
generation precondition. Retain the operation's existing idempotency rules.

Enforce existing capability contracts at admission, during steady-state
operation and on resource release. Exercise parser boundaries, codec limits,
Session transitions and management failure handling through their normal callers.

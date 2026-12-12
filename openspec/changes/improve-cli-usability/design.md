# Design

## Context

The client currently flattens arbitrary JSON, skips objects in summaries and
renders them as dashes in details. Ingress wraps diagnostics in an object.
Status has different shapes on each role. Configuration edits already have a
validated transaction boundary. See [the proposal](proposal.md) for scope.

## Goals / Non-Goals

Keep one management client with predictable reads, explicit writes and useful
failure output. Preserve existing machine interfaces, OS authorization, retry
identity and enrollment confirmation. Service managers retain start, stop and
restart. No peer protocol, routing, admission, remote shell or trust changes.

## Decisions

### Separate human presentation from protocol data

Use command-specific projections over authorized results. A generic recursive
dump risks leaking fields and obscures state. Show role, uptime, control and
data states, counts, reload and restart information in stable order. Expand
reasons in details. Render Unicode legibly, escape control sequences, mark
truncation and distinguish absent observations from zero. Keep machine
serialization independent. Report local failures on stderr and preserve typed
remote error envelopes. Offer platform-specific remediation only when applicable.

### Use one command and selector catalog

Generate grouped help, examples, completion and resource discovery from the
same command metadata. Resolve case-folded explicit aliases before lookup,
preserve names and reject malformed selectors before I/O. Bind config names
to the authored graph and runtime names to typed queries. Use schema metadata
for explain and test parity with validators to avoid a second schema.

Resolve role constraints before discovery. Pin a successful endpoint for a
mutation, wait or watch. Preserve explicit socket reads of either role when
role is omitted. Reject mismatches without attempting a write. Keep enrollment
changes under enroll and retain the existing uncertain-outcome retry flow.

For export, route command-local `--output` without `--file` through the legacy
parser even when its value resembles a format. Guessing from extensions could
write a different file. With `--file`, both format spellings work in either
position. Keep destination creation exclusive and report success after sync.

### Derive checks from the same role snapshot as status

Map status to typed properties including Role, Active, Ready, Connected,
Sessions and role-specific ReadyPaths or ActivePaths. Render human show as
one `Key=Value` per line. Restrict bare value to one property in human mode.
Treat stopped as a definitive negative. Missing evidence required to decide
a predicate is an error. Preserve independence between listening readiness,
connectivity and admission. Add optional local status evidence for listener
readiness and freshness where missing, keeping older clients compatible.

Use one immediate probe then serial one-second polling with a monotonic wait
deadline. Bound every request by remaining time and protocol limits. Watch
refreshes a bounded page with generation and continuation indications.
Report restart or invalidation and restart the read at the first page.
Cancel on interruption or closed output. Polling works over both local
transports without depending on Web Gateway events.

### Reuse bounded local resources

Use sessions, listeners, subscriptions and the existing Path and Stream
metrics lists. Resolve scoped detail keys at the owning snapshot. Never scan
unbounded pages or infer Streams from connections. Surface page controls
and continuation tokens. Keep RTT units, Transit Proxy attribution and
freshness explicit where available. Report unsupported operations on older
daemons without silently returning empty results or broadening access.

### Share the configuration transaction

Parse file or stdin once under existing input limits. Resolve identities,
reject duplicates and non-managed conflicts, replace entire selected documents
and validate the resulting graph. Diff and dry-run inspect this same candidate.
Compare before redaction but display only redacted changes, marking sensitive
changes without values. Recheck source fingerprints and atomically publish
only changed managed content. Full replacement avoids ambiguous list merging
and preserves unrelated documents without implicit pruning or field ownership.

## Risks / Trade-offs

- Legacy export syntax remains ambiguous to readers. Show the new syntax in
  help and emit a migration hint on stderr for legacy use.
- Polling can miss brief transitions. Document snapshot semantics, cap work
  per refresh and expose freshness instead of claiming an event history.
- Client and daemon releases may differ. Test missing fields and unsupported
  operations against older fixtures and keep existing aliases working.
- Applying partial manifests could remove omitted fields. Preview removals
  explicitly and keep patch available for partial updates.

## Migration Plan

Deliver the five task groups in order. Release additive daemon queries before
depending on them in the client. Keep existing role layouts, file formats and
legacy invocations. Roll back the client independently and stop new queries
before rolling back a daemon. Rolling back a binary leaves applied configuration
in place. Restore prior desired documents through a validated transaction
when reverting an operator change.

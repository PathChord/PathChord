# Ingress control plane delta

## ADDED Requirements

### Requirement: Authorized local runtime queries

The local Ingress service SHALL support the following list and detail operations
through the versioned management envelope. Both operations in each pair SHALL
require the indicated service-assigned capability before lookup. Detail requests
SHALL carry exactly the named identity fields as nonempty strings using the
corresponding list row's spelling.

#### Scenario: Operation and capability registry

- **WHEN** a local client selects a listed resource family
- **THEN** the service enforces the corresponding operation, key and capability mapping.

| List operation | Detail operation | Detail body fields | Capability |
| --- | --- | --- | --- |
| `sessions.list` | `sessions.get` | `session_id` | `status:read` |
| `metrics.paths` | `paths.get` | `session_id`, `path_id` | `metrics:read` |
| `metrics.streams` | `streams.get` | `session_id`, `stream_id` | `metrics:read` |
| `listeners.list` | `listeners.get` | `id` | `listeners:read` |
| `subscriptions.list` | `subscriptions.get` | `id` | `status:read` |

#### Scenario: Capability check precedes disclosure

- **WHEN** an authenticated actor lacks the required capability for a list or detail
  request, even if the client requests that capability
- **THEN** the service returns `CAPABILITY_DENIED` without disclosing existence,
  counts, resource fields or continuation tokens.

#### Scenario: Session scopes a child identity

- **WHEN** two Sessions contain the same Stream ID and an authorized caller supplies
  one Session ID and that Stream ID
- **THEN** the service returns the single matching Stream under that Session.
- **AND** a Path lookup likewise matches both the Session and Path IDs.

#### Scenario: Invalid and missing identities

- **WHEN** an authorized detail request omits a required field or supplies an
  extra, empty or incorrectly typed field
- **THEN** the service returns `VALIDATION_FAILED`.
- **AND** a valid identity absent from the selected snapshot returns `NOT_FOUND`
  without searching another Session or substituting a configured resource.

### Requirement: Bounded runtime resource views

All five local runtime lists SHALL follow the common typed filter, sort, pagination
and validation rules. Each successful detail query SHALL return one resource in
`result` with its list fields, owning generation or revision, and the same
authorization and redaction rules. Path and Stream rows SHALL use the respective
observability views, retaining snapshot freshness and scope.

#### Scenario: Equal sort keys span pages

- **WHEN** an authorized caller pages through an unchanged snapshot with equal
  sort keys
- **THEN** deterministic ties use the full identity, including the owning Session
  for Paths and Streams, and each matching row appears once.
- **AND** the default page has at most 100 items, the last token is null and
  a requested size above 1000 returns `VALIDATION_FAILED`.

#### Scenario: Detail beyond the first page

- **WHEN** a resource exists outside the first list page and the client requests
  its exact identity
- **THEN** the service resolves it independently of page position and returns
  observations from one snapshot, retaining unknown and stale measurements.
- **AND** listener authentication and subscription details expose no credentials,
  raw provider URLs or private engine documents.

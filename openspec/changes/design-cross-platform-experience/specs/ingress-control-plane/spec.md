# Client and Console feedback

## ADDED Requirements

### Requirement: Independent connection evidence

Clients SHALL distinguish local service or VPN activity, capture scope, target availability and observed flow decisions. They SHALL limit detail to authorized observations and SHALL NOT infer routing from a running service or a ready Path.

#### Scenario: Direct VPN with no Session

- **WHEN** a direct-only profile starts VPN capture without an Egress
- **THEN** Overview shows active capture and direct routing without a remote connection claim or enrollment warning

#### Scenario: Partially available target

- **WHEN** two of three Paths to a target are ready and no flow observation is available
- **THEN** the client shows two ready Paths for that target and leaves actual flow routing unknown

### Requirement: Console capability discovery

GET `/api/v1/capabilities` SHALL apply the same authentication, origin and rate constraints as other management reads. The result SHALL expose the service `role`, opaque gateway instance `context`, and permitted `reads` and `writes`. The server SHALL reauthorize each operation independently. A write grant alone cannot establish platform support or interactive ownership.

#### Scenario: Service or identity changes

- **WHEN** the client changes credentials or receives a different context identifier
- **THEN** old resource values and late responses cannot populate the next view

#### Scenario: Legacy service

- **WHEN** capability discovery is unsupported
- **THEN** the client attempts only status and does not expose mutation controls

### Requirement: Scoped Console observations

The authenticated Console SHALL request resources by role and grant, update each panel independently and expose last success and freshness. It SHALL invalidate inaccessible data on access loss, reject responses from prior contexts and preserve same-context editor drafts during observation refresh.

#### Scenario: Egress administration

- **WHEN** an authorized Egress operator opens Overview
- **THEN** Sessions, Paths, capacity and authorization management are reachable without requesting Ingress resources

#### Scenario: Resource timeout

- **WHEN** a capacity read times out during a successful Session refresh
- **THEN** Sessions update, capacity remains visibly stale with its last success time or unknown without history, and retry is available

#### Scenario: Principal changes

- **WHEN** an earlier request returns after a token change
- **THEN** no protected values from the previous principal appear in the new view

#### Scenario: Realtime channel ends

- **WHEN** the event stream ends normally or with an error
- **THEN** the Console marks updates interrupted, retries with bounded backoff and requires fresh reads before clearing affected stale states

### Requirement: Deliberate administrative changes

The Console SHALL show target and consequences before subscription deletion, authorization disable, revoke or deletion. It SHALL distinguish terminal revocation, show returned cleanup results and enforce server-side permissions and eligibility.

#### Scenario: Incomplete cleanup

- **WHEN** revocation succeeds with outstanding cleanup
- **THEN** the record shows revocation and pending cleanup and deletion remains unavailable until eligible

### Requirement: Android activation review and draft recovery

Android SHALL review all pending changes to a running VPN together from every activation entry point. It SHALL bind confirmation to the reviewed selection, preserve edits across rotation and offer recovery specific to the failed operation.

#### Scenario: Pending profile and application selection

- **WHEN** profile A is running, B is imported and the user applies an application selection
- **THEN** review identifies A and B, scope, rule changes and interruption before restart and cancellation keeps A running

#### Scenario: Consent outlives review

- **WHEN** a reviewed revision changes before consent returns
- **THEN** the app requires another review before using the changed selection

#### Scenario: Rotation and discarded edits

- **WHEN** the user rotates while editing a rule and then navigates back
- **THEN** the draft survives rotation and the user can cancel its discard

#### Scenario: Selected application disappears

- **WHEN** activation fails because a selected package was removed
- **THEN** the app reports actual VPN state and offers a direct action to repair application scope

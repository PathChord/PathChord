# Session suspension in state machines

## MODIFIED Requirements

### Requirement: Draining and terminal Session cleanup

Draining Paths and Sessions SHALL reject new business work while retaining existing work according to their deadlines. Final Path loss outside negotiated suspension, whole-Egress restart, hard failure or authorization failure SHALL close affected resources and retire the SessionID. Failure or administrative drain of one configured Egress endpoint SHALL only affect Paths using that endpoint while another ready endpoint-backed Path remains eligible.

#### Scenario: Only draining Paths remain

- **WHEN** a Session contains ready draining Paths but no `ACTIVE` or `DEGRADED` Path
- **THEN** existing work may finish while new Streams and UDP Associations are rejected

#### Scenario: Last ready Path disappears

- **WHEN** the Session loses its last ready Path without meeting suspension guards
- **THEN** business resources close, the SessionID is retired, and any later Session uses a new SessionID

#### Scenario: One configured endpoint fails

- **WHEN** a listener or transport endpoint fails while another endpoint-backed Path remains `ACTIVE` or `DEGRADED`
- **THEN** only Paths using the failed endpoint enter failure or replacement, the Session remains alive, and existing business work on healthy Paths is retained

#### Scenario: The whole Egress runtime restarts

- **WHEN** all configured Egress listeners and the shared runtime restart or lose authorization state
- **THEN** the affected Session closes according to the existing endpoint-restart rule and recovery creates a fresh SessionID

### Requirement: Egress Session Path pool lifecycle

The Ingress owner SHALL maintain one authenticated Path pool per Egress relationship, independently of routing matches or business connections. Planned maintenance SHALL preserve eligibility and hard ceilings. A shortfall below the requested baseline SHALL not alone degrade service or deny admission while the minimum is met. Falling below the minimum SHALL deny new work without closing existing work solely for that shortfall; final Path loss SHALL retire the Session unless suspension applies.

#### Scenario: Ready Paths fall below the configured minimum

- **WHEN** an Egress requires two usable Paths and a failure leaves one authenticated non-draining ready Path
- **THEN** the Session is degraded, new Streams and UDP Associations are denied, existing work can continue on the remaining Path, and bounded recovery attempts restore the common minimum

#### Scenario: Draining Paths do not count toward the pool minimum

- **WHEN** a Session has only authenticated draining Paths
- **THEN** existing work follows drain deadlines, new business admission is denied, and no draining Path counts toward the minimum for new admission

#### Scenario: Last ready Path is lost

- **WHEN** the last ready Path in the common pool fails without suspension eligibility
- **THEN** all related business resources close and the retired SessionID is not reused

#### Scenario: A baseline Path fails above the minimum

- **WHEN** the minimum is one, the requested baseline is three, and a failure leaves two otherwise healthy usable Paths
- **THEN** existing and new business work remain permitted by the count guard while bounded maintenance attempts to replenish the third Path

#### Scenario: No business resources are open

- **WHEN** a configured Egress has an eligible candidate and permits new Path attachment but no Stream or UDP Association exists
- **THEN** the owner establishes or refills the bounded baseline without waiting for a business open or synthesizing a target connection

### Requirement: A single owner orders Path joins and terminal transitions

The Session owner SHALL serialize Path commitment with final ready Path loss, shutdown and authorization withdrawal. Ingress SHALL receive readiness confirmation before deliberately closing the last old ready Path during replacement. Terminal cleanup SHALL retire the SessionID, invalidate every ticket, cancel pending joins and release associated business resources immediately.

#### Scenario: Last ready Path fails while a candidate is joining

- **WHEN** final ready Path loss commits before candidate admission and suspension is unavailable
- **THEN** the Session closes immediately, the late completion is rejected and recovery requires a fresh SessionID and full mutual authentication

#### Scenario: Replacement commits first

- **WHEN** the replacement has committed locally before the old ready Path fails
- **THEN** the local owner retains the Session and its business resources on the surviving ready Path

## ADDED Requirements

### Requirement: Bounded suspension after involuntary final Path loss

The Session owner SHALL enter `SUSPENDED` only on involuntary transport loss of the last ready Path of a live, non-draining Session with negotiated suspension, retained business work, valid authorization, available resources and an unexpired ticket or viable authenticated join in progress. It SHALL set a local monotonic deadline 15 seconds from observing the loss. Existing shorter deadlines SHALL prevail.

#### Scenario: A retry races expiry

- **WHEN** a replacement is still handshaking or commits at or after the deadline
- **THEN** expiry wins, the owner releases all retained resources and invalidates tickets, and late callbacks cannot restore the retired SessionID.

#### Scenario: A replacement commits in time

- **WHEN** the owner validates the same Session and commits a fresh ready Path strictly before expiry
- **THEN** it cancels suspension, resumes existing work under normal admission guards and ignores stale timers from that suspension.

#### Scenario: Authorization changes during suspension

- **WHEN** authorization is withdrawn, trust fails, an endpoint restarts, an authenticated hard-down or close arrives, or the owner stops the service
- **THEN** terminal cleanup takes precedence immediately even if a recovery handshake is pending.

### Requirement: Suspended resource accounting

Suspended Sessions SHALL continue to consume all applicable Session, socket, buffer and peer quotas. Owners SHALL keep flow, progress, idle and ticket timers running, never extend the grace interval on failed attempts and retire on resource exhaustion, loss of all recovery credentials or release of the last business resource. They SHALL report suspension, duration, recovery or terminal reason without exporting secrets.

#### Scenario: Resource pressure while offline

- **WHEN** a suspended Session cannot retain required state under its limits
- **THEN** the owner closes it, releases the charges exactly once and permits only fresh authenticated bootstrap if policy allows.

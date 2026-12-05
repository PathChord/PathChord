# State-machines delta

## MODIFIED Requirements

### Requirement: Draining and terminal Session cleanup

Draining Paths and Sessions SHALL reject new business work while retaining existing work according to their deadlines. Expiry of the 30-second continuous zero-ready-Path interval, whole-Egress runtime restart or hard failure, or authorization failure SHALL close affected Session resources and retire the old SessionID. Failure or administrative drain of one configured Egress endpoint SHALL only affect Paths using that endpoint while another ready endpoint-backed Path remains eligible.

#### Scenario: Only draining Paths remain

- **WHEN** a Session contains ready draining Paths but no `ACTIVE` or `DEGRADED` Path
- **THEN** existing work may finish while new Streams and UDP Associations are rejected

#### Scenario: Last ready Path disappears

- **WHEN** the Session loses its last ready Path
- **THEN** the owner suspends admission, retains bounded resources and starts a local monotonic deadline. An incomplete join cannot refresh it

#### Scenario: One configured endpoint fails

- **WHEN** a listener or transport endpoint fails while another endpoint-backed Path remains `ACTIVE` or `DEGRADED`
- **THEN** only Paths using the failed endpoint enter failure or replacement, the Session remains alive, and existing business work on healthy Paths is retained

#### Scenario: The whole Egress runtime restarts

- **WHEN** all configured Egress listeners and the shared runtime restart or lose authorization state
- **THEN** the affected Session closes according to the existing endpoint-restart rule and recovery creates a fresh SessionID

### Requirement: Egress Session Path pool lifecycle

The Ingress owner SHALL maintain one authenticated Path pool per Egress relationship, independently of routing matches or business connections. Planned maintenance SHALL preserve eligibility and hard ceilings. A shortfall below the requested baseline SHALL not alone degrade service or deny admission while the minimum is met. Falling below the minimum SHALL deny new work without closing existing work solely for that shortfall; loss of the last ready Path SHALL suspend the Session until recovery or terminal cleanup.

#### Scenario: Ready Paths fall below the configured minimum

- **WHEN** an Egress requires two usable Paths and a failure leaves one authenticated non-draining ready Path
- **THEN** the Session is degraded, new Streams and UDP Associations are denied, existing work can continue on the remaining Path, and bounded recovery attempts restore the common minimum

#### Scenario: Draining Paths do not count toward the pool minimum

- **WHEN** a Session has only authenticated draining Paths
- **THEN** existing work follows drain deadlines, new business admission is denied, and no draining Path counts toward the minimum for new admission

#### Scenario: Last ready Path is lost

- **WHEN** the last ready Path in the common pool fails
- **THEN** a ready replacement joining before expiry restores the same SessionID and retained Streams subject to normal admission guards

#### Scenario: A baseline Path fails above the minimum

- **WHEN** the minimum is one, the requested baseline is three, and a failure leaves two otherwise healthy usable Paths
- **THEN** existing and new business work remain permitted by the count guard while bounded maintenance attempts to replenish the third Path

#### Scenario: No business resources are open

- **WHEN** a configured Egress has an eligible candidate and permits new Path attachment but no Stream or UDP Association exists
- **THEN** the owner establishes or refills the bounded baseline without waiting for a business open or synthesizing a target connection

## ADDED Requirements

### Requirement: Recovery races have one owner

The Session owner SHALL check the local monotonic deadline and current authorization atomically with join commitment. Terminal cleanup SHALL erase Session secrets and release retained resources. While suspended the owner SHALL preserve reliable offsets, control ordering and deduplication within existing bounds, apply TCP backpressure, and discard undeliverable ordinary UDP datagrams.

#### Scenario: Join races expiry or revocation

- **WHEN** a join is ready to commit at or after expiry or after authorization withdrawal
- **THEN** the old Session remains closed and fresh establishment requires current enrollment

#### Scenario: A stale timeout arrives after recovery

- **WHEN** a timer for an earlier outage fires after a successful join or during a later outage
- **THEN** the owner ignores that timer and preserves the current Session and any current deadline

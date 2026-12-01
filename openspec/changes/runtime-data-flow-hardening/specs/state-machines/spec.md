# Stream target I/O lifecycle delta

## MODIFIED Requirements

### Requirement: Stream and association resource ownership

An opening TCP Stream SHALL use one idempotent RequestID and create at most one target connection; FIN SHALL follow preceding bytes and RST SHALL discard pending bytes. An open UDP Association SHALL own exactly one Egress-side socket context, retain datagram boundaries, and release its socket on its documented close transitions. A stalled Egress target write SHALL reset its Stream after a bounded no-progress interval.

#### Scenario: UDP drain deadline is reached

- **WHEN** a draining UDP Association reaches its deadline
- **THEN** its socket closes at the deadline without waiting for unfinished queued datagrams, and no new datagrams are admitted

#### Scenario: Target stops consuming an active write

- **WHEN** an Egress target blocks a pending Stream write beyond the no-progress deadline
- **THEN** Egress reports a target failure for that Stream and releases the target connection while other Streams continue

#### Scenario: Slow target continues consuming data

- **WHEN** a target accepts successive portions of a pending write within each no-progress deadline
- **THEN** the write continues until the complete byte sequence is delivered or the target reports an error

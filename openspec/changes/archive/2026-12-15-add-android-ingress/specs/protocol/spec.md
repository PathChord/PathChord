# Android Path usage in protocol

## ADDED Requirements

### Requirement: Bilateral standby and copy restrictions

Both senders SHALL filter the common Path pool by authenticated Path usage before scheduling primary traffic, retries or optional copies. A standby Path SHALL carry only bounded authentication, liveness, essential Path maintenance, promotion and closure traffic. Neither sender SHALL place Stream or UDP payload, retransmissions, application control or speculative copies on an unpromoted reserve.

#### Scenario: A faster standby has spare capacity

- **WHEN** Egress has a large download and the cellular reserve has the lowest RTT
- **THEN** Egress sends no business bytes there until explicit promotion, regardless of scheduler weight or congestion elsewhere.

#### Scenario: Optional copies are prohibited on one active Path

- **WHEN** the Session has a positive replication allowance but a Path forbids optional copies
- **THEN** neither sender uses it for copies, while ordinary primary traffic and necessary retransmission on the active Path remain subject to physical-network limits.

#### Scenario: A legacy peer cannot enforce the requested policy

- **WHEN** the peer cannot confirm standby restrictions or copy suppression
- **THEN** Ingress does not open an unrestricted reserve. For copy suppression it may use a confirmed zero Session replication cap, otherwise it excludes the affected Path.

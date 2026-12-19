# Linux Direct forwarding

## ADDED Requirements

### Requirement: Policy-equivalent managed forwarding

Managed Ingress SHALL scope interception to configured LAN interfaces, sources, address families and protocols, preserving foreign marks, local delivery and protected endpoint bypass. Both backends MUST support kernel Direct for unambiguous source and destination CIDRs, GeoIP networks, transport and port matches. Only flows proven Direct under ordered policy and all mandatory checks MAY bypass the listener. All other eligible flows MUST reach TPROXY with original destination intact.

#### Scenario: Monitoring delivery

- **WHEN** an operator inspects managed listener statistics
- **THEN** Ingress SHALL expose aggregate Direct and interception counters per listener.

#### Scenario: Direct LAN traffic

- **WHEN** the first decisive rule sends forwarded UDP port 123 directly and all mandatory checks pass
- **THEN** packets follow normal host forwarding without an interception mark or userspace association.

#### Scenario: Earlier policy may win

- **WHEN** an earlier domain rule could require a proxy before a matching GeoIP Direct rule
- **THEN** the kernel sends the flow to Ingress for evaluation.

#### Scenario: Policy publication

- **WHEN** policy or geodata changes
- **THEN** new flows use one coherent generation and established TCP flows and live UDP associations retain their delivery path until expiry or close.

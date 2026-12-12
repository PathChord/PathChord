# Spec delta

## ADDED Requirements

### Requirement: Stream admission across independent Paths

Egress SHALL gate downstream business bytes on confirmation of the Stream open by Ingress. Bounded retirement accounting SHALL preserve ACK validation without imposing a cumulative flow quota on a healthy Session. Target resets SHALL remain distinguishable from EOF by local clients.

#### Scenario: A server greets the client immediately

- **WHEN** the target sends data before Ingress processes STREAM_OPEN_OK
- **THEN** Egress holds those bytes until Ingress confirms readiness and delivers them once in order

#### Scenario: A long flow outlasts repeated short flows

- **WHEN** many TCP Streams finish while one Stream or UDP Association remains active
- **THEN** the cumulative number of finished Streams alone does not deny new TCP or UDP admission

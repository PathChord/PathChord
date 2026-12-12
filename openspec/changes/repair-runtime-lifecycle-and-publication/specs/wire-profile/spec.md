# Spec delta

## ADDED Requirements

### Requirement: Stream identifiers and bounded control history

The sender SHALL allocate strictly increasing StreamIDs for distinct new TCP opens in Session control order. Retries SHALL preserve their original identities. Each sender SHALL limit outstanding Session controls to 4096. The receiver SHALL discard already applied control sequences before interpreting a repeated STREAM_ACK.

#### Scenario: An open is older than the replay cache

- **WHEN** a peer presents a previously used StreamID after its request and emission records expire
- **THEN** Egress rejects the open without creating a second target connection

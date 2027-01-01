# Segmented Epoch continuation

## ADDED Requirements

### Requirement: Segmented Epoch continuation

A negotiated segmented format SHALL bind an ordered list of bounded segments to one recovery identity, candidate, previous head and decision digest. Every segment SHALL declare its index, length, member count and digest. Existing single-request limits SHALL remain unchanged.

#### Scenario: Oversized continuation

- **WHEN** a complete graph needs more than 1,024 changes or exceeds the request byte limit
- **THEN** a supporting client can stage bounded segments for one continuation without dividing an activation group.

#### Scenario: Unsupported peer

- **WHEN** the receiver lacks segmented recovery support
- **THEN** the client reports incompatibility without sending a partial substitute or downgrading signing.

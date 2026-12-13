# Stream recovery delta

## ADDED Requirements

### Requirement: Stream recovery follows contiguous acknowledgment progress

Each sender SHALL use bounded exponential retry backoff with jitter for retained TCP data. A fixed retry count alone SHALL NOT reset the Stream. While data remains outstanding, 30 seconds without an advance of the contiguous acknowledged prefix SHALL reset only that Stream. A fully covering queued ACK MAY suppress a timer retry but SHALL NOT release credit, extend the deadline or bypass ordered control processing.

#### Scenario: A delayed ACK arrives after several retries

- **WHEN** a Stream has retried a range three times and its contiguous ACK prefix advances before the deadline
- **THEN** the Stream stays open and any remaining data receives a fresh no-progress interval

#### Scenario: A control gap delays a covering ACK

- **WHEN** a valid ACK waits behind an earlier control
- **THEN** the sender retains its bytes and credit until ordered application or Stream termination

#### Scenario: A hole persists while later bytes are acknowledged

- **WHEN** the contiguous ACK prefix remains unchanged for 30 seconds with retained data
- **THEN** the sender resets the stalled Stream and preserves other Streams and Paths

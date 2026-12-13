# Bound Stream recovery by ACK progress

## Why

Downloads over ten Paths repeatedly reset after three retries of a single range even while all Paths remained usable. A short Path RTT can underestimate the time needed to receive an ordered ACK over a different Path.

## What changes

Back off data retries, suppress redundant copies covered by queued ACKs, and expire an outstanding Stream direction after sustained lack of contiguous ACK progress. Preserve ordered control application, wire encoding, Path failure recovery and receive limits.

## Capabilities

### Modified capabilities

- `state-machines` defines the bounded retry and failure policy for outstanding Stream data.

## Impact

Both roles share the TCP Session actor. A stalled Stream can hold its existing bounded reservations longer. No configuration or wire migration is required.

# Design

## Context

A receiver could advance an offset and lose the corresponding local delivery when its ACK could not enter the control window. Source fingerprints outlive subscription deletion. Ranking Paths by lifetime bytes divided by their current score lets a new Path monopolize service. Assigning the full relationship weight to each Path also rewards duplicate carriers.

## Goals / Non-Goals

Keep the shared Session pool, explicit enrollment and independent Path protection. Remove the obsolete PathChord wire version completely. Leave unrelated configuration versions, local APIs and third-party transports unchanged.

## Decisions

- Use the established TLS bootstrap, single-use join tickets and length-delimited version 2 framing throughout. Generate certificates locally. Pins hash the raw ML-DSA-65 public key. Both roles must be upgraded together and test installations must replace legacy credentials and enrollment.
- Keep DATA waiting for ACK space or a local writer within the Session buffer budget. Excess unacknowledged data stays recoverable at the sender. The receiver continues to process receipts. Cumulative applied controls determine retirement. Expose socket abort through the local connection owner.
- Account for service in virtual time at the score used for each dispatch. A new Path starts at current progress. Divide each known relationship's weight among its usable Paths before applying their individual quality and capacity factors. Preserve fractional shares even at the smallest weight.
- Prefer distinct Transit relationships during refill and replication, and drain duplicate carriers first. Record the count of attributed active relationships without inferring physical independence. Keep separate retry deadlines for optional diversity and minimum-Path recovery.
- Measure single, standby and aggregate scheduling in a deterministic link model. Measure worker configurations with independent loopback runtimes and a constant Stream count. Disable Nagle on direct Path sockets and accepted Egress carriers to avoid delaying small controls behind pending TCP acknowledgements.
- Match durable refresh receipts on cache restoration. Use the same preparation budget for static and dynamic adapters and commit static inventory with individual audit records.

## Risks / Trade-offs

Legacy identities and unbound cache files cannot establish trust. Both changes require explicit fresh input. A TLS handshake costs more than a resumed join. Host scheduling and queue limits affect measured aggregation gains, so synthetic results cannot establish deployed capacity.

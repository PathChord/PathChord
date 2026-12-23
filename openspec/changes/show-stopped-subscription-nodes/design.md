# Stopped subscription management

## Context

The daemon owns the control database and private cache receipts. The desktop has a redacted resource view.

## Goals / Non-Goals

Support offline inspection and user-initiated fetches. Keep probes, admission and forwarding in the running service.

## Decisions

Use the existing fetcher, manager and durable receipt transaction in a short-lived process. Serialize access with the running desktop daemon and check the managed directory revision before publication. Project only node identity, provider, protocol and diagnostic code to the WebView.

## Risks / Trade-offs

An expired or rejected snapshot requires refresh. A failed download must leave an earlier valid snapshot readable. Starting a process per inventory request avoids retaining credentials in the WebView.

# Agent management for PathChord desktop

## Why

Agents need to diagnose and manage desktop networking locally and remotely.
A network change can interrupt the very connection needed to undo it.

## What Changes

- Add optional MCP over stdio and authenticated HTTPS Streamable HTTP.
- Expose scoped desktop operations with review, audit and automatic recovery.
- Package the server with desktop settings for grants and connection setup.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `ingress-control-plane` adds MCP authorization, tools and confirmed commits.
- `deployment` adds desktop integration and independent recovery supervision.

## Impact

Desktop packages gain an optional management process and private state.
The GUI, CLI and MCP share control handlers. Existing installations keep
both transports disabled. No change to Path framing or Egress binaries.

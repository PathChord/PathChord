# MCP management design

## Context

Desktop profile handling lives inside Tauri. The local control client already
supports Unix sockets and Windows Named Pipes. A remote agent can break its
own route to that client, and stopping Ingress removes the daemon endpoint.

## Goals / Non-Goals

Provide local and remote desktop administration with the same validation and
ownership constraints as interactive use. Keep authorization administration
local. Exclude general shell access, remote filesystem access and changes to
the Path protocol.

## Decisions

- Extract typed profile and lifecycle handlers into a shared desktop management
  library. Keep Ingress commands in the existing control service. Resolve
  target IDs locally and never accept arbitrary endpoint paths from agents.
- Ship a stdio launcher and a desktop-scoped management host independent
  of the managed daemon. Explicit Quit closes admission, rolls back pending
  transactions and stops owned processes. Only an OS-installed service may
  outlive Quit. Hiding to tray keeps the desktop session active. Authenticate local IPC with OS credentials. Treat a
  local grant as accessible to that OS principal, since a client name supplied
  by a launcher cannot prove application identity.
- Isolate the HTTPS listener from the Web Gateway. Use an OAuth resource
  server with a configured trusted issuer and resource-specific audience.
  Use an established OAuth library and a local grant registry. Store only
  verifiers for opaque automation tokens and display each new secret once.
  Rotate by replacing the credential and invalidating old sessions. Fail
  closed when current grant validity cannot be established.
- Generate tool discovery and dispatch checks from one operation registry.
  Present local approvals through the trusted desktop UI. Reject assisted
  requests when review is unavailable. Permit autonomous operation without
  an open window. Use bounded typed projections for events and diagnostics.
- Journal pending operations in private durable storage outside the profile.
  Record the base generation, desired change, prior service state, owned OS
  settings, absolute deadline and request key before side effects. Use an
  independent watchdog and monotonic timer while running. On restart recover
  immediately if elapsed time is uncertain. Serialize confirmation and expiry
  under one durable state transition. Compare owned values before restoration
  and surface a local recovery alert on conflict.

## Risks / Trade-offs

A stopped daemon cannot answer its usual health check. Verify requested stop
through local supervision and require confirmation over the management host.
Reject irreversible remote operations that could sever access. Keep the
watchdog available during upgrades and drain pending transactions before
removing it. Disabling both transports restores the previous access surface.

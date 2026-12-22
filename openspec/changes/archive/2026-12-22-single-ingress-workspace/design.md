# Single local graph

## Context

Connection cards previously generated a separate sample graph. The desktop and standalone Web Gateway have different ownership and authentication boundaries.

## Goals and non-goals

Keep one durable local graph. Preserve explicit enrollment, private credentials, and independent attachments. Do not migrate old catalogs or change Android.

## Decisions

Use one active directory and bootstrap direct listeners without starting the process. Append reviewed public resources using a shared card decoder and graph validation. Never add routing rules implicitly. Keep whole-document import separate with replacement warning and revision check. Keep existing transactional editors and rollback. Remove MCP catalog operations and scope listener changes separately.

## Risks and migration

Existing selectors may match new resources. Explain this before saving. Old directories are neither imported nor deleted. Reject identity conflicts and concurrent writes.

Use the application client directory by default. An explicit --config-dir or -C selects a private desktop root with its own identity, credentials, state and config/managed.yaml. A second launch cannot redirect an existing instance. The last successful GUI switch persists in the application data directory. Explicit command-line selection overrides it for one launch.

The Configuration page shows counts of persisted resource kinds. The native picker binds the review to a one-use token. Validate the destination before stopping the owned service. Open a separate management host for the new identity. Persist the selection after successful startup and restore the previous process on failure. Keep stopped services stopped and require new TUN capture consent.

# Proposal

## Why

Successful diagnostic queries can hide the failure reason, and status details
can show a dash for an entire object. Operators also need predictable resource
selection and health checks without learning socket paths or parsing terminal text.

## What Changes

- Render actionable status, diagnostics, authorization details, help and errors.
- Unify selectors, role and socket selection, export formats and shell completion
  while preserving documented command spellings and response envelopes.
- Add scriptable health predicates, property reads and bounded waits.
- Expose Sessions, Paths, Streams, listeners and subscriptions through authorized
  local queries with bounded results.
- Add watch, wide and name output, resource discovery, schema explanation and
  validated declarative configuration diff and apply.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `deployment` defines the CLI, role startup options, file ownership and editing.
- `ingress-control-plane` defines the typed runtime queries and their access rules.

## Impact

The change affects pathchordctl, both role daemons, shared configuration and
control code, Ingress observation adapters, packaging, guides and process tests.
Reuse existing observation and configuration schema contracts. Preserve service
manager ownership, explicit enrollment and the peer wire protocol.

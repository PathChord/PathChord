# Cache ownership validation

## Context

Policy validation compares authored names without access to the service layout.
Ingress already resolves cache files below the subscriptions directory.

## Goals and non-goals

Apply the same comparison to CLI candidates and runtime control mutations.
Offline validation covers declarations only. Management overrides remain
the responsibility of the running service.

## Decisions

Share a filesystem-aware key in pathchord-config. Resolve existing directory
aliases and normalize missing suffixes without creating files. Use the
configured data directory relative to the configuration base or the role
storage default. Keep the policy check for simple duplicate names.

## Risks and trade-offs

Filesystem aliases can change after validation. Retain transaction-time owner
checks and legacy conflict handling. Diagnostics identify the subscription
without exposing absolute private cache paths.

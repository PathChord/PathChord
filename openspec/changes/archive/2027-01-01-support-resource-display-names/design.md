# Stable subscription identity

## Context

The URL preservation marker, cache and runtime nodes depend on a stable resource ID.

## Decisions

Use an available valid name as the initial ID and otherwise generate a lowercase ID. Store a differing display name as a desktop annotation, project just that name alongside the redacted draft and restore private fields before applying a rename. Resolve status and nodes using the original namespaced ID.

## Risks

Duplicate names within a namespace can confuse users. Reject duplicates in the focused form. Keep subscription URLs out of validation messages.

The reserved public annotation `pathchord.io/display-name` is shared by desktop and Web rules. Keep other annotations hidden. Resolve aliases by kind, namespace and ID. Egress always requires its authenticated resource ID, with a separate optional local alias. YAML remains the explicit ID editing surface. Rule copies get fresh identities.

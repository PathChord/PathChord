# Proposal

## Why

A rolling build can display the same version as a tagged release. Users also
have to distinguish installation methods from CI job names.

## What Changes

- Resolve one version per build and expose its channel and source revision.
- **BREAKING** Rename portable downloads, Windows installers and workflow
  artifacts. Provide direct downloads grouped by installation method.
- Preserve native package conventions and the rolling nightly link.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `deployment` gains distribution version and download selection rules.

## Impact

Release, nightly and container workflows, packaging recipes, runtime version
displays, bilingual guides and downstream filename matchers change together.
Existing installations and the wire protocol remain compatible.

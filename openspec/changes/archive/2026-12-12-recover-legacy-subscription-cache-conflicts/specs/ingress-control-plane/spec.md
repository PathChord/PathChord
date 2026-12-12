# Cache conflict reporting

## ADDED Requirements

### Requirement: Legacy cache conflict reporting

Ingress SHALL preserve the configured subscription settings and report `cache_metadata.cache_diagnostic` as `cache_path_conflict` in `subscriptions.list` for each persisted conflicting owner.

#### Scenario: The operator resolves a legacy collision

- **WHEN** removal or reconfiguration leaves only one owner of a previously shared cache
- **THEN** the remaining owner resumes normal cache handling subject to receipt verification and no longer reports the conflict

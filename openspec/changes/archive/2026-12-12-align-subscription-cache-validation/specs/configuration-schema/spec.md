# Subscription cache validation

## MODIFIED Requirements

### Requirement: Exclusive subscription cache files

Each Subscription SHALL have exclusive use of its configured cache file.

#### Scenario: Two subscriptions select equivalent cache paths

- **WHEN** a declaration or management edit introduces duplicate cache paths after removing redundant separators and dot components
- **THEN** validation rejects the candidate and preserves the prior configuration

#### Scenario: CLI and Ingress resolve the same cache file

- **WHEN** two declarations select a relative cache path and its absolute equivalent under the effective Ingress `dataDir/subscriptions`, even before the cache exists
- **THEN** CLI validation, configuration edits, Ingress startup and reload reject the conflicting declarations and leave any prior configuration intact

#### Scenario: Refresh discovers a cache alias

- **WHEN** refresh finds that the selected file belongs to another active Subscription
- **THEN** refresh fails without replacing the other Subscription's cache

#### Scenario: A legacy control database contains duplicate cache paths

- **WHEN** stored management subscriptions already share a cache path at startup
- **THEN** Ingress preserves management access and suspends cache reads and writes for all claimants until ownership is unique

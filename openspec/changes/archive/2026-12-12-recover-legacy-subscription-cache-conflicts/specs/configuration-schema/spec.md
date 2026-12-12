# Stored cache ownership

## MODIFIED Requirements

### Requirement: Exclusive subscription cache files

Each Subscription SHALL have exclusive use of its configured cache file.

#### Scenario: Two subscriptions select equivalent cache paths

- **WHEN** a declaration or management edit introduces duplicate cache paths after removing redundant separators and dot components
- **THEN** validation rejects the candidate and preserves the prior configuration

#### Scenario: Refresh discovers a cache alias

- **WHEN** refresh finds that the selected file belongs to another active Subscription
- **THEN** refresh fails without replacing the other Subscription's cache

#### Scenario: A legacy control database contains duplicate cache paths

- **WHEN** stored management subscriptions already share a cache path at startup
- **THEN** Ingress preserves management access and suspends cache reads and writes for all claimants until ownership is unique

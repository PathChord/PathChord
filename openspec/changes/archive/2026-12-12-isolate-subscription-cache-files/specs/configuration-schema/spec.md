## ADDED Requirements

### Requirement: Exclusive subscription cache files

Each Subscription SHALL have exclusive use of its configured cache file.

#### Scenario: Two subscriptions select equivalent cache paths

- **WHEN** the effective declarations and management overrides contain duplicate cache paths after removing redundant separators and dot components
- **THEN** validation rejects the candidate and preserves the prior configuration

#### Scenario: Refresh discovers a cache alias

- **WHEN** refresh finds that the selected file belongs to another active Subscription
- **THEN** refresh fails without replacing the other Subscription's cache

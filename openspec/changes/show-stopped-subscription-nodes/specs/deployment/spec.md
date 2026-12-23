# Desktop subscriptions

## ADDED Requirements

### Requirement: Stopped desktop subscription management

The desktop SHALL allow refreshing a saved, enabled remote subscription with a private cache while stopped and fetch after a user adds one in the subscription form. Both Subscriptions and Nodes SHALL show verified, unexpired cached nodes without opening listeners, enabling capture or claiming live health. Only the active local directory may be used.

#### Scenario: Reopen without service

- **WHEN** the user reopens a directory containing a valid committed snapshot
- **THEN** nodes appear under the matching subscription with unknown health without network access or disclosure of credentials

#### Scenario: Failed refresh

- **WHEN** a stopped refresh fails or the source changes during the fetch
- **THEN** the client reports failure and does not replace the committed snapshot with the failed or stale result

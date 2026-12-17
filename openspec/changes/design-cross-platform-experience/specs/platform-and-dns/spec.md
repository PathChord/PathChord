# System proxy scope

## ADDED Requirements

### Requirement: Verified proxy effect for an interactive user

Windows desktop activation SHALL require a verified matching interactive owner and eligible listener. Clients SHALL report verified scope separately from listener readiness and preserve journal recovery under the original owner. Platforms without activation support SHALL offer a copyable listener address when available and omit or disable activation.

#### Scenario: Service account mismatch

- **WHEN** the connected Windows service runs under a different account from the desktop user
- **THEN** desktop activation is unavailable, the reason is shown and no proxy settings are changed by the attempted desktop action

#### Scenario: Restoration failure

- **WHEN** operating system settings cannot be restored
- **THEN** the client shows persistent recovery status and blocks another activation until recovery succeeds

#### Scenario: Unsupported operating system

- **WHEN** Linux, macOS or FreeBSD exposes only manual listener configuration
- **THEN** the client identifies manual configuration without presenting a functioning system proxy switch

### Requirement: Owner evidence and recovery

System proxy reads SHALL distinguish `owner_scope`, `activation_available` and `effect_verified`. The active Windows account and pipe session SHALL be verified locally. The API SHALL omit the SID, account name and process identifier. Recovery SHALL require an exact match to the account recorded before the first mutation.

#### Scenario: Legacy restoration journal

- **WHEN** a Windows restoration journal lacks an owner binding
- **THEN** recovery preserves the journal, reports failure and prevents a new activation without writing the current account's settings

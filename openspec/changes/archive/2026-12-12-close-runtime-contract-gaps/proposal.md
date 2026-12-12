# Close remaining runtime contract gaps

## Why

The audit found that independent Path reports could disagree on global
admission, and that management limits could disrupt unrelated traffic.

## What changes

- Apply the Session, listener, routing and observation contracts at runtime.
- **BREAKING** Require resource-based startup and migrate daemon callers.

## Capabilities

### Modified capabilities

- `configuration-schema` defines observation expiry, rotation proof and direct rule validation.
- `deployment` moves service settings to the selected resource.

## Impact

Operators using legacy flags must migrate to role configuration before upgrade.

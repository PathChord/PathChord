# Spec delta

## ADDED Requirements

### Requirement: Independent subscription publication

Ingress SHALL fence deleted or disabled sources immediately, revalidate re-enabled sources, and retain pending publication across unrelated edits. Each ready source SHALL publish independently of other fetches. Removed static nodes SHALL leave the live inventory and release capacity.

#### Scenario: A subscription changes during asynchronous work

- **WHEN** the source is deleted while its cache is loading
- **THEN** the stale result is discarded and the daemon continues serving other traffic

#### Scenario: An edit overlaps publication

- **WHEN** a node edit changes the control generation while an enabled subscription is prepared
- **THEN** the worker revalidates and publishes the current source without requiring a manual refresh

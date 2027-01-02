# Resumable device recovery review

## ADDED Requirements

### Requirement: Resumable device recovery review

Local recovery SHALL present the selected source, prior and proposed heads, verification gaps, denials, differences and delivery holds. Each device SHALL bind confirmation to the exact reviewed plan and local generations. A deferred or invalidated decision SHALL leave affected synchronization paused.

#### Scenario: Interrupted review

- **WHEN** a desktop user defers recovery and restarts
- **THEN** the client exposes the pending review and preserves valid local operation and delivery holds.

#### Scenario: Independent Android recovery review

- **WHEN** another device has accepted an Epoch transition
- **THEN** Android requires its own verification and explicit decision without a desktop dependency.

#### Scenario: Changed evidence

- **WHEN** the Epoch, covered heads or local exclusions change after preview
- **THEN** execution rejects the stale decision and requests a fresh preview.

#### Scenario: Replacement Namespace

- **WHEN** the original Genesis cannot be recovered
- **THEN** the client separates fresh enrollment from salvage and inherits no authority or pending uploads.

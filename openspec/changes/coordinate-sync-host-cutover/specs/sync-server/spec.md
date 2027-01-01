# Conditional host handoff

## ADDED Requirements

### Requirement: Conditional host handoff

A full-scope Namespace Admin SHALL be able to seal the old writer against a reviewed inventory and conditionally activate a staged destination. A durable handoff identity SHALL bind the Namespace, Epoch, source and target origins, final head and complete archive digest. Handoff SHALL preserve inspection, evidence and receipt lookup.

#### Scenario: Old writer restarts

- **WHEN** a sealed writer restarts before activation
- **THEN** it rejects new mutations and still supplies authorized comparison evidence.

#### Scenario: Inventory changes before sealing

- **WHEN** a pending proposal changes without advancing the formal head
- **THEN** the stale seal fails and the destination remains inactive.

#### Scenario: Lost activation response

- **WHEN** an authorized operator retries the same committed handoff
- **THEN** the destination returns its durable outcome without allocating a Revision or reopening the source.

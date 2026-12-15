# Android routing facts delta

## ADDED Requirements

### Requirement: Android flow ownership and DNS evidence

For device routing Android SHALL look up TCP and UDP ownership using the original socket tuple on supported systems. Unavailable identity SHALL NOT match an application predicate. Captured DNS SHALL retain separate DNS policy handling. Name hints SHALL be bounded by the active runtime, capacity and record lifetimes.

#### Scenario: Shared or unknown owner

- **WHEN** ownership cannot be resolved or the identified UID exposes packages outside the rule
- **THEN** the application predicate does not match

#### Scenario: DNS evidence is ambiguous or absent

- **WHEN** no unique live hostname can be attributed to the target IP
- **THEN** domain predicates do not match and no name is fabricated

# Spec delta

## ADDED Requirements

### Requirement: Retained package state paths

Packaged Ingress upgrades SHALL retain the package state and credential paths when previous resource files omit their startup fields. Explicit resource fields SHALL take precedence.

#### Scenario: An operator retains a customized package configuration

- **WHEN** a package upgrade removes legacy daemon directory arguments and the retained resources omit those paths
- **THEN** the daemon and local path inspection resolve the existing package directories

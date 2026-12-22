# Reviewed Web Egress additions

## ADDED Requirements

### Requirement: Reviewed Web Egress additions

GET /api/v1/egresses returns the public device request, saved servers and revision. POST /api/v1/egresses accepts the original connection card string, revision and explicit verification. Standalone Ingress SHALL gate Egress additions on bearer authentication and explicit resource permission, check the source revision and validate the resulting graph without exposing private provider data.

#### Scenario: Reviewed Web Egress additions review

- **WHEN** an operator adds an independently verified Egress
- **THEN** existing rules and identity remain unchanged and activation requires applying the configuration

### Requirement: Single desktop management target

Desktop MCP SHALL omit profile creation, cloning, listing, deletion and selection. Listener edits SHALL require listeners:write in addition to transaction permissions.

#### Scenario: Discover desktop tools

- **WHEN** a fully authorized actor requests tool discovery
- **THEN** all configuration operations target the same local graph and no profile management tools are returned

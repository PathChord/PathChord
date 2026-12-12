# Spec delta

## ADDED Requirements

### Requirement: Active Transit diversity

Ingress SHALL expose active_transit_count as the distinct Transit Proxy count for non-draining active or degraded Paths, or null during incomplete attribution. It SHALL keep the Path-count admission minimum independent of this observation.

#### Scenario: Several Paths share one Transit

- **WHEN** two active Paths use the same Transit Proxy
- **THEN** the Session reports one active Transit without implying physical independence

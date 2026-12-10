# Transit Proxy compatibility

## ADDED Requirements

### Requirement: Native proxy compatibility baseline

The native Transit adapters SHALL use sing-box as their sole external proxy
compatibility baseline. Authored Meek transports SHALL fail validation and
imported Meek nodes SHALL remain unavailable without exposing their URL.

#### Scenario: A subscription requests Meek

- **WHEN** a VLESS or VMess subscription entry selects Meek
- **THEN** the entry reports an unsupported transport and cannot be selected

# Device routing delta

## ADDED Requirements

### Requirement: Ordered device-local flow overrides

Android Ingress SHALL store overrides per profile outside portable YAML. It SHALL evaluate enabled rules in list order before normal flow routing, combining distinct conditions by AND and alternatives within a condition by OR. Actions SHALL support Direct, Reject, one Egress, one ordinary proxy and a group of ordinary proxies. An Egress action MUST preserve its existing automatic Path pool. An unavailable matched exit MUST NOT cause direct or unrelated fallback.

#### Scenario: A selected exit is not usable

- **WHEN** a rule matches but no selected candidate is eligible for this protocol
- **THEN** the flow fails without trying a later rule

#### Scenario: No override matches

- **WHEN** no enabled rule matches a new flow
- **THEN** existing Egress, Proxy and fallback evaluation applies unchanged

#### Scenario: Target facts

- **WHEN** a rule specifies IP addresses or CIDR, exact names or domain suffixes, protocol, port or imported geographic sets
- **THEN** its conditions use the original destination and available name evidence without changing the dial target

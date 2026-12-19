# Managed Linux listener configuration

## ADDED Requirements

### Requirement: Managed kernel routing opt-in

Listener `spec.kernelRouting` SHALL be a boolean defaulting to false, accepted only for Linux `type: tproxy` with backend `tproxy` or `ebpf`. True MUST require a nonempty `interface`, nonempty `allowedSources` CIDRs and a nonzero interception mark. Validation MUST reject overlapping managed capture scopes on the same interface, family, source range and protocol.

#### Scenario: Existing deployment

- **WHEN** a listener omits the field or sets it to false on Linux TPROXY
- **THEN** packet filters remain administrator-managed and existing backend behavior is preserved.

#### Scenario: Unbounded capture

- **WHEN** managed routing lacks a source bound or interface
- **THEN** validation rejects the listener before host mutation.

### Requirement: Destination network matching

Rule matches SHALL accept `targetNetworks` as a list of up to 10000 IPv4 or IPv6 CIDRs. An empty or omitted list imposes no constraint. Populated lists MUST match any listed prefix against a literal destination IP and combine with other fields by conjunction. Hostnames MUST NOT trigger DNS resolution for this predicate.

#### Scenario: Literal address inside the network

- **WHEN** a TCP rule specifies `targetNetworks: [192.0.2.0/24]` and port 443
- **THEN** it matches 192.0.2.1 on port 443 and excludes that address on port 80 and unresolved hostnames.

### Requirement: Host prefixes for single addresses

Ingress SHALL interpret a bare IPv4 or IPv6 literal in `allowedSources`, `sourceNetworks`, `targetNetworks` or `targetHosts` as a /32 or /128 network respectively. Within `targetHosts`, domain names and IP prefixes MUST remain alternatives. Invalid explicit prefixes MUST fail validation. Socket endpoints and TUN interface prefixes retain their existing formats.

#### Scenario: Mixed host alternatives

- **WHEN** a rule lists a domain and a bare IPv6 address in `targetHosts`
- **THEN** either matches independently and a neighboring IPv6 address does not.

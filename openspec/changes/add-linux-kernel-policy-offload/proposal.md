# Linux kernel policy offload

## Why

Linux gateway operators duplicate Direct rules in host filters to avoid sending forwarded traffic through Ingress. A stale address set can bypass an earlier proxy rule after a policy update.

## What Changes

- Add shared `targetNetworks` CIDR matching to rule configuration and userspace evaluation.
- Opt Linux TPROXY listeners into managed nftables delivery with either existing backend.
- Compile provable Direct decisions from ordered policy into nftables sets or the bundled TC program and maps. Keep uncertain decisions in Ingress.
- Coordinate updates, ownership recovery and counters without requiring custom scripts or BPF objects.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `configuration-schema` defines listener opt-in and validation.
- `platform-and-dns` defines packet handling and policy equivalence.
- `deployment` defines managed object lifecycle and prerequisites.

## Impact

Changes affect Ingress configuration, policy compilation, Linux runtime, packaging and gateway tests. Existing administrator-managed installations retain their defaults. Host forwarding, NAT and firewall administration remain operator responsibilities. Egress and wire formats are unchanged.

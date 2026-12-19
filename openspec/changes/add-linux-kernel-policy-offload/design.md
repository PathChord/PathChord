# Linux gateway policy offload design

## Context

The existing TC program marks transport packets before netfilter. Simply returning TC_ACT_OK for Direct cannot distinguish a proven bypass from parsing failure. Ordinary TPROXY currently relies on separately maintained host filters.

## Goals / Non-Goals

Provide one opt-in switch and one policy source for both backends. Limit acceleration to forwarded Direct traffic. Keep rejection, DNS inference, proxy selection and Session processing in userspace. Leave forwarding, reverse routes, NAT and general firewall policy with the host.

## Decisions

- Use `spec.kernelRouting: true` with the existing singular interface field. A separate filter-management toggle would allow incomplete delivery combinations.
- Compile the validated policy snapshot in order. Intersect packet predicates with the remaining candidate space. Subtract earlier matches and route ambiguous regions to userspace. Treat unsupported conditions as potentially matching wherever their known predicates permit. Disable bypass for required userspace side effects or protected-target checks that cannot be reproduced. Bound expansion and send excess regions to Ingress.
- Generate interval sets and ordered nft rules for ordinary TPROXY. For eBPF use a bundled TC source LPM trie and transport mask. Carry a candidate hint in a transient packet mark cleared before routing. Keep ordered destination checks in nftables for both modes so a stale TC hint cannot authorize Direct. Treat missing hints as interception candidates. Recheck scope after defragmentation and destination translation, invalidating hints on tuple changes. Never pre-mark all TCP/UDP in managed mode.
- Use nftables prerouting as the final decision point. Pin delivery in reserved conntrack state for both paths, aligning UDP expiry with association lifetime. Require tracking support and reject conflicting mark allocations. Honor existing decisions before new policy. Stage immutable policy and GeoIP data together. Stage a dormant nftables table and switch hooks atomically. While the control transaction commits, pin new flows to interception. A failed final activation leaves this conservative table active. TC scope stays fixed until listener restart. Keep prior snapshots until readers drain.
- Preflight tools, privileges, mark reservations and ownership. Journal dedicated objects and fingerprints before installation. Prepare sockets and routes before enabling capture. Disable capture before teardown. Recover matching objects in reverse order and surface drift. Package nft support for both modes and TC tools for eBPF.

## Risks / Trade-offs

Conservative compilation reduces coverage for domain-heavy policies. Compare counters with packet traces and userspace decisions. Kernel forwarding preserves LAN source addressing until host NAT, so migration requires checking return routes. A crashed daemon can leave capture active until recovery. Document console rollback and avoid deleting unrelated host state.

## Migration plan

Keep existing defaults. Validate on an isolated LAN, retire overlapping external delivery rules before enabling managed capture, and restore those rules after disabling the feature for rollback.

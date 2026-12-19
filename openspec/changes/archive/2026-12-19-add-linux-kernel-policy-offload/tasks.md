# Linux gateway implementation tasks

## 1. Managed delivery

- [x] 1.1 Add listener parsing and normalization. Test omitted, disabled, unsupported, unbounded and overlapping configurations.
- [x] 1.2 Implement preflight and journaled nftables delivery. Inject conflicts and failures at each installation step and verify restart and shutdown preserve foreign objects.
- [x] 1.3 Package runtime tools and verify ordinary TPROXY starts without BPF dependencies and missing prerequisites yield typed diagnostics.

## 2. Direct policy compilation

- [x] 2.0 Add targetNetworks to shared policy and verify IPv4, IPv6, hostname and port semantics.
- [x] 2.0a Normalize bare addresses to host prefixes and test mixed host alternatives and malformed prefixes.
- [x] 2.1 Compile ordered packet predicates and GeoIP snapshots. Differentially test every emitted bypass against userspace evaluation including earlier domain rules and bounded expansion.
- [x] 2.2 Implement nftables sets, flow pinning and generation publication. Test reload failure, live TCP, UDP expiry and geodata replacement.
- [x] 2.3 Implement bundled TC maps and transient marks. Verify stale hints, fragments, DNAT and foreign marks cannot cause unintended bypass.
- [x] 2.4 Expose per-listener counters and compare both backends with IPv4 and IPv6 packet traces covering Direct, interception, local destinations and protected endpoints.

## 3. Validation and documentation

- [x] 3.1 Run workspace format, lint, binary build and all-target tests. Record isolated QEMU gateway tests separately, including mixed listener coexistence and crash recovery.
- [x] 3.2 In an isolated QEMU Linux guest compare throughput, guest CPU and listener hits for userspace Direct and both managed backends with identical traffic. Report the virtualization mode and measurement limits.
- [x] 3.3 Update paired guides, examples and design, reconcile detailed contracts and Chinese counterparts at sync, and record evidence in implementation status. Verify links, anchors, bilingual identities, Markdown, examples, strict OpenSpec validation and whitespace.

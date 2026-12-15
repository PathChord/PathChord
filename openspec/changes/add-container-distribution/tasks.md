# Docker distribution implementation tasks

## 1. Egress image and persistent enrollment

- [x] 1.1 Build the Alpine Egress target from a verified musl archive. Compare daemon and CLI hashes with the archive, reject a mismatched checksum and inspect layers for secrets and opposite-role binaries.
- [x] 1.2 Supply a validated Compose profile with TCP publication, read-only configuration, private persistent state and runtime tmpfs. Inspect the running UID, dropped capabilities, device access and socket permissions.
- [x] 1.3 Exercise one-shot identity provisioning, local CLI management and an idle health probe. Verify missing, malformed and unreadable configured keys fail safely without replacement or disclosure.
- [x] 1.4 Connect a native Ingress fixture through the published TCP port. Verify rejection before enrollment, TCP and UDP forwarding after enrollment and denial of a new Session after revocation.
- [x] 1.5 Recreate Egress with retained storage and verify stable fingerprint, retained grants and revocations, fresh control socket and clean termination.

## 2. Explicit Ingress proxies and Linux host UDP

- [x] 2.1 Reuse the phase 1 packaging and isolation checks for Ingress. Validate the Compose resource graph, private credentials, CA trust and local management with both roles running independently.
- [x] 2.2 Test HTTP forwarding, CONNECT, SOCKS5 TCP and mixed listeners from permitted clients. Check host loopback publication and reject an unauthorized client on the same bridge.
- [x] 2.3 Import a controlled HTTPS subscription, refresh it and recreate Ingress. Verify identity, credentials and cached nodes survive without exposing provider secrets.
- [x] 2.4 Enroll the containerized Ingress against two isolated Egress instances. Verify DNS policy, selection of each Egress and continued forwarding after losing one of two Paths to the same Egress.
- [x] 2.5 Run the host profile on Linux. Verify SOCKS5 UDP ASSOCIATE replies advertise reachable dynamic endpoints, datagrams round-trip and relays close with their control connections. Document the bridge limitation.

## 3. Opt-in transparent capture on Linux

- [x] 3.1 Extend the phase 2 image and Compose profiles with required networking tools and per-mode permissions. Verify missing devices or capabilities fail explicitly and ordinary profiles still run unprivileged.
- [x] 3.2 Run an application sharing the TUN namespace and a separate control container. Verify TCP, UDP and DNS capture for the selected application and unchanged host and control routes.
- [x] 3.3 Exercise TPROXY and REDIRECT separately on a disposable Linux gateway. Trace supported traffic through administrator-supplied rules and verify protected upstream connections bypass capture without recursion.
- [x] 3.4 Test setup failure, stop, forced termination and recreation. Compare routing and filter snapshots, preserve administrator modifications, verify journal recovery and record direct traffic and application recovery during outages.

## 4. Multi-platform release and operator documentation

- [ ] 4.1 Integrate both role targets with the release archives for linux/amd64 and linux/arm64. Check platform selection, runtime dependencies and CLI probes on each, recording native and emulated results separately.
- [ ] 4.2 Add restricted GHCR publication jobs. Exercise exact version, minor, latest and edge selection with stable, prerelease, maintenance, failed and retried builds. Verify existing version digests cannot be overwritten.
- [ ] 4.3 Pull staged manifests from GHCR on both architectures, verify digests and repeat enrolled forwarding checks. Confirm incomplete platform sets block promotion and rehearse interrupted alias recovery.
- [ ] 4.4 Rehearse migration from native packages, container upgrade and rollback with consistent backups. Verify retained identities, authorization, subscription state and fresh Session establishment.
- [ ] 4.5 Publish paired English and Simplified Chinese guides covering initialization, profiles, privileges, UDP limitations, failure boundaries and rollback. Validate Compose examples and follow the documented commands on a clean host.
- [ ] 4.6 Record local, native Linux and registry evidence separately in the implementation snapshot. Merge the deployment delta with its Chinese counterpart, reconcile affected design pairs and check links, anchors, bilingual structure, Markdown, documentation contracts and examples, strict OpenSpec validation and whitespace before archival.

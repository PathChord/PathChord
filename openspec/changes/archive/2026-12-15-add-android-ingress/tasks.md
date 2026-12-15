# Android Ingress implementation tasks

Complete each phase before relying on its results in the next. Record build, emulator, physical device, live provider and deployed peer evidence separately in openspec/implementation-status.md. Keep missing evidence explicit.

## 1. Prove the Android data plane

- [x] 1.1 Add a Gradle debug host, cargo-ndk bridge and reproducible toolchain pins. Load the library and round-trip a typed call on API 28 x86_64 and arm64-v8a targets without relaxing shared Rust safety lints.
- [x] 1.2 Extract cancellable Ingress service orchestration with injected paths and factories. Run daemon process tests and independent role builds to verify unchanged CLI, reload and shutdown behavior.
- [x] 1.3 Implement foreground VPN consent, notification and stop handling. Instrument denial, repeated start, activity recreation and revocation races and assert one active owner at most.
- [x] 1.4 Implement Android TUN preflight and descriptor transfer. Test invalid listener sets, dual-stack plan validation, failed handoff and blocked reads with descriptor counts returning to baseline.
- [x] 1.5 Connect the bounded TUN reactor and DNS policy. Exercise IPv4 and IPv6 TCP half-close, UDP boundaries, DNS blocking and queue limits with packet fixtures.
- [x] 1.6 Add protected socket preparation to every outbound backend. Inject failures for direct, Path, Transit, DNS, subscription and probe attempts including retries and verify zero unprotected traffic.
- [x] 1.7 Build both ABIs in CI and run emulator VPN smoke tests. Inspect APK contents for ABI coverage, absence of Egress runtime and absence of private fixtures.
- [x] 1.8 On a non-root arm64 phone, verify TCP, UDP and DNS with a controlled enrolled Egress and direct routes. Capture redacted forwarding and no-recapture evidence across stop and restart.
- [x] 1.9 Document service ownership and native build prerequisites in paired design and guide documents. Verify both language links and record the device model, API, ABI and test limits before phase 2.

## 2. Deliver the default-network client

- [x] 2.1 Stage private YAML imports and device-local settings. Test graph conflicts, path escapes, unsupported settings, failed re-establishment and restoration of the last selected profile.
- [x] 2.2 Implement Keystore-backed private storage and public fingerprint display. Verify backup exclusions, key loss, wrong peer rejection and explicit enrollment without trust on first use.
- [x] 2.3 Bind the typed management service to Compose. Test unauthorized operations, stale generations, duplicate mutations, bounded observation delivery and secret redaction without a listening management port.
- [x] 2.4 Add start, stop, profile selection, live status, counters and connection views. Exercise rotation, UI detachment, process death and relaunch without stale active indicators.
- [x] 2.5 Add subscription refresh, eligibility diagnostics, selection and latency probes. Test a fixture provider with credential-origin changes, fetch budgets, unsupported nodes and operation without Egress.
- [x] 2.6 Validate refresh against a live authorized provider separately and record sanitized eligibility and failure results.
- [x] 2.7 Implement all-app, allowlist and denylist capture. Test two applications on device, package removal, invalid lists and list changes requiring VPN replacement.
- [x] 2.8 Follow default-network callbacks. Simulate stale callbacks and verify Wi-Fi to cellular and reverse transitions on device, including offline recovery and fresh Session identity after closure.
- [x] 2.9 Verify a deployed unchanged Egress with explicit enrollment, independent Path TLS, Transit forwarding and negative identity checks. Record deployed evidence separately from controlled fixtures.
- [x] 2.10 Publish paired client setup and troubleshooting guides. Reproduce import, enrollment, VPN activation and stop from a clean install and verify upgrade preservation of the private profile.

## 3. Add optional multi-network operation and tune power

- [x] 3.1 Review the feasibility results from `add-session-suspension` before enabling hot standby or aggregation. Record a compatibility matrix covering neither extension, each alone and both. Demonstrate immediate retirement without suspension and preserve fresh SessionID tests after actual closure.
- [x] 3.2 Keep VPN, TUN and flow ownership across physical network changes. Bind protected sockets and DNS independently of Transit selection. Inject stale handles, loss during binding and rejected networks. Verify no recapture or unprotected fallback.
- [x] 3.3 Implement system default and cold standby with Wi-Fi preference and bounded failback. Verify no proactive cellular requests, DNS, probes or payload while preferred Wi-Fi is eligible in cold mode. Check fallback with and without an overlapping ready Path.
- [x] 3.4 Publish the versioned `path-usage/1` registry and verify bit 3 and frame codes 17 and 18 against assigned and retired values. Implement restricted joins and promotion on both roles. Add wire vectors for legacy, malformed, duplicated, reordered and lost messages. Verify that no business bytes reach a reserve before promotion, including during a download.
- [x] 3.5 Add hot standby and aggregation scheduling. Check one reserve per Session by default, Path ceilings, independent TLS, promotion on primary loss, failback, copy restrictions in both directions and explicit degradation on unsupported devices or peers.
- [x] 3.6 Expose all four modes, explicit opt-in, roaming denial, cellular copy suppression and a shared metered limit in Compose. Test defaults and upgrades, restart persistence, simultaneous budget reservations, reset, consent withdrawal and immediate Path retirement.
- [x] 3.7 Instrument physical-network bytes in both directions across transport and background work. Compare with packet traces, including idle maintenance, control, failed attempts, ordinary retries and copies. Verify the UI separates payload from transport and explains in-flight overrun and unavailable attribution.
- [x] 3.8 Verify with a dual-network device and deployed Egress. Record network bindings, SessionID and Stream continuity on single-Path loss, full outage with and without suspension, stale promotion after policy withdrawal and clean rollback to system default. Check Direct and ordinary Proxy failures separately.
- [x] 3.9 Run matched idle and loaded comparisons across all four modes. Record per-network bytes, wakeups, energy, recovery time and flow failures before and after tuning probes, refresh, keepalives, idle Paths and statistics. Verify protocol timers and provider budgets.
  [Pixel 7 measurements](research/pixel-7.md) cover the client heartbeat comparison and physical recovery.
  The [supplementary runs](research/background-work.md) cover scheduled probes, refresh and per-tab reads. Wakeup indicators are device-wide.
- [x] 3.10 Update paired design and usage guides with mode behavior, data charges, billing limits and device constraints. Sync the seven affected capabilities and reconcile the platform matrix, readiness counts, wire registries, both PATH_HELLO metadata descriptions and any merged suspension rules. Check reciprocal links, anchors, scenario parity and archive-relative links.
- [x] 3.11 Run Rust quality gates, Android CI, Markdown lint, both documentation checks, heading review, strict OpenSpec validation and whitespace checks. Record local, physical-device and deployed evidence separately before archive.
  The [automated checks](../../../implementation-status.md#android-automated-verification) passed for `b777131`.
  The [physical runs](research/pixel-7.md) record the deployed JP and controlled legacy outcomes separately. The [follow-up comparison](research/background-work.md) records the remaining 3.9 checks.

# Android Ingress implementation tasks

Complete each phase before relying on its results in the next. Record build, emulator, physical device, live provider and deployed peer evidence separately in openspec/implementation-status.md. Keep missing evidence explicit.

## 1. Prove the Android data plane

- [ ] 1.1 Add a Gradle debug host, cargo-ndk bridge and reproducible toolchain pins. Load the library and round-trip a typed call on API 28 x86_64 and arm64-v8a targets without relaxing shared Rust safety lints.
- [x] 1.2 Extract cancellable Ingress service orchestration with injected paths and factories. Run daemon process tests and independent role builds to verify unchanged CLI, reload and shutdown behavior.
- [x] 1.3 Implement foreground VPN consent, notification and stop handling. Instrument denial, repeated start, activity recreation and revocation races and assert one active owner at most.
- [x] 1.4 Implement Android TUN preflight and descriptor transfer. Test invalid listener sets, dual-stack plan validation, failed handoff and blocked reads with descriptor counts returning to baseline.
- [x] 1.5 Connect the bounded TUN reactor and DNS policy. Exercise IPv4 and IPv6 TCP half-close, UDP boundaries, DNS blocking and queue limits with packet fixtures.
- [x] 1.6 Add protected socket preparation to every outbound backend. Inject failures for direct, Path, Transit, DNS, subscription and probe attempts including retries and verify zero unprotected traffic.
- [ ] 1.7 Build both ABIs in CI and run emulator VPN smoke tests. Inspect APK contents for ABI coverage, absence of Egress runtime and absence of private fixtures.
- [ ] 1.8 On a non-root arm64 phone, verify TCP, UDP and DNS with a controlled enrolled Egress and direct routes. Capture redacted forwarding and no-recapture evidence across stop and restart.
- [x] 1.9 Document service ownership and native build prerequisites in paired design and guide documents. Verify both language links and record the device model, API, ABI and test limits before phase 2.

## 2. Deliver the default-network client

- [x] 2.1 Stage private YAML imports and device-local settings. Test graph conflicts, path escapes, unsupported settings, failed re-establishment and restoration of the last selected profile.
- [x] 2.2 Implement Keystore-backed private storage and public fingerprint display. Verify backup exclusions, key loss, wrong peer rejection and explicit enrollment without trust on first use.
- [x] 2.3 Bind the typed management service to Compose. Test unauthorized operations, stale generations, duplicate mutations, bounded observation delivery and secret redaction without a listening management port.
- [x] 2.4 Add start, stop, profile selection, live status, counters and connection views. Exercise rotation, UI detachment, process death and relaunch without stale active indicators.
- [x] 2.5 Add subscription refresh, eligibility diagnostics, selection and latency probes. Test a fixture provider with credential-origin changes, fetch budgets, unsupported nodes and operation without Egress.
- [x] 2.6 Validate refresh against a live authorized provider separately and record sanitized eligibility and failure results.
- [x] 2.7 Implement all-app, allowlist and denylist capture. Test two applications on device, package removal, invalid lists and list changes requiring VPN replacement.
- [ ] 2.8 Follow default-network callbacks. Simulate stale callbacks and verify Wi-Fi to cellular and reverse transitions on device, including offline recovery and fresh Session identity after closure.
- [x] 2.9 Verify a deployed unchanged Egress with explicit enrollment, independent Path TLS, Transit forwarding and negative identity checks. Record deployed evidence separately from controlled fixtures.
- [x] 2.10 Publish paired client setup and troubleshooting guides. Reproduce import, enrollment, VPN activation and stop from a clean install and verify upgrade preservation of the private profile.

## 3. Add optional multi-network operation and tune power

- [ ] 3.1 Track non-VPN network availability, metering and generation. Test disappearance during binding, stale handles, standby activation and denied cellular use with a fake network provider.
- [ ] 3.2 Integrate network selection independently of Transit selection. Test per-socket binding, network-specific DNS, Path ceilings and isolation of TLS state across simultaneous Paths.
- [ ] 3.3 Add default, standby and concurrent mode controls and metered restrictions. Verify opt-in persistence, immediate retirement of prohibited Paths and rollback to default mode.
- [ ] 3.4 On a dual-network device with a deployed Egress, prove distinct network bindings, surviving Session and Stream continuity during single-Path loss, fresh Session after closure and visible degradation when concurrency is unavailable.
- [ ] 3.5 Compare matched idle and active runs across modes. Record per-network bytes, wakeups, energy, recovery latency and flow failures before and after tuning probes, refresh, idle Paths and statistics. Recheck protocol timers and provider budgets.
- [ ] 3.6 Update paired design and operation guides with mode behavior, cost and device limits. Reconcile the deployment profile, configuration selection, platform matrix and local management details when syncing all four English deltas and paired Chinese contracts. Restore main-spec relative links and verify scenario parity.
- [ ] 3.7 Run repository Rust quality gates, Android CI, markdownlint-cli2, both documentation check scripts, heading and link checks, strict OpenSpec validation and git diff whitespace checks. Record results and remaining device limitations before archive.

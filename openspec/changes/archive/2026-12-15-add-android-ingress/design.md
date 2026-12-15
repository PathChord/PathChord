# Android Ingress design

## Context

The Ingress platform runtime already injects a TunPacketDeviceFactory and drives a bounded smoltcp reactor through PacketDevice. The daemon library currently resolves RoleLayout, assembles factories, binds management transports and waits for process signals. Android supplies a VPN descriptor and service callbacks instead. The deployment contract assumes standalone executables and the listener matrix covers Linux, Windows and FreeBSD. Android needs an explicit hosting profile.

## Goals / Non-Goals

Support non-root Android 9+ on arm64-v8a and x86_64 with the same routing, subscription and trust semantics as standalone Ingress. Keep desktop startup and independent builds intact. Exclude an Android Egress, root interception, a second TCP stack, arbitrary IP tunneling and changes to final-Path retention. Package-name routing inside policy and a full visual rule editor are follow-ups beyond VPN inclusion lists and YAML import.

## Decisions

### Service ownership and language boundary

Extract pathchord-ingress-service from pathchord-ingressd with injected storage, platform factories, control adapters and explicit cancellation. Keep CLI selection, process logging and signals in the daemon. Build pathchord-android as a cargo-ndk cdylib. Use type-checked jni native_method bindings for this narrow lifecycle interface. They support the borrowed descriptor and synchronous VpnService.protect callback without a second generated binding layer. Revisit UniFFI for richer typed management operations. Keep the shared Rust crates under the workspace unsafe-code prohibition. Confine unsafe operations to descriptor duplication and Tokio registration in the bridge. Kotlin closes its original on return and Rust closes its independent close-on-exec duplicate through ownership.

The Kotlin foreground VpnService owns one service generation independently of Compose activity recreation. Serialize start, stop, revoke and reconfigure. After consent and preflight, establish the VPN, transfer one owned descriptor to a nonblocking AndroidPacketDevice and start the reactor. Close the descriptor on every failed transfer, cancel blocked I/O on stop, join tasks and invalidate stale callbacks before restart. Only lifecycle, control, network setup and bounded observations cross the bridge. A subprocess plus tun2socks would duplicate flow translation and complicate shutdown.

The [sing-box Android VPN service](https://github.com/SagerNet/sing-box-for-android/blob/8a3823d24d83290c7720899f26d1451c209107d1/app/src/main/java/io/nekohasekai/sfa/bg/VPNService.kt) retains the parcel descriptor in its service. [FlClash](https://github.com/chen08209/FlClash/blob/3a209900f81149df978c3daa5052bc05b38975d1/android/service/src/main/java/com/follow/clash/service/VpnService.kt) detaches it and handles failed native startup explicitly. PathChord duplicates during the call so each side has an unambiguous close operation even when native startup fails.

### Packet admission and outbound networking

Map one TUN listener to the system interface. Treat its name as a logical identifier. Derive addresses, MTU, both default routes and virtual DNS endpoints from a validated plan. Check dual-stack address and MTU constraints before establishment. Send captured DNS to the existing DNS policy. Preserve protected-destination checks separately from outbound socket protection.

Inject a socket preparation hook before connect or first datagram. Protect each socket through VpnService.protect and bind to a selected Android Network when required. Cover indirect clients, bootstrap resolution, provider refresh, probes, relays and retries. Use network-specific resolution for platform lookups. Reject backends that cannot honor these constraints. Excluding the host app alone gives no assurance about specific network selection.

### Private control and profiles

Compose uses an app-private adapter to the typed service. Stage imported documents under private storage and select the validated resource root explicitly. Keep credentials and identity separate, encrypted with Keystore-backed keys and excluded from backup. Require explicit verification of Egress identity. Keep app lists and physical-network preferences in a versioned device-local record outside portable YAML. Re-establish the VPN for system route or app-list changes. Keep the previous profile until activation succeeds and report stopped if rollback cannot restore capture.

### Network changes and power

Keep the foreground VPN, TUN reactor, application sockets and Session owners running across physical network changes. Replace only the affected transports. The existing default-network restart path is a migration baseline and interrupts flows. Never claim continuity for Direct or ordinary Proxy sockets. A surviving business Path or a successfully promoted standby can preserve admitted PathChord Streams. A closed Session always starts fresh.

| Mode | While preferred Wi-Fi is eligible | On Wi-Fi loss |
|---|---|---|
| System default | Follow Android's selected non-VPN network without requesting an extra radio | Follow the new permitted default, which can be cellular |
| Cold standby | No secondary cellular request, dial, DNS, probe or keepalive | Request an allowed fallback and attempt a join, otherwise bootstrap after retirement |
| Hot standby | Maintain at most one authenticated cellular reserve per Egress Session by default, with bounded maintenance traffic only | Promote explicitly before scheduling business on that Path |
| Aggregation | Schedule ordinary traffic over permitted Wi-Fi and cellular Paths using existing weights and ceilings | Retain surviving eligible Paths |

Selecting an optional mode requires explicit cellular consent. Prefer eligible Wi-Fi on return for both standby modes. Use make-before-break when possible, then retire the promoted cellular Path and recreate a restricted reserve only in hot mode. Keep the sole surviving Path only while policy permits. Avoid churn on flapping Wi-Fi through bounded hysteresis. Show a visible unavailable state if the OS denies simultaneous networks, the pool has no room or a peer cannot enforce the requested restriction.

### Cost controls and accounting

Store settings outside portable YAML. Apply metered and roaming restrictions to initial attempts, live sockets and background work, including Direct, Transit, DNS, subscriptions, probes and recovery. Recheck the network generation after resolution and before sending. Reject unenforceable routes. Explicitly distinguish following Android's default from requesting additional cellular use. Cellular and metered classifications are independent.

Count inbound and outbound bytes at each outer transport once, including framing, authentication, keepalives, retransmissions, copies and failed attempts. Attribute them to a physical network generation, then aggregate across Sessions and providers. Keep TUN payload counters separate. Display unavailable attribution and distinguish measured bytes from operator billing. Unobservable radio overhead, kernel retries and in-flight bytes can cause differences. Do not claim an exact carrier cap.

Use a shared persistent metered allowance in bytes with explicit manual reset. Reserve before sending, charge received bytes immediately, and close affected sockets at exhaustion. A crash or accounting failure must not reopen the budget. Prevent a profile change, network replacement or service restart from resetting it. Disable optional cellular copies by default. A Session replication rate cannot cap primary traffic. If a peer cannot enforce per-Path copy restrictions, use a negotiated zero Session replication allowance or decline the cellular Path.

### Bilateral scheduling and dependency order

Ingress and Egress schedule independently. A local weight of zero cannot constrain downstream traffic. A reserve therefore starts restricted at both ends and requires an authenticated promotion exchange. Send only opaque usage permissions to Egress. Gate all extensions on negotiated support, including during mixed-version rollout. Never send a normal unrestricted join and try to restrict it afterward.

Prioritize the feasibility work in `add-session-suspension` before hot standby and aggregation. Its optional bit 2 is independent of Path usage bit 3. Preserve the original Session during a zero-Path gap only if the separate suspension contract applies. Otherwise retire immediately. Cold standby can reconnect without that feature but cannot promise Stream continuity. A reserve surviving final business Path loss is still authenticated, so promotion does not depend on suspension.

Compare all four modes under matched signal, screen, duration and traffic conditions. Measure idle and loaded transfer costs, per-network bytes, wakeups, energy, recovery delay and flow failures. Tune background activity within existing retry, trust and provider limits.

## Risks / Trade-offs

- Native dependencies may assume desktop APIs. Cross-build both ABIs early and test native library loading before UI work.
- VPN replacement can interrupt traffic. Expose the interruption and distinguish stopped capture from an active tunnel. Android controls traffic outside the VPN lifetime.
- Devices may decline simultaneous networks. Surface availability and cost restrictions and test loss during connection setup.

## Migration Plan

1. Prove the native bridge and forwarding on a minimal debug host. Gate product work on real device evidence.
2. Deliver the default-network client. Keep independent daemon tests and deployed Egress checks as separate release evidence.
3. Preserve TUN ownership across network changes and validate cold standby first. Enable hot standby and aggregation after bilateral, device and energy checks. Roll back to system default by retiring extra Paths. Preserve private profiles during upgrades and keep experimental builds isolated from production identity data.

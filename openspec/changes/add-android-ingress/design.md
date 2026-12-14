# Android Ingress design

## Context

The Ingress platform runtime already injects a TunPacketDeviceFactory and drives a bounded smoltcp reactor through PacketDevice. The daemon library currently resolves RoleLayout, assembles factories, binds management transports and waits for process signals. Android supplies a VPN descriptor and service callbacks instead. The deployment contract assumes standalone executables and the listener matrix covers Linux, Windows and FreeBSD. Android needs an explicit hosting profile.

## Goals / Non-Goals

Support non-root Android 9+ on arm64-v8a and x86_64 with the same routing, subscription and trust semantics as standalone Ingress. Keep desktop startup and independent builds intact. Exclude an Android Egress, root interception, a second TCP stack, arbitrary IP tunneling and wire changes. Package-name routing inside policy and a full visual rule editor are follow-ups beyond VPN inclusion lists and YAML import.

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

Observe non-VPN networks and invalidate lost handles by generation. First recover on the default network. Later rank eligible network and Transit combinations independently within existing Path ceilings. Bind each new transport before use, including supporting UDP sockets. Never relabel live sockets. Preserve a live Session through surviving authenticated Paths. Apply existing closure and fresh Session rules on total loss.

Default to system network selection. Additional cellular usage is opt-in. Compare default, standby and concurrent modes under matched signal, screen, duration and traffic conditions. Record bytes per network, idle wakeups, energy, recovery time and failed flows. Tune probes, background refresh, observation cadence and idle Paths within protocol and provider limits.

## Risks / Trade-offs

- Native dependencies may assume desktop APIs. Cross-build both ABIs early and test native library loading before UI work.
- VPN replacement can interrupt traffic. Expose the interruption and distinguish stopped capture from an active tunnel. Android controls traffic outside the VPN lifetime.
- Devices may decline simultaneous networks. Surface availability and cost restrictions and test loss during connection setup.

## Migration Plan

1. Prove the native bridge and forwarding on a minimal debug host. Gate product work on real device evidence.
2. Deliver the default-network client. Keep independent daemon tests and deployed Egress checks as separate release evidence.
3. Enable optional network modes after device and energy comparisons. Roll back to default mode by retiring extra Paths. Preserve private profiles during upgrades and keep experimental builds isolated from production identity data.

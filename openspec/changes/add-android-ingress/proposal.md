# Android Ingress proposal

## Why

Android applications need a way to use Ingress without root access or per-client proxy support.
The existing TUN flow engine can serve those applications and let an enrolled Session use Paths over distinct physical networks.

## What Changes

- Prove an app-hosted Rust Ingress on Android 9 and later with system VPN consent, protected outbound sockets and dual-stack TCP, UDP and DNS.
- Ship a Compose client for private profile import, explicit enrollment, subscriptions, node selection, per-app VPN lists, status and recovery on default-network changes.
- Keep system default as the initial mode. Add cold standby, hot standby and aggregation with explicit cellular consent, Wi-Fi preference, metered limits, roaming controls and per-network accounting.
- Enforce standby and copy restrictions at both senders. Measure idle overhead, failover and energy before enabling optional modes. Delegate zero-Path retention to the independent `add-session-suspension` change.

## Capabilities

### New Capabilities

None. Android extends existing Ingress capabilities.

### Modified Capabilities

- `deployment` covers Android packaging, service ownership, consent and shutdown alongside standalone daemon installations.
- `configuration` defines private Android profile activation and device-local settings.
- `platform-and-dns` defines VPN admission, packet handling, protected dialing and physical network selection.
- `ingress-control-plane` defines the in-process management adapter, cost controls and physical-network counters.
- `protocol` defines bilateral Path eligibility and standby promotion.
- `wire-profile` negotiates Path usage controls independently of Session suspension.
- `state-machines` separates authenticated standby readiness from business capacity.

## Impact

Add an Android Gradle project and a Rust library bridge. Extract shared service orchestration from Ingress startup and adapt outbound networking across Ingress, Transit and Path components.
Extend CI with Android builds and emulator tests and collect separate device and deployed evidence.
Existing daemon commands, portable resource formats and explicit trust remain unchanged. System default and cold standby work with legacy peers. Hot standby requires a cooperating Egress. Optional wire controls are capability-gated. Whole-Session recovery after all Paths disappear requires independently negotiated suspension.

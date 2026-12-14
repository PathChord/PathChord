# Android Ingress proposal

## Why

Android applications need a way to use Ingress without root access or per-client proxy support.
The existing TUN flow engine can serve those applications and let an enrolled Session use Paths over distinct physical networks.

## What Changes

- Prove an app-hosted Rust Ingress on Android 9 and later with system VPN consent, protected outbound sockets and dual-stack TCP, UDP and DNS.
- Ship a Compose client for private profile import, explicit enrollment, subscriptions, node selection, per-app VPN lists, status and recovery on default-network changes.
- Add optional simultaneous Wi-Fi and cellular Paths, metered-data controls and measured power tuning. Keep automatic default-network operation available.

## Capabilities

### New Capabilities

None. Android extends existing Ingress capabilities.

### Modified Capabilities

- `deployment` covers Android packaging, service ownership, consent and shutdown alongside standalone daemon installations.
- `configuration` defines private Android profile activation and device-local settings.
- `platform-and-dns` defines VPN admission, packet handling, protected dialing and physical network selection.
- `ingress-control-plane` defines the in-process management adapter and mobile operations.

## Impact

Add an Android Gradle project and a Rust library bridge. Extract shared service orchestration from Ingress startup and adapt outbound networking across Ingress, Transit and Path components.
Extend CI with Android builds and emulator tests and collect separate device and deployed evidence.
Existing daemon commands, resource formats, explicit peer trust, Session recovery rules, wire protocol and Egress binaries remain compatible.

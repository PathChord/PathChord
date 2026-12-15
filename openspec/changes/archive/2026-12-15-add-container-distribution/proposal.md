# Distribute Egress and Ingress as Docker images

## Why

Operators deploying PathChord on VPS hosts, NAS devices and application networks currently assemble their own containers. The existing Linux musl release archives can supply reproducible role binaries while a common deployment contract protects identity, enrollment and network isolation across upgrades.

## What Changes

- Distribute separate Alpine-based Egress and Ingress images with local management through `pathchordctl`, explicit initialization and persistent private state.
- Provide Compose examples for an unprivileged Egress, explicit Ingress proxies and Linux host networking for SOCKS5 UDP.
- Add opt-in Linux transparent capture profiles for selected applications and administrator-managed gateways.
- Publish multi-platform images to GHCR with versioned and rolling tags, upgrade checks and paired deployment guides.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `deployment`: Define container payloads, mount and identity lifecycle, network profiles, privilege boundaries and image release semantics.

## Impact

Packaging, release automation, integration fixtures and deployment documentation gain a Docker distribution channel. Existing native packages, Android VPN ownership, listener semantics, configuration schemas and PathChord wire behavior remain unchanged. Running deployments require an explicit migration.

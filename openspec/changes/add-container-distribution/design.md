# Docker distribution design

## Context

The release workflow already assembles role-specific Linux musl archives. Native package conflicts protect shared host paths. Containers can coexist when their state, runtime directories and published ports are independent. The existing monitoring Compose project has its own lifecycle.

## Goals / Non-Goals

Deliver independently deployable Egress and Ingress images, reproducible initialization, bounded network privileges and repeatable upgrades. Keep native installations and the Android application independent. Exclude eBPF packaging, Docker NAT relay address rewriting, new protocol fields and automatic migration of running servers.

## Decisions

### Package the release binaries once

Use a shared Alpine build definition with separate role targets. Select the matching x86_64 or aarch64 musl archive, verify its checksum against the release job output and copy only the selected daemon and CLI. Include CA roots for HTTPS and verify runtime dependencies on each architecture. Use an exec-form entrypoint so the daemon receives termination signals. Keep local control available through Docker exec. A combined image would ship unused role code and complicate independent upgrades.

### Separate provisioning from daemon startup

Use a stable documented service UID/GID. Prepare writable volumes for that account before startup, including a private runtime tmpfs. Use a one-shot CLI invocation for key generation and publish only the public fingerprint for explicit enrollment. Mount the role resource directory read-only and set absolute container paths in the supplied examples.

| Location | Contents |
| --- | --- |
| `/etc/pathchord/<role>` | Declarative resource graph |
| `/var/lib/pathchord/egress` | Private identity and authorization database including side files |
| `/var/lib/pathchord/ingress` | Private identity, credentials, subscription cache and runtime state |
| `/run/pathchord` | Per-container Unix socket |

Use a local CLI probe that succeeds for an idle daemon. Check connectivity separately through an enrolled Session. Avoid embedding configuration, tokens or generated identities in image layers, command output or build contexts.

### Match network topology to the listener

- Publish configured Egress TCP binds on the bridge. Test outbound UDP through the same Path and check IPv6 separately when enabled.
- Bind explicit listeners to a reachable container interface. Publish TCP on host loopback by default and restrict clients inside the Docker network too. Resolve Transit Proxy and DNS addresses from the selected namespace.
- SOCKS5 UDP currently returns the control connection's local IP and a dynamically allocated relay port. Publishing UDP on 7890 alone cannot guarantee reachability. Use Linux host networking with a loopback listener for local UDP clients. A configurable relay range and advertised address would require a separate change.
- For isolated capture, attach selected applications with `network_mode: service:ingress`. Pass `/dev/net/tun` and the minimum verified capabilities to Ingress alone. Start applications after capture is ready and test the traffic path after loss and recreation of the namespace.
- For Linux gateway capture, use host networking with explicit administrator-managed TPROXY or REDIRECT delivery. Verify `NET_ADMIN`, `NET_RAW` and required routing tools per mode. Keep privileged mode disabled. Test in disposable Linux hosts with independent management access.

### Promote tested manifests

Target `ghcr.io/pathchord/pathchord-egress` and `ghcr.io/pathchord/pathchord-ingress`. Stage each platform by digest, test pulled images and promote the same manifests. Limit registry writes to trusted publication jobs. Serialize promotion and compare semantic versions to prevent late maintenance releases moving `latest` backwards. Keep main branch `edge` separate from stable aliases.

## Risks / Trade-offs

- A bind mount with incorrect ownership can hide prepared directories. Validate permissions before startup and report the affected path without dumping credentials.
- Host networking expands the reach of wildcard binds. Use explicit addresses and test rejected clients.
- A shared namespace can lose capture when Ingress exits. Measure possible direct traffic during failures and document recovery and leak boundaries before claiming isolation.
- Registry updates across two repositories can partially succeed. Record prior digests and reconcile aliases after interrupted promotion.

## Migration Plan

Validate each profile locally before publishing. For migration, stop the original writer, back up configuration and private state consistently, translate paths and verify the fingerprint and enrollment after startup. Expect active Sessions to reconnect. For rollback, stop the new writer and restore the previous image digest or native package with its matching backup. Never attach concurrent writers to one state volume.

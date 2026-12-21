# Docker on Linux

**English** | [简体中文](docker.zh-CN.md)

[Deployment and local operation](deployment.md) · [Ingress and Egress enrollment](enrollment.md)

Run the commands in a repository checkout matching the images, with Docker
Compose v2 or later. Select only the roles you need. Compose defaults to
`pathchord-egress:local` and `pathchord-ingress:local`. The ordinary profiles
drop all Linux capabilities, run as UID/GID `10001:10001` and use a private
socket in `/run/pathchord`. Keep configuration readable by that account and
mount it read-only. Keep private state outside the resource directory.

## Choose images

For GHCR deployments, check which images and tags are available first.
Use `ghcr.io/pathchord/pathchord-egress` and `ghcr.io/pathchord/pathchord-ingress`.
Set `PATHCHORD_EGRESS_IMAGE` and `PATHCHORD_INGRESS_IMAGE` to the full references
before running Compose. For repeatable deployments pin each role's verified
multi-platform digest using `@sha256:<digest>`. A version tag `X.Y.Z` identifies
one release. The `X.Y` and `latest` tags follow stable releases within a minor
line and across all lines respectively. The `edge` tag tracks development builds.

For local builds, download the `pathchord-<target>` artifact from a trusted,
successful [Release packages](../../.github/workflows/release.yml) run for
your checkout's commit. Use `x86_64-unknown-linux-musl` for amd64 or
`aarch64-unknown-linux-musl` for arm64. Extract both role archives and
`SHA256SUMS-<target>` directly into `dist/`, leaving the two `.tar.gz` files
intact. The public portable archive combines both roles and cannot be used
as input to this script. Set `target` below to match the downloaded artifact.

```sh
(
  set -e
  target=x86_64-unknown-linux-musl
  (cd dist && sha256sum -c "SHA256SUMS-$target")
  for role in egress ingress; do
    scripts/build-container.sh "$role" "dist/pathchord-$role-$target.tar.gz" "dist/SHA256SUMS-$target"
  done
)
```

For an offline host, save the local tags on a matching architecture using
`docker image save -o pathchord-images.tar pathchord-egress:local pathchord-ingress:local`.
Transfer the archive over a trusted channel and verify its checksum before loading it.

```sh
docker image load -i pathchord-images.tar
```

## Initialize Egress

Set `PATHCHORD_EGRESS_BIND` and `PATHCHORD_EGRESS_PORT` before startup to
change the host TCP publication from `127.0.0.1:7443`. For remote use choose
a reachable interface and restrict access at the host firewall. UDP targets
use the same TCP Path. Run key generation once per fresh volume and record
the public fingerprint for independent verification on Ingress. Skip key
generation when restoring state.

```sh
docker compose -f packaging/docker/compose.egress.yaml run --rm --entrypoint pathchordctl egress keygen \
  --identity-file /var/lib/pathchord/egress/identity.json
docker compose -f packaging/docker/compose.egress.yaml up -d --wait
docker compose -f packaging/docker/compose.egress.yaml exec egress pathchordctl --role egress status
```

## Run an explicit Ingress proxy

Both examples use direct fallback. Use the bridge for local HTTP and SOCKS5
TCP clients on `127.0.0.1:7890`. If `172.30.253.0/28` overlaps existing routes,
adjust the subnet, gateway and `allowedSources` together.

```sh
docker compose -f packaging/docker/compose.ingress.yaml up -d --wait
docker compose -f packaging/docker/compose.ingress.yaml exec ingress pathchordctl status
```

For SOCKS5 UDP on Linux, switch to host networking. The relay returns a
dynamic port. Publishing UDP 7890 alone cannot expose it. The host profile
shares the host network namespace, so keep the listener on loopback.

```sh
docker compose -f packaging/docker/compose.ingress.yaml down
docker compose -f packaging/docker/compose.ingress-host.yaml up -d --wait
```

## Enroll a new Ingress

For a new Egress-backed configuration, generate an independent identity
once on the Ingress host. Both explicit profiles share the same named volume.

```sh
docker compose -f packaging/docker/compose.ingress-host.yaml run --rm --entrypoint pathchordctl ingress keygen \
  --identity-file /var/lib/pathchord/ingress/identity.json
```

On the Egress host replace `INGRESS_FINGERPRINT` with the independently verified
public fingerprint and `local-ingress` with the configured Ingress ID.

```sh
docker compose -f packaging/docker/compose.egress.yaml exec egress pathchordctl enroll add \
  --ingress-id local-ingress --public-key INGRESS_FINGERPRINT
```

Set `PATHCHORD_INGRESS_CONFIG` to an absolute directory containing the complete
resource graph. Include the identity path above, the verified Egress fingerprint,
a reachable endpoint, and routing rules. Bridge loopback addresses refer to
the container itself. Recreate the selected profile and check `pathchordctl is-connected`
after sending traffic. An idle healthy daemon can have zero Sessions.

## Opt in to Linux transparent capture

Review the [transparent profiles](../../packaging/docker/transparent/) before use.
They default to direct forwarding. Choose one profile per Compose project.

- `compose.tun.yaml` shares the Ingress network namespace with an application.
  Replace the placeholder command and image together. Keep the application at
  UID 10002. The example captures its non-local IPv4 traffic only. Local DNS
  stubs and IPv6 can bypass that route. Ingress needs `/dev/net/tun` and both
  the route setup helper and Ingress use root with only `NET_ADMIN`.
  Stop the application before planned maintenance and recreate the whole
  project after namespace loss. Traffic can go direct if the TUN disappears.
- `compose.tproxy.yaml` uses host networking and root with `NET_ADMIN`.
  `compose.redirect.yaml` handles TCP only and runs without added capabilities.
  Replace the example client CIDR and DNS address. Arrange administrator-owned
  packet delivery and upstream bypass on the gateway before directing clients
  to it. Match the configured listener, mark and table for TPROXY.
  Keep the gateway state volume for route journal recovery.

## Preserve state across upgrades

1. Record the original image digest, Compose files, project name, overrides and
   role fingerprints. Stop each writer before copying its resource tree and
   **entire** state volume, including database side files, credentials and
   subscription cache. Keep backups private. Avoid `down -v` on retained deployments.
2. For native package migration, translate absolute paths to
   `/var/lib/pathchord/<role>` and preserve existing key filenames or adjust
   references. Restore to fresh volumes. Use owner `10001:10001` for ordinary
   role state and root for the TUN and TPROXY examples. Keep identity files at
   mode `0600` and private state directories at `0700`.
3. Set the role's image variable to the replacement digest. Recreate using
   `up -d --wait --force-recreate` with the same project and mounts. Verify
   fingerprints, grants and revocations, cached subscriptions and a new Session.
   Existing Sessions must reconnect after a daemon restart.
4. To roll back, stop the new writer. Restore the matching configuration and
   complete snapshot into empty storage, without merging database side files.
   Restore the original digest or package, start one writer and repeat the checks.

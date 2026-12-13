# Upgrading PathChord from v0.1.2 to v0.2.0

**English** | [简体中文](upgrade-to-0-2-0.zh-CN.md)

**Breaking change for paired deployments.** v0.2.0 removes Noise v1.
Every Path now requires TLS 1.3 and wire version 2. A v0.1.2 peer cannot
join a v0.2.0 Session. Schedule a maintenance window for the Egress and
all of its Ingress clients. Existing connections will close during cutover.

Configuration resources keep `apiVersion: pathchord.io/v1`. Leave that
value unchanged. If Ingress only uses local direct or ordinary proxy
routes, skip the identity and enrollment steps. The startup, subscription
and automation changes below still apply.

## Check before installing

1. Save the previous packages, service definitions and overrides. Locate
   each role's active configuration, private identity, credentials, state
   directory and databases. Record the authorized Ingress IDs, labels and
   access decisions. Keep backups private.
2. Inspect custom service units, container commands and scripts for the
   removed options below. Package upgrades can restart a running service.
   Stop the affected services before replacing packages or state. Back up
   the stopped databases together with any SQLite sidecar files.
3. Confirm subscription sources can refresh during cutover. If you use
   Alpine, verify the new APK signing key through a trusted channel before
   installation. The [package guide](../../packaging/README.md#package-version)
   covers signature verification.

## Move startup settings into resources

Use `pathchord-ingressd` and `pathchord-egressd` with `--config` or
`--config-dir`. Egress requires exactly one `EgressService`. Merge settings
into the existing resource. Ingress accepts at most one `IngressService`.
The following fields are relative to each resource's `spec`.

| v0.1.2 options to remove | v0.2.0 fields |
| --- | --- |
| Ingress `--ingress-id`, `--data-dir`, `--credentials-dir` | `ingressId`, `dataDir`, `credentialsDir` |
| Egress `--egress-id`, `--authorization-db` | `egressId`, `authorizationDb` |
| Egress `--bind` | `bind` for one address or `binds` for a list. Never set both. |
| Egress `--max-wire-bandwidth-bps`, `--max-inbound-target-connections` | `maxWireBandwidthBps`, `maxInboundTargetConnections` |
| Egress `--quota-remaining`, `--traffic-multiplier-basis-points` | `quotaRemaining`, `trafficMultiplierBasisPoints` |
| Both roles `--web-bind`, `--web-token-file` | `web.bind`, `web.tokenFile` |
| Both roles `--web-origin`, `--web-protected-transport` | `web.allowedOrigins` as a list, `web.protectedTransport` as a boolean |

Both roles retain `--identity` and `--socket` as invocation overrides.
Egress also accepts `--control-socket`. For custom Ingress directories,
set both storage paths explicitly. Follow the
[startup migration guide](deployment.md#migrate-daemon-startup-arguments)
to check that the service will use the intended state.

## Replace Noise identities and enroll both ends

A file beginning with `PATHCHORD-IDENTITY-V1` cannot be reused. The file
extension alone does not identify the format. Deployments already using
`PATHCHORD-IDENTITY-V2` can keep their TLS identities and matching database.

1. Use the v0.2.0 `pathchordctl keygen` on each host to create a new
   identity at an unused path. Set `spec.identity` on each service and
   ensure its service account can read the file. Use mode `0600` on Unix.
   Exchange only independently verified public fingerprints.
2. On Egress, point `spec.authorizationDb` to a **new database**. On
   Ingress, update each `Egress.spec.publicKey` to the matching Egress
   fingerprint. The `public_key` output now represents a SHA-256 fingerprint
   of an ML-DSA-65 public key. An old Noise public key of the same encoded
   length is invalid. Remove stale `nextPublicKey` and
   `previousIdentityFingerprint` settings during this migration.
3. Validate both configurations, then start Egress first. Enroll each
   approved Ingress ID with its new fingerprint and intended labels.
   Do not re-enable previously revoked or disabled clients. Start Ingress
   after enrollment. See the [commands and enrollment example](deployment.md#ingress-and-egress-enrollment).

## Check subscriptions and scripts

- **Cache refresh.** v0.1.2 normalized caches use version 3. Version 4
  requires a successful refresh before those nodes can serve traffic.
  An offline cold start can leave the subscription unavailable. Give
  each subscription a unique `cache.path`, including management overrides.
  Relative paths resolve under `dataDir/subscriptions`.
- **Transit compatibility.** Replace Meek with a transport supported by
  the server. Imported `direct` nodes are rejected. Remove nonempty
  `require` from a `proxy: direct` rule or select a compatible proxy.
  Clash imports default `udp` to false for SOCKS5, SS, VLESS, VMess,
  Trojan and AnyTLS. Check the [adapter contract](../../openspec/specs/transit-proxies/spec.md)
  before enabling UDP.
- **Automation.** Replace `pathchordctl export-diagnostics --output FILE`
  with `pathchordctl export-diagnostics --file FILE`. Choose a new file.
  Use `-o json` for machine-readable output and review scripts that parse
  human-readable tables. Source builds should target the role daemons
  and `pathchordctl`. The `pathchord-cli` and `pathchord-noise` workspace
  packages have been removed.

## Validate and roll back

For Linux packages, validate each role on its host **as the service account**
before starting it. Access to the control socket alone may not grant access
to the private state directory. Substitute your actual configuration path.

```sh
pathchordctl -C /etc/pathchord/egress config validate --role egress
pathchordctl -C /etc/pathchord/ingress config validate --role ingress
```

On Egress, verify `pathchordctl enroll list`. On Ingress, run
`pathchordctl is-ready --quiet` and `pathchordctl get subscriptions`.
For paired deployments, also run `pathchordctl is-connected --quiet` and
`pathchordctl get sessions`. Check **every** expected Egress and send a
request through each intended listener. One connected Session can satisfy
the connectivity check while another Egress is unavailable.

If cutover fails, stop both roles. Preserve the new state separately,
restore the previous binaries, startup arguments, configuration, identities
and matching database snapshots together, then start the old Egress before
its Ingress clients. A package downgrade alone cannot restore Noise trust.

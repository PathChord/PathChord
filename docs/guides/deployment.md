# PathChord deployment and local operation

**English** | [简体中文](deployment.zh-CN.md)

Start with the [local proxy example](#local-explicit-proxy) to try HTTP or SOCKS
on loopback without special privileges. Use the [configuration guide](configuration.md)
to choose resources and routing. The [deployment specification](../../openspec/specs/deployment/spec.md)
defines service behavior.

The release includes two independent daemons, `pathchord-ingressd` and
`pathchord-egressd`, and their shared CLI, `pathchordctl`.

macOS support is best effort. A release may lack macOS packages or native
test results. Desktop functionality is not guaranteed.

## Choose a deployment guide

- [Docker on Linux](docker.md)
- [Desktop client for Windows and Linux](desktop.md)
- [MCP access and permissions](mcp.md)
- [Android Ingress client](android.md)
- [Linux transparent and TUN listeners](transparent-proxy.md)
- [Ingress and Egress enrollment](enrollment.md)

## Local explicit proxy

Build the daemons and CLI in separate Cargo invocations to keep the Web
Gateway out of the CLI. Then start Ingress with the direct-routing example.

```sh
cargo build --locked --release -p pathchord-ingressd -p pathchord-egressd --bins
cargo build --locked --release -p pathchordctl --bin pathchordctl
./target/release/pathchord-ingressd --config examples/ingress-direct.yaml
```

Regular Unix users load resources from `~/.config/pathchord/<role>` and keep
state under `~/.local/state/pathchord/<role>`. The socket defaults to
`$XDG_RUNTIME_DIR/pathchord`, with `~/.config/pathchord` as the fallback.
Service accounts default to `/etc/pathchord/<role>`, `/run/pathchord`, and
`/var/lib/pathchord/<role>`. FreeBSD uses `/var/run` and `/var/db` for its
runtime and state roots. Packages can explicitly select existing service paths.

`pathchordctl` uses an explicit `--socket` first, then the role's configured
`controlSocket`, then the applicable XDG runtime, home configuration,
`/run/pathchord`, and `/var/run/pathchord` candidates. `get status` defaults
to Ingress, and `enroll` addresses Egress authorization. Human-readable output
is the default. Scripts can select `-o json` or `-o yaml`.

The mixed listener binds to `127.0.0.1:7890`. Its unauthenticated example is
restricted to loopback. Applications can select HTTP or SOCKS on that address:

```sh
curl -x http://127.0.0.1:7890 https://example.com
curl -x socks5h://127.0.0.1:7890 https://example.com
```

The direct example sends target traffic directly. The subscription example
uses ordinary third-party Proxy routing and explicitly rejects flows with no
usable matching node. Its provider URL MUST be replaced before use:

```sh
pathchord-ingressd --config examples/ingress-subscriptions.yaml
```

Unsupported Transit protocols and parameters remain visible as typed node
diagnostics until their native PathChord adapters are implemented. PathChord
does not start or embed an external proxy process as a compatibility backend.
See the [Transit Proxy contract](../../openspec/specs/transit-proxies/spec.md).

## Configuration directory and overrides

With no explicit configuration option, Ingress loads
`~/.config/pathchord/ingress` for a regular account or
`/etc/pathchord/ingress` for packaged service accounts. An explicit
command-line source overrides environment variables, which override the
account default. For example:

```sh
pathchord-ingressd
PATHCHORD_CONFIG_DIR=/opt/pathchord/ingress pathchord-ingressd
pathchord-ingressd --config-dir /opt/pathchord/ingress
pathchord-ingressd --config /opt/pathchord/single.yaml
```

`PATHCHORD_CONFIG` also accepts a file or directory. Set only one non-empty
configuration environment variable when no command-line source is supplied.
`--config`/`-c` and `--config-dir`/`-C` are mutually exclusive. The exact
account classification and precedence are defined in the
[configuration source contract](../../openspec/specs/configuration-schema/spec.md#configuration-sources).

Split resources into `.yaml`, `.yml`, or `.json` files in the selected tree;
subdirectories are included. All resources form one validated graph, so a
Listener, DNSPolicy, FallbackPolicy, node, and routing rules can live in
different files. Keep private key/credential JSON and `IngressService.spec.dataDir` outside
that tree. Reloading additions, modifications, removals, and renames replaces
the complete valid graph atomically; a failed candidate retains the old one.

## Service status and script checks

Both daemons accept `--socket` to override the control endpoint. Egress also
accepts the legacy `--control-socket`. On the Egress host, run
`pathchordctl status --role egress`. If the connection fails, run
`pathchordctl config paths` under the same account with the same role to check
the endpoint and permissions. Use the system service manager to start or restart services.

Check process state, readiness and connectivity on the Ingress host.

```sh
pathchordctl status
pathchordctl describe status
pathchordctl is-active --quiet
pathchordctl is-ready --quiet
pathchordctl is-connected --quiet
pathchordctl show --property=ReadyPaths --value
pathchordctl wait --for=ready --timeout=30s
```

`is-active` checks that the service runs, `is-ready` checks the control service
and required listeners, and `is-connected` checks for a ready Path in a live
Session. An idle service can be ready while disconnected. `wait` polls
`active`, `ready` or `connected` once per second. Its deadline includes discovery.
Checks and waits exit 0 on success, 1 when false or timed out, 2 for usage errors
or 3 for a failed query or missing or stale required evidence. `--quiet` retains
diagnostics. Run `show` to list properties. Egress uses `ActivePaths` for its Path count.

See `pathchordctl help get` for examples. Generate shell completion with
`pathchordctl completion bash` or select `zsh`, `fish` or `powershell`.
See the [observability guide](observability.md) for runtime queries.

## Packaged service identities and privileges

Install one role per machine: `pathchord-ingressd` on an Ingress client or
`pathchord-egressd` on an Egress host. Unix packages install the selected daemon,
`pathchordctl`, its configuration template and matching service. Installing the
opposite role is rejected before changing the installed service or private
state. To change roles, remove the existing package explicitly and install the
other; upgrade, rollback and removal preserve operator configuration and keys.

Native package builds read the version from the checkout's root `Cargo.toml`.
CI can set `PATHCHORD_VERSION` to override the package version. See the
[package build instructions](../../packaging/README.md#package-version).

Both Unix profiles use the local non-login `pathchord` account. Only the selected
role's private roots are created. State directories use `0700`, and control
locks use `0600`. Configuration directories are `root:pathchord` with mode
`0750`. The runtime directory uses `0750` and the control socket uses `0660`,
both owned by `pathchord:pathchord`. Membership in the `pathchord` group grants
local service administration. On Linux, run `sudo usermod -aG pathchord USER`.
On FreeBSD, run `sudo pw groupmod pathchord -m USER`. Start a new login session
before using `pathchordctl` as the added user.
Ingress credentials live in `/var/lib/pathchord-ingress/credentials`, or
`/var/db/pathchord-ingress/credentials` on FreeBSD, outside the resource tree.

Systemd services restrict device access. Ingress starts without capabilities
by default. Packaged Linux Egress services grant `CAP_NET_BIND_SERVICE` so the
service can bind a privileged Path listener such as TCP 443.
Only when configuring transparent/TUN listeners, install
`/usr/share/pathchord/systemd/transparent.conf` as
`/etc/systemd/system/pathchord-ingressd.service.d/transparent.conf` and restart
Ingress. Add the adjacent `ebpf.conf` for eBPF after mounting bpffs and preparing
the required kernel and tools. The [package instructions](../../packaging/README.md#service-isolation-and-optional-ingress-privileges)
describe Alpine OpenRC capability setup. Egress uses ordinary sockets for
forwarding and needs no TUN device or network-administration capability.

On Windows, Ingress Setup installs the desktop client, CLI and private daemon
for the current user by default. To register a system service, select the
optional service component and approve the UAC prompt. The service starts
manually. For Egress, follow the [Windows instructions](../../packaging/windows/README.md)
to register the service separately with WinSW.

Service registration restricts the selected role's configuration, data,
credentials and logs to its virtual service account, SYSTEM and
Administrators. Provision native device permissions for the selected Ingress
account before using Windows TUN. Ordinary explicit proxy listeners require no
administrator service account.

## Migrate daemon startup arguments

Before upgrading, move startup options into the selected `IngressService` or
`EgressService`. Preserve existing state and credentials. Keep TLS identity
and authorization database paths for TLS deployments. For a Noise deployment,
follow the [TLS enrollment procedure](enrollment.md#tls-13-v2-enrollment) before restarting.
For retained package configurations, merge the new template's
service fields into the existing role resource. Inspect paths with
`pathchordctl config paths`. Use command-line options for source selection,
control endpoints and temporary identities. Egress requires one `EgressService`.

For a retained Ingress bundle in the standard package directory, the daemon
and CLI use the existing package state directory and its `credentials`
subdirectory for omitted fields. Linux packages use
`/var/lib/pathchord-ingress`, FreeBSD packages use `/var/db/pathchord-ingress`.
For a custom directory, explicitly set `dataDir` and `credentialsDir` before
upgrading. Run `pathchordctl config paths --role ingress` with the same
configuration source as the service and check both entries before restarting.

## Credentials, management, and shutdown

Listener and node secrets are stored in private JSON files named by opaque
`credentialsRef` values under the selected `IngressService.spec.credentialsDir`. A Basic or
SOCKS5 credential document contains `username` and `password`; it MUST NOT be
committed. Required listener authentication refuses SOCKS4/4a.

Unix socket ownership/permissions and Windows Named Pipe ACLs protect local
management. Socket paths are local to their service machine. Windows uses
Named Pipe names for the corresponding control endpoints. The Web Gateway is
opt-in through `spec.web.bind` and shares the local dispatcher. A configured
`spec.web.tokenFile` supplies its bearer token. Prometheus scraping uses the
same authentication, Origin checks, and `metrics:read` capability at `/metrics`.
Path-pool gauges report the requested and effective idle baselines, the current
demand target, and aggregate baseline shortfall across live Sessions. See the
[observability contract](../../openspec/specs/observability/spec.md) for exact
field and metric semantics.

Each service accepts Ctrl-C and, on Unix, SIGTERM shutdown and owns its
task/connection cleanup.
Persistent configuration changes follow the reload contract; identity,
listener topology, and other startup-only settings require a service restart
when the reload response reports that requirement.

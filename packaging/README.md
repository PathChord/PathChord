# PathChord packages

For native packages install one role per machine, `pathchord-ingressd` on an Ingress client or
`pathchord-egressd` on an Egress target host. Windows and Linux Ingress releases include the desktop client.
Windows installs the system service only on explicit request. Service components
include the selected daemon, `pathchordctl`, the manual and role configuration. The packages conflict with one another and with the former
combined `pathchord` package. Remove the existing package explicitly before
changing roles; private operator configuration, identities and state are retained.

Both Unix profiles use the local non-login `pathchord` account. Only the selected
role's state and credential directories are prepared. Private state directories
use `0700` and control locks use `0600`. Configuration directories are
`root:pathchord` with mode `0750`. The runtime directory uses `0750` and the
control socket uses `0660`, both owned by `pathchord:pathchord`. The
`pathchord` group grants local service administration. On Linux, add a trusted
operator with `sudo usermod -aG pathchord USER`, then start a new login session.
On FreeBSD, use `sudo pw groupmod pathchord -m USER`.

## Package layout

| Target | Recipe | Service | Configuration root | Artifact |
| --- | --- | --- | --- | --- |
| Debian | `debian/build.sh` | Selected systemd unit | `/etc/pathchord/<role>` | `.deb` |
| RPM | `rpm/role.spec` | Selected systemd unit | `/etc/pathchord/<role>` | `.rpm` |
| Alpine | `alpine/APKBUILD`, `alpine/build.sh` | Selected OpenRC script | `/etc/pathchord/<role>` | `.apk` |
| Arch Linux | `arch/PKGBUILD`, `arch/build.sh` | Selected systemd unit and sysusers/tmpfiles | `/etc/pathchord/<role>` | `.pkg.tar.*` |
| FreeBSD | `freebsd/Makefile`, `freebsd/build.sh` | Selected rc.d script | `/usr/local/etc/pathchord/<role>` | `.pkg` |
| Windows | `windows/build.ps1` | Selected WinSW-compatible service definition | `%ProgramData%\PathChord\config\<role>` | NSIS `.exe` |

The Ingress template exposes only a loopback mixed HTTP/SOCKS listener. Its
private credential directory is `/var/lib/pathchord-ingress/credentials`, or
`/var/db/pathchord-ingress/credentials` on FreeBSD, outside the resource tree.
The Egress template binds only loopback and requires an operator-provisioned
identity under `/var/lib/pathchord-egress` (`/var/db/pathchord-egress` on
FreeBSD). Set the intended network bind in the selected configuration before
serving another machine.

The service resolves runtime paths from its role configuration. When an upgrade
preserves an Ingress bundle in the package configuration root, missing
`IngressService.spec.dataDir` and `credentialsDir` use the existing package
directories. Explicit fields win. Set both fields for custom installations
and verify them with `pathchordctl config paths --role ingress` before
restarting. Linux role packages use `/var/lib/pathchord-ingress` and its
`credentials` directory. FreeBSD packages use `/var/db/pathchord-ingress`
and its `credentials` directory. On Windows the packaged Ingress resource uses
`../../data/ingress` and `../../credentials/ingress` relative to its configuration
directory. Egress reads its identity name and authorization database path from
`EgressService`.

## Building

Portable releases have one directory per OS and architecture with both daemons,
one CLI, the license and the GUI where supported. The separate role archives
are intermediate CI inputs for native packages and containers.

For native packages select the role explicitly. Build the CLI separately to
prevent Cargo from enabling the daemon's Web Gateway dependencies in the CLI.
Linux release builds set
`PATHCHORD_GUI_BINARY` to the target desktop executable for Ingress. Use a
native musl build for Alpine. The RPM recipe consumes the extracted DEB payload
with RPM lifecycle hooks. FreeBSD package assembly and `rc.d` instructions are
in [freebsd/README.md](freebsd/README.md). Windows Ingress requires the GUI and WinSW inputs
described in the [Windows build instructions](windows/README.md).

```sh
cargo build --locked --release -p pathchord-ingressd --bin pathchord-ingressd
cargo build --locked --release -p pathchordctl --bin pathchordctl
make -C packaging ROLE=ingress package-deb
make -C packaging ROLE=ingress package-alpine
make -C packaging ROLE=ingress package-arch
make -C packaging ROLE=ingress package-freebsd
```

Use `ROLE=egress` and build `pathchord-egressd` plus `pathchordctl` for the
other deployment. A Unix assembler may also be invoked with
`PATHCHORD_ROLE=ingress` or `PATHCHORD_ROLE=egress`. Set
`PATHCHORD_DAEMON_BINARY` and `PATHCHORDCTL_BINARY` for prebuilt target
artifacts. The native tools are `dpkg-deb`, `abuild`, `makepkg`, FreeBSD
`pkg`, and Windows PowerShell/NSIS.

### Package version

Builds from a checkout read `[workspace.package].version` in the root
`Cargo.toml`. To give a local package a different version, set `PATHCHORD_VERSION`
in the build environment. An explicit Make `VERSION` or PowerShell `-Version`
takes precedence for that invocation. Use a version accepted by the target
package manager. After building the role binaries, these commands print the
default version and build an Arch package with a CI version.

```sh
make -C packaging version
PATHCHORD_VERSION=0.1.2.7 make -C packaging ROLE=ingress package-arch
```

The GitHub release workflow accepts the Actions variable `PATHCHORD_VERSION`.
With the variable unset, the workflow reads the checked-out source's Cargo
version. Assembling prebuilt binaries changes package metadata and
preserves the supplied binaries. When using a standalone source recipe outside
the checkout, supply the version of an existing `v<version>` source tag so the
recipe can fetch its archive.

For Alpine, build static musl binaries and use a temporary test signing key or
the release signing identity appropriate to the build. Install the public key
in the target host's `/etc/apk/keys` before signature-verified installation:

```sh
cargo build --locked --release --target x86_64-unknown-linux-musl -p pathchord-egressd --bin pathchord-egressd
cargo build --locked --release --target x86_64-unknown-linux-musl -p pathchordctl --bin pathchordctl
PATHCHORD_ROLE=egress PATHCHORD_DAEMON_BINARY=target/x86_64-unknown-linux-musl/release/pathchord-egressd PATHCHORDCTL_BINARY=target/x86_64-unknown-linux-musl/release/pathchordctl packaging/alpine/build.sh dist
```

The assembler preserves the supplied binary bytes. The source APKBUILD builds
only the selected daemon and client. The role service account remains after
uninstall so retained private files do not become owned by a reused UID.

## Manual Nightly builds

Choose **Actions → Nightly packages → Run workflow** and select the branch
with the next planned stable version. For the current main branch, the equivalent command is
`gh workflow run nightly.yml --ref main`. The workflow has no schedule or
push trigger. It runs the packaging and container checks with read-only
repository permissions.

Use **Setup** for a Windows role installer, **Portable** for both roles
in one archive, or **Native packages** for Unix packages. The direct files
match the separately downloadable `SHA256SUMS`. Ignore `internal-*` inputs.
The `pathchord-<version>-all-packages` ZIP contains the same downloads and
checksums. Workflow artifacts are retained for 14 days.

Nightly uses `<target>-nightly.<UTC YYYYMMDD>.<run ID>`. Retries keep the
original run date and ID. Advance the workspace and desktop manifests and
lockfiles after tagging a stable release. The next target must exceed every
stable tag. A release tag must match the selected workspace version, with
an optional leading `v`. Clear conflicting repository `PATHCHORD_VERSION`
overrides. The CLI and desktop About section include the short commit ID.
Debian and RPM use `~nightly`, Arch uses `alpha`, Alpine uses `_alpha` and
FreeBSD uses `.a` to sort nightlies before the target release. Windows
DisplayVersion retains the full sequence even for builds on the same day.

This action leaves releases, tags and container channels unchanged.
**Release packages** uses the same build jobs and handles publication.

## Docker image verification and promotion

The [Docker guide](../docs/guides/docker.md) covers
image selection, state and networking. The [release workflow](../.github/workflows/release.yml)
tests both role archives on native amd64 and arm64 runners. Its verification
mode skips publication. To verify GHCR candidates, run
[Container distribution](../.github/workflows/containers.yml) on main with
the successful main release verification run ID as `source_run`. This writes
`candidate-<run-id>` indexes and architecture tags only. The binary revision
comes from the source run. The packaging code comes from the dispatch commit.

A published stable release promotes `X.Y.Z` and eligible aliases after both
roles pass on both architectures. A successful **Release packages** dispatch on
main with an empty release tag and verification mode off publishes a nightly
prerelease and may promote its exact nightly version and `edge`.
Tagged prereleases skip promotion. After an interruption,
rerun the failed promotion job with the original index outputs. A rebuilt
index with a different digest cannot replace an existing exact version
through this workflow. Restrict other registry writers separately.

Exercise the policy and recovery path locally with Python 3, Docker Buildx
and `crane` v0.22.1 on PATH. The latter two commands start disposable
loopback registries and use synthetic manifests.

```sh
python3 scripts/test-container-registry.py
scripts/test-container-promotion.sh docker
scripts/test-container-promotion.sh oci
```

## Service isolation and optional Ingress privileges

Systemd profiles use private device namespaces. Ingress has an empty capability
set by default. The Linux Egress services for systemd and OpenRC grant
`CAP_NET_BIND_SERVICE` to the `pathchord` process so it can bind a privileged
Path listener such as TCP 443. Egress uses ordinary sockets for forwarding and
requires neither TUN access nor network-administration capabilities.

To configure Linux transparent/TUN listeners, install the Ingress-only drop-in:

```sh
sudo install -d /etc/systemd/system/pathchord-ingressd.service.d
sudo install -m 0644 /usr/share/pathchord/systemd/transparent.conf /etc/systemd/system/pathchord-ingressd.service.d/transparent.conf
sudo systemctl daemon-reload
sudo systemctl restart pathchord-ingressd
```

The additional `ebpf.conf` drop-in grants `CAP_BPF` and `CAP_PERFMON` and prepares
`/sys/fs/bpf/pathchord` for the service account. Mount bpffs and install the
[eBPF prerequisites](../docs/guides/transparent-proxy.md#tproxy)
first. Install this beside `transparent.conf` only for a configured eBPF listener.
Neither drop-in is included in an Egress package.

On Alpine, OpenRC with libcap support accepts
`capabilities="^cap_net_admin,^cap_net_raw"` in
`/etc/conf.d/pathchord-ingressd`; add `^cap_bpf,^cap_perfmon` for eBPF and prepare
the account-owned bpffs directory as an administrator. Validate the host's
OpenRC capability support before starting privileged listeners. Ordinary
explicit Ingress listeners require no extra capabilities.

Windows service setup installs the selected role definition. The registration script uses
its restricted virtual service account and grants that service SID, SYSTEM and
Administrators access to the role's private paths. Named Pipe control retains
owner/administrator/SYSTEM authorization. See the
[Windows instructions](windows/README.md) for WinSW registration and selected
role removal. Native device permissions must be provisioned before Windows TUN
can run under a restricted service account.

## Native acceptance

Use disposable native package hosts for each role profile. Inspect metadata,
selected binary/client, manual, configuration, service account and filesystem
permissions, then exercise service start/control/stop and active upgrade and
rollback. Opposite-role installation must fail while the installed service and
private state remain intact. After explicit removal, install the other role
and verify that retained operator files have not been overwritten.

`scripts/test-qemu-alpine-packages.py` builds signed APKs and tests each profile
on a separate QEMU guest. `scripts/test-systemd-packages.py` boots an exported
native systemd image in isolated PID, mount and network namespaces.
`scripts/test-linux-package-lifecycle.sh` and
`scripts/test-native-role-service.sh` run only with
`PATHCHORD_DISPOSABLE_PACKAGE_HOST=1` inside those disposable hosts. These
scripts do not install packages or alter services on the development host.

# PathChord deployment and local operation

**English** | [简体中文](deployment.zh-CN.md)

This guide walks through local proxy setup, privileged Linux listeners, and explicit Ingress/Egress enrollment. Start with the [configuration guide](configuration.md) to choose resources and routing. Required service behavior is defined by the [deployment specification](../../openspec/specs/deployment/spec.md).

The release provides `pathchord-ingressd`, `pathchord-egressd`, and
`pathchordctl`. Each service executable owns a separate process. The ordinary
examples use explicit proxy listeners and require no
packet interception or TUN privileges. Linux transparent and TUN examples are
provided separately and require the platform privileges and routing setup
described below.

macOS support is best effort. A release may lack macOS packages or native
test results. Desktop functionality is not guaranteed.

## Docker on Linux

Run the commands in a repository checkout matching the images, with Docker
Compose v2 or later. Select only the roles you need. Compose defaults to
`pathchord-egress:local` and `pathchord-ingress:local`. The ordinary profiles
drop all Linux capabilities, run as UID/GID `10001:10001` and use a private
socket in `/run/pathchord`. Keep configuration readable by that account and
mount it read-only. Keep private state outside the resource directory.

### Choose images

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

### Initialize Egress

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

### Run an explicit Ingress proxy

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

### Enroll a new Ingress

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

### Opt in to Linux transparent capture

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

### Preserve state across upgrades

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

## Optional desktop client

Choose **Ingress** for the Windows or Linux desktop, or **Egress** for the
remote host. Windows Setup installs PathChord for the current user. Leave
system service registration unchecked for normal desktop use. Only the
optional machine component requires UAC approval. It uses manual startup.
Launch **PathChord**, create a direct profile and start the local service.

On Linux the Ingress package includes the application menu entry. Install
GTK 3 and WebKitGTK 4.1 for the GUI and an AppIndicator implementation for
the tray. The daemon and CLI work without these libraries or a graphical
session. Remove an older standalone desktop package before installing the
combined Ingress package if the package manager reports a conflict.

For portable use, select one archive by OS and CPU architecture, such as
`pathchord-<version>-windows-x86_64.zip` or
`pathchord-<version>-linux-aarch64.tar.gz`. Extract the whole directory.
Both daemons share one `pathchordctl`. Start only the desired role. Keep
the GUI alongside these binaries on Windows and Linux x86_64 or aarch64.
The Linux portable GUI requires glibc. Use the native APK on Alpine.
Extraction does not register services or create shortcuts.

### Build from source

The desktop client for Windows and Linux uses local control endpoints.
Install the platform build prerequisites for Tauri 2, Node.js and npm. Build
both companion executables and the desktop package on the target platform
from the repository root. Linux requires the development libraries for
WebKitGTK 4.1, GTK 3 and AppIndicator. Skip this step on headless hosts.

```sh
cargo build --locked --release -p pathchord-ingressd -p pathchordctl
cd desktop
npm ci
npm run bundle
```

For a custom Cargo output directory, set `PATHCHORD_BIN_DIR` to the absolute
directory containing both programs. The package uses `pathchord-desktop-ingressd`
and `pathchord-desktop-ctl` to coexist with independent service packages.
Build all three from this checkout so MSVC uses the same static runtime.
Windows still needs WebView2. On Linux, install your distribution’s CA
certificates before fetching HTTPS subscriptions. If a start fails, check
the listener address and service ownership before retrying. Use **Refresh**
after addressing the cause to query current status.

- If an independent Ingress is detected, review the endpoint and selected
  configuration source, then choose **Attach read-only**. Closing the client
  leaves that service running. Check account and endpoint permissions on denial.
- Choose **Set up direct profile**, review and save it, then start the local
  service. Configure individual applications with the displayed address.
  Listeners can be ready with no Session. Launch at login opens only the client.
- Under **Profiles**, import self-contained YAML or a public connection card.
  Independently verify Egress fingerprints and addresses. Use explicit
  loopback listeners. The client manages service paths and identity, so omit
  IngressService, external credential references and geodata files. Refresh
  configured subscriptions under **Nodes**.
- In **Profiles**, use **Copy request JSON** to send the public device request
  to the administrator. Use **Paste card or invitation** for the returned
  JSON, or **Import YAML or JSON** for a connection file. Verify the full
  fingerprint separately before saving. Start the selected profile explicitly.
- For a public card received as an image, paste a screenshot with Ctrl+V
  on **Profiles** or choose **QR code options** → **Open QR image**.
  Use a PNG or JPEG up to 8 MiB, at most 4096 pixels per side and
  4096 × 2160 pixels in total. Crop around one complete code with its
  margin. Decoding runs locally. Only **Scan with camera** requires
  WebView camera support. No camera is required for file or paste input.
- Under **Profiles**, select a local profile and choose **Edit profile**. Use
  **Resources** to add an Egress or a subscription. Adding an Egress creates a
  default scheduling policy if the default namespace has none. Use **Other resources**
  for listeners, DNS, Transit Proxies and geodata. Choose **Next · Routing rules**
  to select an Egress by name or route through eligible proxies, including
  subscription nodes. Use **Add condition** to narrow a rule. Both steps share a
  draft, so you can return to **Resources** without saving.
  **Advanced YAML** edits the same draft. Formatting and saving remove comments.
  Leave `<keep-private>` intact to keep stored provider URLs, annotations or
  protected transit options. Reenter protected fields as prompted when renaming
  resources or changing transit destinations. New URLs are visible in YAML.
- Choose **Validate** and **Review changes**. Verify Egress addresses and
  fingerprints independently. **Save and restart** interrupts connections.
  On startup failure the client attempts to restore the old profile and restart.
  If recovery is incomplete, check the profile, port conflicts and service status.
  While stopped, **Save profile** takes effect on next start. Independent services
  remain read-only.
- **Overview** and **Traffic** show payload totals and the last 30 seconds of
  rates. **Traffic** lists active routes and routing decisions, including
  decisions followed by failed connections.
- Under **Nodes**, filter by health, search by name, protocol or source and
  sort by latency. **Prefer** affects future eligible ordinary proxy flows in
  this process. To probe, add **Node probes** in the profile editor, supply
  a trusted target, save and choose **Probe nodes**.
- In **Routes → Visual routing editor**, drag rules of the same kind or move
  them up and down. Copies start disabled. Disabled rules use reserved comments
  in the managed file and can be lost through external reformatting.
  For process routing, enable **Executable path** on the listener
  before choosing an executable. Matching uses the Windows image filename or
  Linux absolute path. Unknown owners do not match.
- In **Resources → Other resources**, choose **Import / update GeoSite** or **Import / update GeoIP**.
  Select a V2Fly mirror on GitHub or jsDelivr, or enter a trusted public HTTPS
  link to an uncompressed .dat file. Choose **Download**. If direct access fails,
  switch mirrors or use **Choose local file**. Downloads bypass system proxies.
  Select sets in rule conditions, review and save. Routing uses the local copy.
  Repeat the import to update it.
- Stop the local service before choosing primary and secondary interfaces under
  **Settings → Egress network selection**. Cold standby switches on loss of the
  primary address, hot standby maintains a reserve Path and aggregation requires
  multiple usable Paths. Both links may incur charges. Source binding depends on
  host routing and name resolution uses system DNS. Choose **System** to reset.
- In **Profiles → Edit profile**, add a TUN with the default PathChord name,
  198.18.0.1/30 address, MTU 1500, TCP and UDP. Keep a DNS policy and leave
  TUN source restrictions empty. Starting creates only the adapter by default.
  For system capture check **Route system traffic through TUN for this session**
  and select a physical interface with a usable address. A configured pair
  uses its primary interface. On Windows verify the UAC prompt for the installed
  Ingress device helper. Native Linux packages request network capabilities
  via systemd and require support for --expand-environment=no, iproute2 and
  authorization to administer networking.
- Capture adds two /1 routes per IP family on the temporary device. Existing
  more specific routes retain priority. Equal prefix conflicts fail startup.
  Only TCP and UDP are forwarded. Host DNS and local networks may bypass capture.
  This is not a kill switch. Stopping releases the interface and its routes,
  allowing normal routing to resume. On denial or driver verification failure,
  check the account and the bundled wintun.dll. Linux TPROXY and REDIRECT still
  need administrator interception rules and protected endpoint exclusions.
- **Routes** edits rules for local profiles only. Copy drafts before reloading
  after a conflict. Check reload status after saving. **Quit** asks to stop
  an owned service. Closing hides the window when a tray is available.
- Windows offers system proxy activation only for a matching interactive
  account and pipe caller. Choose **Check settings** to verify the owner and
  current effect before confirming the listener. Background refresh does
  not verify the Windows account. A restoration journal without an owner
  is retained and blocks reactivation. Check
  proxy settings and environment variables under the original account.
  Use manual proxy addresses on other platforms.

### Local MCP access

Open **Settings** and choose **Enable read-only MCP**, then **Copy MCP
configuration**. Merge the generated `mcpServers.pathchord` entry into
your local agent configuration and reconnect. The packaged CLI runs
`mcp-stdio` over a private desktop endpoint. No network port opens.
Other processes with access to the same OS account can also use this grant.

Call `get_status` without arguments. Missing observations return `null`.
Choose **Disable MCP** to revoke access. Hiding to the tray keeps the
connection available. **Quit** ends desktop access and stops desktop-owned
Ingress. An independently installed service keeps its own lifetime.
If the agent reports that the desktop is unavailable, reopen the desktop,
check the setting and reconnect.

### Remote MCP access

In **Settings → Remote MCP**, locate the private client directory. Put the
PEM certificate chain in `mcp-cert.pem` and its unencrypted PKCS#8 key in
`mcp-key.pem` there. Restrict access to the desktop account. Choose a
specific local IP and port such as `192.168.1.100:9843`. Use a certificate
valid for that IP and a CA trusted by the agent. Restrict firewall access to
the required clients. Start the listener and connect a native Streamable HTTP
client to the displayed URL. Browser origins are rejected.

- For automation, issue a **New read-only token** or **New node management
  token**. Store the one-time value in the agent's credential store. Send
  `Authorization: Bearer <token>` on every request. Tokens last one hour.
  Rotation replaces a token immediately. Stopping the listener or quitting
  clears all desktop-issued tokens. Start the listener again after restarting.
- A node management token grants `status:read` and `nodes:write` without
  per-call confirmation. With desktop-owned Ingress, use `get_status` to
  obtain the generation. Supply `generation` and a unique `request_key` to
  `probe_nodes` or `set_node_preference`. Retry the same operation with the
  same key. Probes require a configured policy. A preference takes an eligible
  `node_id` or `null` to clear. The preference applies to the running process.
- For interactive authorization, configure your issuer to require authorization
  code with PKCE S256, use the displayed HTTPS URL as audience, and allow
  introspection of access tokens only. Create private `mcp-oauth.json` in the
  same directory before starting the listener. Replace the placeholders.

```json
{
  "issuer": "https://accounts.example",
  "introspection_endpoint": "https://accounts.example/introspect",
  "resource_client_id": "pathchord-desktop",
  "resource_secret": "<resource-client-secret>",
  "grants": [
    {"client_id": "agent", "subject": "operator", "nodes_write": false}
  ]
}
```

The issuer must publish authorization server metadata and support authenticated
token introspection. Match the client and subject exactly. Require `status:read`.
Node changes also require both `nodes_write` and `nodes:write`. Revoke tokens
at the issuer. Restart the listener after editing local grants.

For HTTP 401, check the token lifetime, audience and issuer. For HTTP 403,
check permissions and process ownership. For HTTP 503, check the private
`mcp-audit.jsonl` log. If it exceeds 8 MiB, stop the listener and archive
the file privately before restarting.

### MCP permissions and recovery

Use **Local permissions** or **Custom token** to grant individual scopes.
Allow only the operations the agent needs. **Ask before applying** queues a
one-time review. Inspect **MCP approvals and recovery** and choose **Refresh
requests**. After approval, retry the identical call with its original key
within five minutes. Rejection or a changed proposal requires another review.
An agent cannot grant itself access. Never paste a token into a prompt.
Use **Audit history** for recent outcomes. See the
[scope matrix](../../openspec/specs/ingress-control-plane/spec.md#requirement-mcp-scope-mapping).

1. Call `get_capabilities` after changing profiles or starting Ingress. For
   route simulation, `explain_route` uses the static profile with configured
   candidates considered ready. Use Session and Path observations to check
   actual reachability.
2. Use `begin_transaction` and save the draft ID. Use `stage_resource` with
   a zero-based index and `insert`, `replace` or `delete`. Supply one complete
   resource, or `null` for deletion. This covers Listener, DNSPolicy, ordered
   rules, Transit Proxy, Subscription, GeoData and Egress changes. Download
   GeoData first and use the returned reference. Review Egress keys locally
   against an independent source. Never accept a key on first use.
3. Run `validate_config` and `preview_changes`. A draft expires after 15
   minutes. Use `discard_transaction` to abandon it. For a private backup,
   call `create_snapshot` and retain the opaque ID for `restore_snapshot`.
   Use the same client and profile for restoration.
4. Call `commit_transaction` with a unique `request_key`. Changes returning
   `pending` require `confirm_transaction` with the exact `transaction` and
   `generation` after checking connectivity. This also applies to service
   control and system proxy changes. The 120 seconds start before application.
   Use `rollback_transaction` or **Roll back now** to undo early. If the
   connection fails, leave the local supervisor running. It restores the
   previous state automatically. Quit rolls back before stopping owned Ingress.

Do not retry an uncertain outcome with a new key. Check current state and
audit history. If a separate editor changed the profile, preserve that work
and resolve the conflict locally before retrying recovery. Keep the private
journal and receipts together. Actions requiring elevated capture or unavailable
interactive approval are denied. Profile deletion removes the catalog entry
and leaves private files for local cleanup.

### Install an independent MCP service

A separate service uses its own directory, listener, grants and Ingress.
Prepare the certificate and key there as described above. Use a separate
port from the desktop. The service cannot display approval prompts.

- Linux desktop packages supply a systemd user unit. Create
  `~/.local/share/pathchord-mcp` with mode `0700`. The default bind is
  `127.0.0.1:9843`. Use `systemctl --user edit pathchord-mcp` to override
  the command if needed. Run `systemctl --user daemon-reload` and
  `systemctl --user enable --now pathchord-mcp`. Stop and disable it with
  `systemctl --user disable --now pathchord-mcp`.
- On Windows use a protected installation directory containing the desktop
  binary and both packaged sidecars. Prepare a dedicated state directory
  accessible only to administrators, SYSTEM and LocalService. Grant
  LocalService Modify there and Read and Execute on the binaries. In an
  elevated PowerShell from the repository root, run the following command.

```powershell
.\packaging\windows\install-mcp.ps1 -Executable 'C:\PathChord\pathchord-desktop.exe' -StateDirectory 'C:\ProgramData\PathChordMcp' -Listen '127.0.0.1:9843'
```

Use `Stop-Service PathChordMcp` and `sc.exe delete PathChordMcp` to remove
the Windows service. Neither service is installed by enabling desktop MCP.
The optional `start-ingress` marker in the service directory starts the
selected profile at service startup.

To authorize a service client, run the following example under the service
account or an administrator with access to the private directory. On Windows,
substitute the absolute state directory and use the packaged CLI. Protect
stdout because it contains the bearer credential.

```sh
pathchordctl mcp-grant "$HOME/.local/share/pathchord-mcp" --scope profiles:read --scope diagnostics:run
```

The grant file contains a verifier. To revoke immediately, remove
`mcp-grant-<id>.json` in the private directory. For rotation, issue a new
grant, update the agent and revoke the old grant. For OAuth, set the
client grant's optional `access` object with `scopes` and `review` arrays
instead of the node shortcut. Only scopes also present on the token apply.
A service rejects changes needing approval. Use the desktop for enrollment.

### Console connection status

Use the authentication panel to connect. The Console scopes navigation by
role and permissions. Older services lacking discovery show status only.
Check each failed panel's last successful refresh and retry it as needed.
An interrupted event stream shows a warning until snapshots recover. Only
observed connection evidence can establish the route taken by a flow.

## Build the Android debug host

Use JDK 21, the repository Rust toolchain and an Android SDK with command-line
tools and platform tools on PATH. Set `ANDROID_HOME` to that SDK. Run from the
repository root. The native build must precede APK assembly.

```sh
sdkmanager 'platforms;android-37.2' 'build-tools;37.0.0' 'ndk;30.0.16248370'
rustup target add aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk --locked --version 4.1.2
scripts/build-android.sh
android/gradlew -p android :app:assembleDebug :app:assembleDebugAndroidTest
python3 android/check-apk.py
```

Run `android/smoke-test.sh emulator-5554` on a disposable Android 9 or newer
x86_64 emulator, substituting its serial. The script installs the debug and test
APKs, changes test VPN consent and resets consent to the system default on exit.

For manual checks, install `android/app/build/outputs/apk/debug/app-debug.apk`
on a dedicated test device. Open PathChord Debug, start it and approve Android
VPN consent. The VPN captures IPv4 and IPv6 traffic from other apps. First launch
uses the [public TUN example](../../examples/ingress-tun.yaml), with direct
forwarding and DNS sent to `9.9.9.9:53`. This profile provides no encrypted
Egress tunnel. Stop from the notification. Uninstalling
`org.pathchord.android.debug` removes local debug state.

### Use the Android client

Select a profile and tap **Edit profile**. Switch between **Fields** and
**YAML** or add a subscription. YAML may display private URLs and formatting
removes comments. Keep the fixed TUN settings, choose **Validate and review**,
verify the Egress fingerprints and **Save a copy**. The copy keeps local rules
and geographic data. The original and running VPN remain unchanged.
Apply the copy separately or switch back to the original.

The interface follows the system theme and supports English and Simplified
Chinese. Navigation moves from the bottom to the side on wide screens.
On wide screens **Overview** keeps the VPN controls, profile and connection
counts in one column and traffic and active connections in the other.
Scroll the connection list independently. Narrow windows and larger font
settings can switch the layout back to one column. The peak label in the
wide chart shows the highest upload or download rate in the visible window.
Tap the profile or app coverage row to change that selection.
The top-right shortcut opens **Data** for the requested network mode.

1. Open **Settings → Profiles** and select **Import YAML file**. Choose one self-contained
   multi-document YAML file up to 4 MiB. Start from the [TUN example](../../examples/ingress-tun.yaml).
   Keep its single TCP and UDP listener, address and MTU. Include a DNS policy.
   Omit host paths, Web Gateway settings, geodata files, subscription disk caches
   and external credential references. The app rejects those resources.
2. For an Egress route, set a unique `IngressService.spec.ingressId` in the
   profile. Choose **Generate identity** once and use **Copy fingerprint** to copy the public fingerprint.
   Follow [enrollment](#ingress-and-egress-enrollment) on each Egress using this
   ID and fingerprint. Verify the Egress ID and public key independently before
   using the profile. Direct and ordinary Proxy profiles need no Egress identity.
3. In **Settings → Apps**, choose all apps, only selected apps, or all except selected apps.
   PathChord always excludes itself. Start the VPN or apply the change and
   approve Android consent. Review the target profile, app scope and ordered rule changes before a restart. A replacement briefly interrupts capture.
4. Check **Overview** for the running profile, network, Sessions, ready Paths,
   traffic and active connections. **Nodes** refreshes configured subscriptions.
   A preference affects eligible new ordinary Proxy flows. Latency checks
   require an enabled node probe policy. Preferences and fetched nodes reset
   when the service restarts. A change of physical network keeps the VPN
   and TUN running.

If activation fails, check the running profile on **Overview**. A previous
selection can remain saved even if the VPN could not be restored. Resolve
missing apps before retrying. Loss of a Keystore key requires explicit
recovery or re-enrollment. Uninstalling clears the app identity and profiles.
Stop the VPN before replacing an installation. A signed in-place upgrade with
the same app ID and key preserves private data.

While the VPN is active, **Overview** plots upload and download rates from
successive application payload counters for up to 30 seconds. Returning to
the page starts a new sample window. The totals remain cumulative for
the running VPN. **Nodes** lets you filter by node name or protocol.

Switching tabs changes which statistics the app reads. **Overview** and
**Nodes** request a management snapshot. **Data** reads per-network counters.
**Profiles** and **Apps** skip both reads. Leaving the screen stops UI
sampling. Configured subscription refreshes still run while the VPN is
active. If no eligible network is available, scheduled probes pause and
resume without replaying missed batches.

### Choose Android exits by app and destination

Select the profile and open **Routes**. VPN application lists decide which apps are captured. For captured traffic, add up to 128 local rules per profile. Put specific rules first. For example, select an app and TCP port 443 and choose an Egress. Its Session still selects Paths automatically. Selecting an ordinary proxy node or group uses that proxy as the exit. Direct and Reject are also available.

Enabled rules match in order. Conditions across fields must all match and alternatives within a field are interchangeable. The first match wins even if its exit fails. Unmatched flows use the profile. On Android 10 or newer an app condition needs a known owner and must include every visible package sharing that UID. Android 9 supports destination rules only. Hostname and GeoSite matching require an unambiguous live DNS observation in this VPN. Cached or encrypted DNS can leave the name unknown. Import GeoIP and GeoSite files locally before using their sets. Add a final Reject rule if unknown traffic must be blocked.

Restart the VPN to activate saved changes. Match counters cover this run and include failed attempts. Device rules and imported databases stay outside the portable YAML.

### Choose an Android network mode

Open **Data**. The requested mode is saved on this device for all profiles.
Choose a mode, review the cost warning and switch on **I allow cellular use
for this mode** for any optional mode. Select **Apply network settings**.
With the VPN running, compare **Requested** and **Effective** and check the
state of each Egress. **Return to system default** releases additional cellular
requests. Android can still select cellular as its default network.

| Mode | When to use it | Cellular cost |
|---|---|---|
| System default | Follow Android and avoid a second network request. This is the initial setting. | Android can route all traffic over cellular. |
| Cold standby | Prefer Wi-Fi and request cellular after Wi-Fi becomes unavailable. | No proactive cellular maintenance while Wi-Fi is eligible. An outage can move the rest of a transfer to cellular. |
| Hot standby | Keep a restricted cellular reserve for compatible Egress Sessions. | Authentication and liveness consume data and power even when idle. Promotion enables payload in both directions. |
| Aggregation | Let eligible Paths use both networks for ordinary traffic. | Cellular may carry substantial uploads and downloads even with Wi-Fi available. |

Both standby modes prefer stable Wi-Fi again on its return. Android or the
carrier may deny simultaneous connectivity. An unsupported peer, a Path ceiling
or a network restriction can prevent creation of a reserve. Check **Data**
before relying on standby. A surviving Path, promoted reserve or timely
[Session recovery](observability.md#diagnose-a-temporary-transport-gap) can
preserve existing Egress Streams. Applications can time out sooner. Direct and
ordinary Proxy connections may require a retry after handoff.

### Control Android data charges

Leave **Allow roaming** off to exclude networks reported as roaming.
**Suppress optional copies on cellular** is on by default. Primary traffic,
ordinary retransmissions and necessary control still consume data. When a
peer cannot enforce a per-Path restriction, the Session may have to disable
copies entirely or exclude that Path.

Enter a positive whole number under **Metered allowance in bytes** and apply
the settings. For example, `1000000000` sets a decimal 1 GB limit. An empty
field removes the limit. The allowance includes observed uploads, downloads,
retries and background traffic on all networks Android marks metered,
including metered Wi-Fi. It survives a restart and profile change. When the
allowance runs out, choose an eligible unmetered network, increase the limit
or confirm **Reset**. A reset affects every profile and can
resume metered traffic immediately.

**Overview** shows application payload. **Data** shows transport traffic by
network generation. These values measure different layers. Bytes already in
flight can cross the threshold, a crash can leave reserved bytes charged, and
radio overhead or system traffic can change your bill. Check your carrier's
usage records before relying on the remaining balance. If accounting is
unavailable, check device storage and recheck **Data** before retrying.

## Migrate daemon startup arguments

Before upgrading, move startup options into the selected `IngressService` or
`EgressService`. Preserve existing state and credentials. Keep TLS identity
and authorization database paths for TLS deployments. For a Noise deployment,
follow the [TLS enrollment procedure](#tls-13-v2-enrollment) before restarting.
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

## Local explicit proxy

Build the executable and run the direct-routing example:

```sh
cargo build --locked --release --bin pathchord-ingressd --bin pathchord-egressd --bin pathchordctl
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

## Linux transparent and TUN listeners

The [`ingress-tproxy.yaml`](../../examples/ingress-tproxy.yaml) example starts
Linux TPROXY TCP/UDP interception on `0.0.0.0:15001`, using packet mark `1` and
policy-routing table `100`. The host packet-filter rules that send traffic to
the listener and apply the mark remain administrator-owned; they MUST use the
same bind address, mark, and route table. PathChord owns only the matching
policy-routing objects and removes only objects that still match its journal.
The service requires the privileges needed to create transparent sockets and
manage those routes, such as root or the equivalent `CAP_NET_ADMIN` and
`CAP_NET_RAW` capability set.

The [`ingress-tproxy-ebpf.yaml`](../../examples/ingress-tproxy-ebpf.yaml)
example selects `backend: ebpf` and attaches a small Linux TC classifier to the
administrator-selected `lan0` ingress interface. It marks only TCP/UDP packets
for the existing TPROXY policy route; the transparent listener, original-target
handling, UDP associations, and Path/Session policy remain in userspace. The
eBPF backend requires `clang` at build time and `bpftool`, `tc`, BPF/BTF kernel
support, and privileged network administration at runtime. It is intentionally
interface-bound and requires `allowedSources`; use the ordinary TPROXY backend
when the host cannot provide those capabilities.

For managed delivery, start with [the gateway example](../../examples/ingress-kernel-routing.yaml).
Set the LAN interface, source ranges, fixed port, unused mark and route table.
The example permits NTP to documentation addresses and rejects other ordinary
flows. Replace those addresses and configure your proxy policy before deployment.
A bare address in `allowedSources`, `sourceNetworks`, `targetNetworks` or
`targetHosts` denotes a single host (`/32` or `/128`). Keep domain and IP
alternatives in one `targetHosts` list. Separate match fields must all match.

With `kernelRouting: true`, both backends require nftables with TPROXY, FIB,
conntrack and UDP timeout support. The default backend requires no BPF tools.
Use `backend: ebpf` for the bundled TC classifier. Provide forwarding,
return routes or NAT and firewall protection for the listener port. From a
console, remove overlapping delivery rules before starting Ingress. Inspect
`kernel_routing.direct_packets` and `kernel_routing.intercepted_packets` in
the listener list after a test connection. Counters reset on table replacement.
Stop Ingress before reverting to administrator rules. If cleanup reports a
conflict, compare the private platform journal with `nft -a list ruleset`
before removing any objects manually.

The [`ingress-tun.yaml`](../../examples/ingress-tun.yaml) example creates a
`PathChord` TUN interface at `198.18.0.1/30` with MTU 1500 and carries TCP and
UDP packets through the same policy and fallback route. The account running
Ingress needs permission to create and configure the TUN device. Add the
desired host routes to the interface and preserve the documented protected
endpoint bypasses before directing host traffic into it. FreeBSD rejects both
transparent and TUN listeners; TUN support is available on Windows through its
native adapter.

Start either example explicitly so a privileged configuration is never picked
up accidentally from the account default:

```sh
sudo ./target/release/pathchord-ingressd --config examples/ingress-tproxy.yaml
sudo ./target/release/pathchord-ingressd --config examples/ingress-tun.yaml
```

TPROXY and TUN listeners accept IP flows, so routing matches the original IP
address, port, protocol, and available process metadata. Domain-only policy
conditions do not match a flow whose original packet contains no hostname.

Unsupported Transit protocols and parameters remain visible as typed node
diagnostics until their native PathChord adapters are implemented. PathChord
does not start or embed an external proxy process as a compatibility backend.
See the [Transit Proxy contract](../../openspec/specs/transit-proxies/spec.md).

## Ingress and Egress enrollment

Generate a private identity on each corresponding machine. Keep each file
local to its owner. Exchange only the printed fingerprints over a trusted
channel and preserve their case.

```sh
pathchordctl keygen --identity-file ingress.key.json
pathchordctl keygen --identity-file egress.key.json
```

Save this resource as `egress.yaml` and start Egress in its own terminal.
The Unix control socket is local to Egress. Use `spec.binds` for multiple listeners.

```yaml
# pathchord-check: egress
apiVersion: pathchord.io/v1
kind: EgressService
metadata: {name: exit}
spec:
  bind: 127.0.0.1:9443
  identity: egress.key.json
  authorizationDb: authorizations.db
  controlSocket: /tmp/pathchord-egress.sock
```

```sh
pathchord-egressd --config egress.yaml
```

Use one Ingress `Egress` resource with an ordered `spec.endpoints` list for
different IPv4, IPv6, hostname, or port candidates; all entries use the same
verified Egress ID and public-key fingerprint. For a single endpoint, set one `spec.bind`
on Egress and use `spec.host` and `spec.port` in the Ingress `Egress` resource.

On Egress, enroll the independently verified Ingress public-key fingerprint. The CLI
reads the Egress ID and current authorization generation from the selected
service. Explicit `--egress-id` and `--expected-generation` remain available.
Review a generation conflict before retrying. Revocation and deletion prompt
for confirmation. Use `--yes` for unattended operations.
After an uncertain response, inspect the resource or repeat the original mutation
with the same arguments, the reported socket, and `--retry-request REQUEST_ID:GENERATION`.
The retry uses the original idempotency key and generation precondition.

```sh
pathchordctl --socket /tmp/pathchord-egress.sock enroll add \
  --ingress-id local-ingress --public-key INGRESS_FINGERPRINT
```

On Ingress, copy [ingress-egress.yaml](../../examples/ingress-egress.yaml) to
`ingress.yaml` and replace `REPLACE_WITH_EGRESS_PUBLIC_KEY` with the independently
verified Egress public-key fingerprint. For the loopback Egress above, keep only the
`127.0.0.1:9443` endpoint. For separate machines, configure a reachable Egress
bind and matching endpoint, keeping the same Egress ID and verified fingerprint.
Validate the complete file and start Ingress in its own terminal.

```sh
pathchordctl --config ingress.yaml config validate
pathchord-ingressd --socket /tmp/pathchord-ingress.sock \
  --identity ingress.key.json \
  --config ingress.yaml
```

In another terminal, check Ingress status on the Ingress host and list
enrollments on the Egress host.

```sh
pathchordctl --socket /tmp/pathchord-ingress.sock get status
pathchordctl --socket /tmp/pathchord-egress.sock get enrollments
pathchordctl --socket /tmp/pathchord-egress.sock describe enrollment local-ingress
```

The example's `direct-path` is a direct transport to the authenticated Egress.
Replacing it with an HTTP, HTTPS, SOCKS5, or Shadowsocks Transit
changes the transport while preserving the end-to-end TLS and enrollment
contracts. UDP flows through an Egress require its UDP capability and a TCP
Transit Path; ordinary third-party UDP routing additionally requires native
UDP support from the selected node.

### Pair by file or terminal QR

On Ingress, use the existing private identity and effective Ingress ID to
generate a public request. These examples use the identities and local
control endpoints above. Choose a new path for each file export.

```sh
pathchordctl identity request --ingress-id local-ingress --identity-file ingress.key.json --file request.json
pathchordctl identity request --ingress-id local-ingress --identity-file ingress.key.json --qr
```

Transfer only `request.json` to the Egress administrator. Independently
verify the selected Egress, device ID and full fingerprint before confirming
in an interactive terminal. Replace the example address with a reachable
endpoint. Repeat `--endpoint` in preference order and bracket IPv6 addresses.

```sh
pathchordctl --socket /tmp/pathchord-egress.sock enroll add --request-file request.json
pathchordctl --socket /tmp/pathchord-egress.sock enroll export --endpoint exit.example.org:7443 --qr
pathchordctl --socket /tmp/pathchord-egress.sock enroll export --endpoint exit.example.org:7443 --file connection.json
```

Use `--ascii` for terminals without Unicode blocks and `--invert` for a
dark background. Use a monospaced font and avoid wrapping. Enlarge a narrow
terminal or export a file. You can export the connection card first. Scanning
alone grants no access. The card contains no private key.

In Android Profiles, display a device request, read a QR image or import the
card. Independently verify the server fingerprint and endpoints. Review the
new profile's routing scope, save it and start the VPN separately. Check
connectivity with the status commands above after enrollment.

If the camera cannot open or the photo is unreadable, keep the same
request. Choose **Open QR image** for a saved picture, **Import connection
file** for the public JSON, or **Enter manually** for the ID, fingerprint,
host and port. Compare the full fingerprint via a separate trusted channel.
Cancel a conflicting import and ask the administrator to verify the change.
A saved card or a running VPN alone does not confirm authorization. Check
for an active Session and ready Paths at the selected Egress.

For rotation, stage the new fingerprint as described below. Use
`describe enrollment local-ingress` to inspect active Sessions under that
fingerprint. Forcing promotion before it connects interrupts old connections.
To abandon the change, run the following command. This closes any Sessions
using the staged fingerprint.

```sh
pathchordctl --socket /tmp/pathchord-egress.sock enroll cancel-key --ingress-id local-ingress
```

### Optional remote invitations

Set `bind`, `tokenFile`, `protectedTransport: true` and `pairingExchangeUrl`
(such as `https://pair.example.org`) in EgressService `spec.web`. Use at least
32 bytes for the token. Configure a trusted HTTPS reverse proxy first. The
transport assertion alone does not enable TLS. Publish only
`POST /api/v1/pairing/submit` and `POST /api/v1/pairing/receipt`, keep
administration private and disable body logging. Restart Egress and use a
private terminal.

```sh
pathchordctl --socket /tmp/pathchord-egress.sock enroll invite --endpoint exit.example.org:7443 --qr
```

The invitation contains a single-use credential. Disable terminal recording
and avoid screenshots, redirection and shared scrollback. Verify the HTTPS
origin on Android before submitting. Independently verify the pending device
fingerprint in the Egress Console before approving or rejecting. Invitations
expire ten minutes after issuance. Issue a new one after cancellation or expiry.

### Submit an invitation from the desktop

1. Stop the desktop-owned service or detach from the independent service.
   Open **Profiles** and choose **Paste card or invitation**. If you have
   a private QR image, use **QR code options** → **Open QR image**.
   Avoid saving or sharing screenshots of invitations. Treat the invitation
   as private and clear clipboard history after pasting. Keep the client
   open until approval. Opening the review sends no request.
2. Verify the HTTPS origin separately from the Egress ID, data endpoints
   and full Egress fingerprint. Compare the local device ID and fingerprint
   with the administrator. Confirm the review and choose **Submit request**.
3. Have the administrator verify both device fields under **Devices** in
   the Egress Console and approve the pending request. Choose **Check
   approval**. Retry a failed status check in the same dialog. If submission
   itself was interrupted, check the outcome with the administrator before
   requesting another invitation.
4. After approval choose **Save and select**, then start the profile explicitly.
   Closing the review discards the local receipt. The administrator can
   still see and cancel an outstanding request on Egress. A rejected,
   cancelled or expired invitation cannot save a profile.

### TLS 1.3 v2 enrollment

`pathchordctl keygen` writes the `PATHCHORD-IDENTITY-V2` header, a self-signed
ML-DSA-65 PEM certificate and its PKCS#8 PEM private key. The same format
applies to package paths ending in `.key.json`. Keep the file private
(Unix mode `0600`). The printed value and the JSON `public_key` field contain
the unpadded base64url SHA-256 digest of the 1,952 raw public-key bytes.

Upgrade both roles together. To replace a Noise test installation, stop both
services, generate fresh identities at unused paths, select a new
`authorizationDb`, update both identity paths and the Egress `publicKey`,
remove obsolete `nextPublicKey` and `previousIdentityFingerprint` values,
then start Egress and enroll the new Ingress fingerprint before starting
Ingress. Keep the old files separate. Existing TLS v2 identities remain usable.
A subscription cache without a matching durable receipt requires a successful
refresh before its nodes can serve traffic.

To [rotate credentials](../../openspec/specs/configuration/spec.md#tls-v2-identity-and-credential-rotation),
generate the replacement at an unused path and independently verify its fingerprint.

- **Ingress** — On Egress, run `pathchordctl --socket /tmp/pathchord-egress.sock enroll stage-key --ingress-id local-ingress --public-key NEXT_FINGERPRINT`.
  Restart Ingress with the new identity and verify connectivity. On Egress, run
  `pathchordctl --socket /tmp/pathchord-egress.sock enroll promote-key --ingress-id local-ingress`.
  Promotion withdraws the old fingerprint and terminates the Sessions it authenticated.
- **Egress** — Set `nextPublicKey` on the Ingress `Egress` resource and restart Ingress.
  Set `EgressService.spec.previousIdentityFingerprint` to the old fingerprint and restart
  Egress with its new identity. Verify connectivity, remove the previous fingerprint
  field, then move the new fingerprint to `publicKey`, remove `nextPublicKey` and restart Ingress.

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

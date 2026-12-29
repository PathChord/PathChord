# PathChord Desktop client for Windows and Linux

**English** | [简体中文](desktop.zh-CN.md)

[Deployment and local operation](deployment.md) · [MCP access and permissions](mcp.md) · [Ingress and Egress enrollment](enrollment.md)

Choose **Ingress** for the Windows or Linux desktop, or **Egress** for the
remote host. Windows Setup installs PathChord for the current user. Leave
system service registration unchecked for normal desktop use. Only the
optional machine component requires UAC approval. It uses manual startup.
Launch **PathChord**, start the local service.

On Linux the Ingress package includes the application menu entry. Install
GTK 3 and WebKitGTK 4.1 for the GUI and an AppIndicator implementation for
the tray. The daemon and CLI work without these libraries or a graphical
session. Remove an older standalone desktop package before installing the
combined Ingress package if the package manager reports a conflict.

In the run summary, choose **Setup** for a Windows installer, for example
`pathchord-<version>-windows-x86_64-ingress-setup.exe`. Linux installers
appear under **Native packages**. Verify the downloaded file against
`SHA256SUMS`. Ignore intermediate files starting with `internal-`.

A stable version looks like `0.4.2`. A test build such as
`0.4.2-nightly.20260615.123` includes the UTC date and run ID. For issue
reports, copy the full version with its short commit hash from **Settings →
About PathChord** or `pathchordctl --version`.

For portable use, select one archive by OS and CPU architecture, such as
`pathchord-<version>-windows-x86_64-portable.zip` or
`pathchord-<version>-linux-aarch64-portable.tar.gz`. Extract the whole directory.
Both daemons share one `pathchordctl`. Start only the desired role. Keep
the GUI alongside these binaries on Windows and Linux x86_64 or aarch64.
The Linux portable GUI requires glibc. Use the native APK on Alpine.
Extraction does not register services or create shortcuts.

## Build from source

The desktop client for Windows and Linux uses local control endpoints.
Install the platform build prerequisites for Tauri 2, Node.js and npm. Build
both companion executables and the desktop package on the target platform
from the repository root. Linux requires the development libraries for
WebKitGTK 4.1, GTK 3 and AppIndicator. Skip this step on headless hosts.

```sh
cargo build --locked --release -p pathchord-ingressd --bin pathchord-ingressd
cargo build --locked --release -p pathchordctl --bin pathchordctl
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

## Configuration directory

**Configuration** shows the current private directory, device ID and saved
resource counts. Rules include disabled entries. Manual nodes exclude nodes
fetched from subscriptions. Open **Subscriptions** to add or refresh a provider.
Resource display names support Unicode and spaces, up to 256 UTF-8 bytes.
Use distinct names within a kind and namespace. Renaming in the visual
editor preserves the ID, references, private fields and cache path.
For Egress, enter the exact **Egress ID** from the server and use **Local
alias (optional)** for a friendly name. Verify the ID and fingerprint
independently. Rules show the name and store the reference by ID.

In **Add subscription**, enter a display name and an HTTP or HTTPS URL.
The desktop generates a resource ID when the name cannot serve as one.
Leave the masked URL blank when editing to keep it.
Use **Show subscription URL** only in private.

With local Ingress stopped, saving a new subscription URL in **Subscriptions**
fetches nodes once. For an existing subscription, choose **Refresh provider**.
Expand **Cached nodes** to see names and protocols, or search across providers
in **Nodes**. Opening either page reads local data without contacting providers.
Health stays unknown until Ingress is running. Expand **Provided nodes** while
running to see live observations.

New subscriptions default to a private, 24-hour cache in `state/subscriptions/`.
Save an existing uncached subscription to enable caching. A failed refresh
leaves the last verified snapshot available until expiry. If the cache is
missing, expired or rejected, check the URL and refresh again.

Choose **Choose directory** and select an empty folder or a trusted PathChord
desktop directory. Check the destination device ID and resource counts before
confirming. If the settings, preferences or device key change during review,
select the directory again. A new folder starts with direct fallback
and its own device key. Enroll each device separately. On Unix the client makes
an empty folder private (0700). Each directory owns its own subscriptions,
credentials, state and `config/managed.yaml`. Do not share the directory or
point the desktop at an independent daemon's YAML tree.

Switching restarts a running local Ingress and closes active connections.
Stopped services stay stopped. Enable TUN capture separately. On startup failure
the desktop attempts to restart the previous service. Detach an independent
service before switching. Use **Use default directory** to return to the
application directory. The last successful UI selection is remembered.

For a one-time override, quit the client and launch it with `--config-dir`
or `-C`. Use an absolute path to a new or private desktop directory.
If a remembered directory is unavailable, specify a valid directory explicitly.

```sh
pathchord-desktop --config-dir "$HOME/.local/share/pathchord-work"
```

## Connect and manage resources

- If an independent Ingress is detected, review the endpoint and selected
  configuration source, then choose **Attach read-only**. Closing the client
  leaves that service running. Check account and endpoint permissions on denial.
- Choose **Start local service** on **Overview** to start the local
  service. Configure individual applications with the displayed address.
  Listeners can be ready with no Session. Launch at login opens only the client.
- Use **Configuration → Import YAML** to replace the local graph with self-contained YAML.
  Independently verify Egress fingerprints and addresses. Use explicit
  loopback listeners. The client manages service paths and identity, so omit
  IngressService, external credential references and geodata files. Refresh
  configured subscriptions under **Subscriptions**.
- In **Egress**, use **Copy request JSON** to send the public device request
  to the administrator. Use **Paste card or invitation** for the returned
  JSON, or **Open card or invitation** for a connection file. Verify the full
  fingerprint separately before saving. Adding a server preserves routes and subscriptions.
  Existing selectors may match it. Review **Routes** and start Ingress if stopped.
- For a public card received as an image, paste a screenshot with Ctrl+V
  on **Egress** or choose **QR code options** → **Open QR image**.
  Use a PNG or JPEG up to 8 MiB, at most 4096 pixels per side and
  4096 × 2160 pixels in total. Crop around one complete code with its
  margin. Decoding runs locally. Only **Scan with camera** requires
  WebView camera support. No camera is required for file or paste input.
- Under **Configuration → Local settings**, open **Listeners**, **DNS settings**,
  **TUN adapter** (Linux and Windows) or **Path scheduling**. Each page edits
  one resource type and validates the entire directory before saving.
  The listener and DNS counts also open their settings pages.
- Choose **Configuration → Advanced settings**. Use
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
  On startup failure the client attempts to restore the old settings and restart.
  If recovery is incomplete, check the settings, port conflicts and service status.
  While stopped, **Save settings** takes effect on next start. Independent services
  remain read-only.

## Inspect traffic and edit routes

- **Overview** and **Traffic** show payload totals and the last 30 seconds of
  rates. **Traffic** lists active routes and routing decisions, including
  decisions followed by failed connections.
- Under **Nodes**, filter by health, search by name, protocol or source and
  sort by latency. **Prefer** affects future eligible ordinary proxy flows in
  this process. To probe, add **Node probes** in the editor, supply
  a trusted target, save and choose **Probe nodes**.
- **Routes** opens the visual editor. Drag rules of the same kind or move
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

## Select interfaces and capture traffic

- Stop the local service before choosing primary and secondary interfaces under
  **Settings → Egress network selection**. Cold standby switches on loss of the
  primary address, hot standby maintains a reserve Path and aggregation requires
  multiple usable Paths. Both links may incur charges. Source binding depends on
  host routing and name resolution uses system DNS. Choose **System** to reset.
- In **Configuration → TUN adapter**, add a TUN with the default PathChord name,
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
- **Routes** edits rules for local Ingress only. Copy drafts before reloading
  after a conflict. Check reload status after saving. **Quit** asks to stop
  an owned service. Closing hides the window when a tray is available.
- Windows offers system proxy activation only for a matching interactive
  account and pipe caller. Choose **Check settings** to verify the owner and
  current effect before confirming the listener. Background refresh does
  not verify the Windows account. A restoration journal without an owner
  is retained and blocks reactivation. Check
  proxy settings and environment variables under the original account.
  Use manual proxy addresses on other platforms.

## Console connection status

Use the authentication panel to connect. The Console scopes navigation by
role and permissions. Older services lacking discovery show status only.
Check each failed panel's last successful refresh and retry it as needed.
An interrupted event stream shows a warning until snapshots recover. Only
observed connection evidence can establish the route taken by a flow.

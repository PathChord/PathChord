# MCP access and permissions

**English** | [简体中文](mcp.zh-CN.md)

[Deployment and local operation](deployment.md) · [Desktop client for Windows and Linux](desktop.md)

## Local MCP access

Open **Settings** and choose **Enable MCP**, then **Copy MCP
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

## Remote MCP access

In **Settings → Remote MCP**, choose a specific local IP and port.

- For local HTTPS access, enter `127.0.0.1:9843` or `[::1]:9843`. Omit
  `Authorization` to use `status:read` without a key. Any process that can
  reach the loopback listener, including other users on the machine, can read
  status. Do not forward this port. Prefer local stdio on shared machines.
- To connect from another machine, bind a LAN address such as
  `192.168.1.100:9843`. Every client needs a pre-shared key on this listener,
  even when connecting from the same machine.

Choose **Generate certificate** to prepare a self-signed certificate without
listening. **Start Remote MCP** also generates one if both files are absent.
The certificate covers the chosen IP for one year. Use **View certificate** to inspect or
copy it, or **Download certificate** to save a new public PEM file. Verify
the certificate independently before configuring trust in the agent.

The private directory holds the PEM chain in `mcp-cert.pem` and its unencrypted
PKCS#8 key in `mcp-key.pem`. Keep the key private. Existing pairs are reused.
For a different IP or an expired certificate, provision a matching trusted
pair while stopped. A missing half of a pair must be repaired manually.
Restrict firewall access to the required clients. Use a native Streamable
HTTP client with the displayed URL. Browser origins are rejected.

To give a local client additional permissions or authorize a network client,
issue a separate pre-shared key for that client.

- Choose **New read-only key** or **New node management key**. Save the value
  shown once in the agent's credential store. Send
  `Authorization: Bearer <key>` on every request. Desktop keys stay valid
  until revoked or rotated, or until you stop the listener or quit. Issue
  new keys after restarting the listener.
- A node management key grants `status:read` and `nodes:write` without
  per-call confirmation. With desktop-owned Ingress, use `get_status` to
  obtain the generation. Supply `generation` and a unique `request_key` to
  `probe_nodes` or `set_node_preference`. Retry the same operation with the
  same key. Probes require a configured policy. A preference takes an eligible
  `node_id` or `null` to clear. The preference applies to the running process.

If upgrading from OAuth, remove the old Bearer header from local read-only
clients and replace it with a pre-shared key for other clients. The host
ignores `mcp-oauth.json` and leaves it on disk. Retire unused issuer
credentials and remove the obsolete file after migration.

For HTTP 401, check that the agent sends a single current key. An invalid
key fails even on loopback. For HTTP 403, check permissions and process
ownership. For HTTP 503, check the private
`mcp-audit.jsonl` log. If it exceeds 8 MiB, stop the listener and archive
the file privately before restarting.

## MCP permissions and recovery

Use **Local permissions** or **Custom key** to grant individual scopes.
Allow only the operations the agent needs. **Ask before applying** queues a
one-time review. Inspect **MCP approvals and recovery** and choose **Refresh
requests**. After approval, retry the identical call with its original key
within five minutes. Rejection or a changed proposal requires another review.
An agent cannot grant itself access. Never paste a key into a prompt.
Use **Audit history** for recent outcomes. See the
[scope matrix](../../openspec/specs/ingress-control-plane/spec.md#requirement-mcp-scope-mapping).

1. Call `get_capabilities` after switching directories or starting Ingress. For
   route simulation, `explain_route` uses the static policy with configured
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
   Use the same client and directory for restoration.
4. Call `commit_transaction` with a unique `request_key`. Changes returning
   `pending` require `confirm_transaction` with the exact `transaction` and
   `generation` after checking connectivity. This also applies to service
   control and system proxy changes. The 120 seconds start before application.
   Use `rollback_transaction` or **Roll back now** to undo early. If the
   connection fails, leave the local supervisor running. It restores the
   previous state automatically. Quit rolls back before stopping owned Ingress.

Do not retry an uncertain outcome with a new key. Check current state and
audit history. If a separate editor changed the settings, preserve that work
and resolve the conflict locally before retrying recovery. Keep the private
journal and receipts together. Actions requiring elevated capture or unavailable
interactive approval are denied. Only the desktop UI can switch directories.
Editing listeners also requires `listeners:write`.

## Install an independent MCP service

A separate service uses its own directory, listener, grants and Ingress.
Prepare the certificate and key there as described above. Use a separate
port from the desktop. The service cannot display approval prompts.
It requires its own pre-shared key on every request, even on loopback.
Send `Authorization: Bearer <key>`. Service grants last one hour.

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
local Ingress at service startup.

To authorize a service client, run the following example under the service
account or an administrator with access to the private directory. On Windows,
substitute the absolute state directory and use the packaged CLI. Protect
stdout because it contains the bearer credential.

```sh
pathchordctl mcp-grant "$HOME/.local/share/pathchord-mcp" --scope config:read --scope diagnostics:run
```

The grant file contains a verifier. To revoke immediately, remove
`mcp-grant-<id>.json` in the private directory. For rotation, issue a new
grant, update the agent and revoke the old grant.
A service rejects changes needing approval. Use the desktop for enrollment.

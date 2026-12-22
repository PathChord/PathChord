# Ingress and Egress enrollment

**English** | [简体中文](enrollment.zh-CN.md)

[Deployment and local operation](deployment.md) · [Service status checks](deployment.md#service-status-and-script-checks)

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

## Desktop enrollment guidance

Open **Egress → My device → How do I authorize this device?** for command-line steps.
Run `pathchordctl` on the Egress host. No Web console is required.
Replace the example IDs, fingerprint and endpoint. Independently verify the service,
device ID and full fingerprint before running `enroll add`, which grants access immediately.
For a custom control endpoint, add `--socket PATH` after `pathchordctl`.

```sh
pathchordctl enroll add --egress-id exit \
  --ingress-id local-ingress --public-key INGRESS_FINGERPRINT
pathchordctl describe enrollment local-ingress
pathchordctl enroll export --endpoint exit.example.org:7443 \
  --file connection.json
```

Expand **Web console (optional)** to see the alternative steps.

The Egress Web console is disabled by default. If the administrator has enabled it,
open **Devices → Add device**, import the request JSON or QR image, independently
verify the ID and full fingerprint and choose **Enroll**. Choose **Connection card**,
enter a reachable endpoint and return the JSON or QR code to Ingress.

The desktop shows **Connection diagnostics** for each saved Egress. A fresh Session
with a ready Path confirms connectivity. Missing or stale observations leave authorization
unknown. Diagnostics distinguish Path admission rejection, handshake failure, endpoint
timeout and the absence of an available Transit Proxy.

## Pair by file or terminal QR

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

## Optional remote invitations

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

## Submit an invitation from the desktop

1. Detach from any independent service.
   Open **Egress** and choose **Paste card or invitation**. If you have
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
4. After approval choose **Add Egress** or **Save and restart**. Review **Routes** and start Ingress if stopped.
   Closing the review discards the local receipt. The administrator can
   still see and cancel an outstanding request on Egress. A rejected,
   cancelled or expired invitation cannot add an Egress.

## TLS 1.3 v2 enrollment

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

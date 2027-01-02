# PathChord Sync development

Use Node.js 26, npm and OpenSSH with `ssh-keygen -Y` support. Run these
commands from this directory. The server builds independently of Cargo.

```sh
npm ci --ignore-scripts
npm run check
npm test
```

The test command builds `dist/node.mjs`, `dist/worker.mjs` and
the ordered migrations `dist/0001.sql` through `dist/0006.sql`.
Tests use temporary SQLite files and local Miniflare D1.
The Worker expects a `DB` binding and a `SYNC_ROOT_TOKEN` secret. Apply all
migrations in order on a new D1 database. For an existing database apply each
migration above its current version in order.
Back up an existing SQLite database before running `npm run init` to upgrade it.
Normal startup refuses a missing or outdated store.

For the browser check, install the desktop Playwright dependencies and Chromium,
then run `node tools/check-console.mjs` after the build. Set `CHROMIUM_PATH` to
select an installed Chromium binary. The check routes an isolated HTTPS test
origin to local Hono handlers and an in-memory SQLite database.

For an isolated local smoke test, load a random 32-byte base64url Root Token
from a private environment. Keep the database outside the checkout.

```sh
export SYNC_DB="$(mktemp -d)/sync.sqlite"
npm run init
npm start
```

The Node upstream binds to loopback on `PORT` (default 8787). Use the local
console at [localhost](http://127.0.0.1:8787/) and protect any remote endpoint
with HTTPS. For optional initial provisioning run `npm run provision` in a
second shell with the same Root Token, `SYNC_ORIGIN`, `SYNC_DEFAULT_NAMESPACE`
and a fresh private `SYNC_ADMIN_FILE` outside the checkout. The provisioner
writes the one-time credential to that file. Repeated provisioning with the
matching file leaves it unchanged. Check the server state before recovering
a missing or incomplete file.

## Service packages

Use the Compose file from the selected Sync Server build. Set `SYNC_IMAGE`
to its versioned GHCR image, `SYNC_DOMAIN` to a DNS name pointing to this
host, and `SYNC_ROOT_TOKEN_FILE` to an absolute path outside the checkout.
The file must contain only the private Root Token, readable by UID 1000.
Allow inbound TCP ports 80 and 443 for Caddy. The upstream shares its
network namespace and listens only on loopback.

On first installation run `docker compose run --rm sync init`, then
`docker compose up -d`. To upgrade, stop both services, back up the state
volume, select the new image, run the same migration command and restart.
Retain the existing volume and Root Token. A missing store prevents startup.

### Workers

[Deploy to Cloudflare](https://deploy.workers.cloudflare.com/?url=https://github.com/PathChord/PathChord/tree/main/sync)

Use the `sync` directory as the build root and `npm ci --ignore-scripts && npm run build`
as the build command. The downloadable Worker archive includes the prebuilt
bundle, Wrangler configuration and the same ordered migrations. For either
path select your own D1 database, bind it as `DB` and supply
`SYNC_ROOT_TOKEN` as a Worker secret. Keep the assigned database ID in the
deployment configuration. For an existing deployment verify that ID before
applying migrations. Never provision another database as an upgrade.

Use `npx wrangler d1 migrations apply DB --remote` followed by
`npx wrangler deploy` for the configured target. Only use Wrangler migration
tracking on a new database or one already managed by this migration set.
For manually provisioned databases check the schema version first and
apply only missing SQL files. Verify the deployed health endpoint before
creating a Namespace. Redeployments reuse existing credentials.

### Build channels

The Sync Server packages workflow verifies both Linux image architectures
and builds downloadable assets without publishing on ordinary CI runs.
The scheduled job publishes preview tags only when the repository variable
`SYNC_NIGHTLY_ENABLED` is `true`. A manual run on main can also opt into
Nightly publication. Stable images and release assets require a matching
`sync-vX.Y.Z` tag and service package version.

## Administration

Connect with the Root Token to create a Namespace, inspect usage or edit
quotas and instance retention defaults. Save the initial Admin Token privately
when it appears. Connect with a Namespace UUID and device Token for scoped
history and partial export. Full administrators can pin a Revision, run a
bounded cleanup or prepare an unsigned restoration draft. Review and sign
that draft on a trusted client before publishing to a signed Namespace.

For a complete backup, use a full-scope Admin Token, pause edits and confirm
the sensitive-data warning in Exports. The console checks each chunk before
saving the archive. If the snapshot expires, start a new export. Protect the
download like a credential store. A partial export cannot restore a Namespace.

### Replace a lost bootstrap Admin Token

Read the Namespace inventory with the instance Root Token and check the
Namespace UUID and ETag. Send `POST /api/v1/namespaces/{namespaceId}/admin-reset`
with that Root Token, the inventory entry's ETag in `If-Match` and a new
UUID in `Idempotency-Key`. Save the replacement Token privately. The previous
bootstrap Token, dependent grants and their pending invitations lose access.
Independent grants remain valid. Any unactivated import loses its staged
chunks and must start again. The reset preserves history, signing mode and
any freeze. A lost response requires another reviewed rotation.

### Complete migration

Stop writes on the source. Record the final Epoch, Revision, manifest digest
and any trusted Checkpoint independently. Verify signed history on a trusted
client and keep the old writer stopped. An older backup or surviving client
observations alone cannot establish the final Revision.

On a fresh destination, use the Root Token with `POST /api/v1/namespaces`
and a fresh UUID `Idempotency-Key`. Supply `name`, the original `namespaceId`
and a `quotaBytes` large enough for all decoded archive bytes. This reserves
an isolated destination. Store the returned `admin.token` alone in a private
file. Run the following from the built source checkout on the sending host.

```sh
node tools/import.ts https://sync.example.invalid /private/backup.json /private/admin-token
```

Compare the displayed origin, UUID, Epoch and digest with the intended
transfer. Declining the first prompt sends nothing. Declining the second
leaves the sensitive chunks staged without making the Namespace available.
Rerun with identical inputs to resume. After an uncertain activation, inspect
the destination before retrying. Protect staging storage like the backup.
Only a complete archive can activate. The service checks structural continuity
and receipts. Each device must verify signer trust, inspect history and
revocations, and approve its own new origin, credential and sharing policy
before releasing paused work. Pruned payloads cannot be reconstructed by
migration. Preserve any conflicting evidence for separate recovery.

### Verify both stores before cutover

With both writers paused and read access available, compare the two services
to the same reviewed archive. Use separate full-scope Admin Token files.
The tool reads sensitive history after confirmation. It checks the head,
every archive chunk and fresh manifests after the comparison. Keep both
writers paused on any mismatch or connection failure.

```sh
node tools/verify-cutover.ts /private/backup.json https://old.example.invalid /private/old-admin https://new.example.invalid /private/new-admin
```

Keep the old writer offline after verification. Storage equality does not
establish signer trust, switch device bindings or release local queues.
If the old writer is gone, preserve surviving evidence for disaster recovery.

The [OpenAPI document](openapi.yaml) describes the draft target surface.
Consult the [implementation snapshot](../openspec/implementation-status.md#configuration-sync)
for current coverage. Use disposable data for development. Shared payloads
are visible to the server and authorized readers.

# PathChord Sync development

Use Node.js 26, npm and OpenSSH with `ssh-keygen -Y` support. Run these
commands from this directory. The server builds independently of Cargo.

```sh
npm ci --ignore-scripts
npm run check
npm test
```

The test command builds `dist/node.mjs`, `dist/worker.mjs` and
the ordered migrations `dist/0001.sql` through `dist/0003.sql`.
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

The [OpenAPI document](openapi.yaml) describes the draft target surface.
Consult the [implementation snapshot](../openspec/implementation-status.md#configuration-sync)
for current coverage. Use disposable data for development. Shared payloads
are visible to the server and authorized readers.

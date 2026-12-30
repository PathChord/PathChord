# PathChord Sync development

Use Node.js 26, npm and OpenSSH with `ssh-keygen -Y` support. Run these
commands from this directory. The server builds independently of Cargo.

```sh
npm ci --ignore-scripts
npm run check
npm test
```

The test command builds `dist/node.mjs`, `dist/worker.mjs` and
`dist/0001.sql`. Tests use temporary SQLite files and local Miniflare D1.
The Worker expects a `DB` binding and a `SYNC_ROOT_TOKEN` secret. Apply the
migration explicitly to a new database. Starting the server never creates
a missing store.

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

The [OpenAPI document](openapi.yaml) describes the draft target surface.
Consult the [implementation snapshot](../openspec/implementation-status.md#configuration-sync)
for current coverage. Use disposable data for development. Shared payloads
are visible to the server and authorized readers.

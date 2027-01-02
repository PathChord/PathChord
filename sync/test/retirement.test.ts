import { test } from "node:test";
import assert from "node:assert/strict";
import { hosts } from "./hosts.ts";
import { createNamespace } from "../src/storage/namespaces.ts";
import { initialize, migrations, retirement } from "../src/storage/db.ts";
const id = () => crypto.randomUUID();
test("retirement migration is atomic and leaves unrelated rows intact", async (t) => {
  for (const db of await hosts(t, false)) {
    await db.batch(
      migrations
        .slice(0, 4)
        .flat()
        .map((sql) => ({ sql })),
    );
    await createNamespace(db, { name: "saved" }, id());
    const rows = await db.read("SELECT * FROM namespaces");
    await assert.rejects(
      db.batch([...retirement, retirement[1]].map((sql) => ({ sql }))),
    );
    assert.deepEqual(await db.read("SELECT version FROM sync_schema"), [
      { version: 4 },
    ]);
    await initialize(db);
    assert.deepEqual(await db.read("SELECT * FROM namespaces"), rows);
    assert.deepEqual(await db.read("SELECT * FROM retirements"), []);
  }
});
import { createApp } from "../src/app.ts";
import { secret } from "../src/storage/namespaces.ts";
import type { Database } from "../src/storage/db.ts";
async function fixture(db: Database) {
  const root = secret(),
    app = createApp(db, root);
  const {
    namespace: { namespaceId: ns },
    admin,
  } = await createNamespace(db, { name: "remove" }, id());
  const path = "/api/v1/namespaces";
  const headers = (token = root) => ({ Authorization: "Bearer " + token });
  const list = async () =>
    (await (await app.request(path, { headers: headers() })).json()).namespaces;
  const tag = (await list()).find(
    (n: { namespaceId: string }) => n.namespaceId === ns,
  ).etag;
  const key = id();
  const remove = (
    match: string = tag,
    credential = root,
    request: string = key,
  ) =>
    createApp(db, root).request(path + "/" + ns, {
      method: "DELETE",
      headers: {
        ...headers(credential),
        "Idempotency-Key": request,
        ...(match ? { "If-Match": match } : {}),
      },
    });
  return { ns, app, headers, admin, list, tag, remove, path };
}
test("only Root can conditionally retire and replay the same deletion", async (t) => {
  for (const db of await hosts(t)) {
    const { ns, app, headers, admin, list, tag, remove, path } =
      await fixture(db);
    assert.equal((await remove(tag, admin.token)).status, 401);
    assert.equal((await remove("")).status, 428);
    assert.equal((await remove("bad")).status, 412);
    await db.batch([
      {
        sql: "UPDATE namespaces SET head=json_set(head,'$.frozen',json('true')) WHERE id=?",
        args: [ns],
      },
    ]);
    assert.equal((await remove()).status, 409);
    await db.batch([
      {
        sql: "UPDATE namespaces SET head=json_set(head,'$.frozen',json('false')) WHERE id=?",
        args: [ns],
      },
    ]);
    assert.equal((await remove()).status, 204);
    assert.equal((await remove()).status, 204);
    assert.equal((await remove("bad")).status, 409);
    assert.equal((await remove(tag, secret())).status, 401);
    assert.deepEqual(await list(), []);
    assert.equal(
      (await app.request(path + "/" + ns, { headers: headers(admin.token) }))
        .status,
      401,
    );
    assert.equal(
      (
        await app.request(path, {
          method: "POST",
          headers: {
            ...headers(),
            "Content-Type": "application/json",
            "Idempotency-Key": id(),
          },
          body: JSON.stringify({ namespaceId: ns, name: "retry" }),
        })
      ).status,
      409,
    );
  }
});

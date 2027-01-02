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
import { authenticate, issueInvite, exchange } from "../src/storage/access.ts";
import { guard } from "../src/storage/namespaces.ts";
test("retirement fences invitations, stale writers, staged activation and archive downloads", async (t) => {
  for (const db of await hosts(t)) {
    const { ns, app, headers, admin, list, tag, remove, path } =
      await fixture(db);
    const access = await authenticate(db, ns, admin.token);
    const pending = await issueInvite(db, access, id(), {
      grant: { permission: "read", name: "reader", expiresAt: null },
      expiresAt: new Date(Date.now() + 60000).toISOString(),
    });
    assert.equal((await remove(tag)).status, 412);
    const current = await authenticate(db, ns, admin.token);
    const root = path + "/" + ns;
    const archive = await (
      await app.request(root + "/exports", {
        method: "POST",
        headers: {
          ...headers(admin.token),
          "Idempotency-Key": id(),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ epoch: current.row.epoch, confirmed: true }),
      })
    ).json();
    const next = (await list())[0].etag;
    assert.equal((await remove(next)).status, 204);
    await assert.rejects(db.batch(guard(current.row, current.actor)));
    await assert.rejects(
      exchange(db, id(), {
        namespaceId: ns,
        invitationId: pending.info.invitationId,
        secret: pending.secret,
      }),
    );
    for (const url of [
      "/manifest",
      "/exports/" + archive.digest + "/chunks/0",
      "/imports/" + archive.digest + "/activate",
    ]) {
      assert.equal(
        (
          await app.request(root + url, {
            headers: headers(admin.token),
            method: url.endsWith("activate") ? "POST" : "GET",
          })
        ).status,
        401,
      );
    }
    const other = await createNamespace(db, { name: "active" }, id());
    await authenticate(db, other.namespace.namespaceId, other.admin.token);
  }
});
import { reclaim, cleanupProgress } from "../src/storage/retirement.ts";
test("bounded cleanup resumes after each batch and only the retirement receipt remains", async (t) => {
  for (const db of await hosts(t)) {
    const { ns, remove } = await fixture(db);
    const saved = await createNamespace(db, { name: "unaffected" }, id());
    await db.batch(
      Array.from({ length: 65 }, () => ({
        sql: "INSERT INTO audit(ns,actor,operation,target,recorded) VALUES(?,?,?,?,?)",
        args: [ns, "test", "read", "private", 1],
      })),
    );
    assert.equal((await remove()).status, 204);
    for (let i = 0; i < 30 && (await cleanupProgress(db)).length; i++) {
      await reclaim(db);
      assert.equal((await remove()).status, 204);
    }
    assert.deepEqual(await cleanupProgress(db), []);
    await authenticate(db, saved.namespace.namespaceId, saved.admin.token);
    for (const { name } of await db.read<{ name: string }>(
      "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'",
    )) {
      if (["sync_schema", "sync_guard", "retirements"].includes(name)) continue;
      assert.equal(
        (
          await db.read(
            `SELECT 1 FROM ${name} WHERE ${name === "namespaces" ? "id" : "ns"}=?`,
            ns,
          )
        ).length,
        0,
        name,
      );
    }
    assert.equal(
      (await db.read("SELECT 1 FROM receipts WHERE result=?", ns)).length,
      0,
    );
    await assert.rejects(
      createNamespace(db, { namespaceId: ns, name: "reuse" }, id()),
    );
  }
});

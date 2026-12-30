import assert from "node:assert/strict";
import { test } from "node:test";
import { createApp } from "../src/app.ts";
import { digest, sha256 } from "../src/merkle.ts";
import {
  createNamespace,
  secret,
  verifier,
} from "../src/storage/namespaces.ts";
import {
  initial,
  initialize,
  upgrade,
  recovery,
  checkSchema,
} from "../src/storage/db.ts";
import { hosts } from "./hosts.ts";

test("v1 explicit upgrade preserves data and failed migration is retryable", async (t) => {
  for (const db of await hosts(t, false)) {
    await db.batch(initial.map((sql) => ({ sql })));
    const { namespace, admin } = await createNamespace(
      db,
      { name: "keep" },
      crypto.randomUUID(),
    );
    await assert.rejects(checkSchema(db));
    await assert.rejects(
      db.batch([...upgrade, upgrade[1]].map((sql) => ({ sql }))),
    );
    assert.deepEqual(await db.read("SELECT version FROM sync_schema"), [
      { version: 1 },
    ]);
    await initialize(db);
    await checkSchema(db);
    const response = await createApp(db, secret()).request(
      "/api/v1/namespaces/" + namespace.namespaceId,
      { headers: { Authorization: "Bearer " + admin.token } },
    );
    assert.deepEqual(await response.json(), namespace);
  }
});

test("v2 Genesis audit upgrade rolls back failed DDL and retains existing access", async (t) => {
  for (const db of await hosts(t, false)) {
    await db.batch([...initial, ...upgrade].map((sql) => ({ sql })));
    const { namespace, admin } = await createNamespace(
      db,
      { name: "v2" },
      crypto.randomUUID(),
    );
    await assert.rejects(checkSchema(db));
    await assert.rejects(
      db.batch([...recovery, recovery[1]].map((sql) => ({ sql }))),
    );
    assert.deepEqual(await db.read("SELECT version FROM sync_schema"), [
      { version: 2 },
    ]);
    await initialize(db);
    await checkSchema(db);
    assert.deepEqual(await db.read("SELECT * FROM genesis_repairs"), []);
    const response = await createApp(db, secret()).request(
      "/api/v1/namespaces/" + namespace.namespaceId,
      { headers: { Authorization: "Bearer " + admin.token } },
    );
    assert.deepEqual(await response.json(), namespace);
  }
});

test("quota edits are conditional, Root-only and retryable above and below ordinary usage", async (t) => {
  for (const db of await hosts(t)) {
    const root = secret(),
      app = createApp(db, root);
    const { namespace, admin } = await createNamespace(
      db,
      { name: "limits" },
      crypto.randomUUID(),
    );
    const ns = namespace.namespaceId,
      path = "/api/v1/namespaces",
      quota = path + "/" + ns + "/quota";
    const key = crypto.randomUUID();
    const get = (url: string, token: string) =>
      app.request(url, { headers: { Authorization: "Bearer " + token } });
    const put = (
      token: string,
      tag: string,
      id: string = key,
      quotaBytes = 10,
      reserveBytes = 100,
    ) =>
      app.request(quota, {
        method: "PUT",
        headers: {
          Authorization: "Bearer " + token,
          "Content-Type": "application/json",
          "Idempotency-Key": id,
          "If-Match": tag,
        },
        body: JSON.stringify({ quotaBytes, reserveBytes }),
      });
    assert.equal((await get(path, admin.token)).status, 401);
    await db.batch([
      { sql: "UPDATE namespaces SET used=50 WHERE id=?", args: [ns] },
      { sql: "INSERT INTO emergency VALUES(?,?,?)", args: [ns, 200, 70] },
    ]);
    const [item] = ((await (await get(path, root)).json()) as any).namespaces;
    assert.equal(item.reserveUsedBytes, 70);
    assert.equal((await put(admin.token, item.etag)).status, 401);
    assert.equal((await put(root, item.etag, key, 10, 50)).status, 409);
    assert.equal((await put(root, item.etag)).status, 204);
    assert.equal((await put(root, item.etag)).status, 204);
    assert.equal((await put(root, item.etag, key, 20)).status, 409);
    assert.equal((await put(root, item.etag, crypto.randomUUID())).status, 412);
    const next = (await (await get(quota, admin.token)).json()) as any;
    assert.equal(next.usedBytes, 50);
    assert.equal(next.quotaBytes, 10);
    assert.equal(next.reserveUsedBytes, 70);
    assert.equal(next.reserveBytes, 100);
  }
});

test("confirmed full backup chunks recheck generation and authority and exclude service secrets", async (t) => {
  for (const db of await hosts(t)) {
    const root = secret(),
      app = createApp(db, root);
    const { namespace, admin } = await createNamespace(
      db,
      { name: "backup" },
      crypto.randomUUID(),
    );
    const { namespaceId: ns, epoch } = namespace;
    const path = "/api/v1/namespaces/" + ns;
    const post = (
      route: string,
      data: unknown,
      token = admin.token,
      id: string = crypto.randomUUID(),
    ) =>
      app.request(path + route, {
        method: "POST",
        headers: {
          Authorization: "Bearer " + token,
          "Idempotency-Key": id,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(data),
      });
    const get = (route: string, token = admin.token) =>
      app.request(path + route, {
        headers: { Authorization: "Bearer " + token },
      });
    const scoped = (await (
      await post("/tokens", {
        name: "scoped",
        permission: "admin",
        expiresAt: null,
        scope: { names: ["test"] },
      })
    ).json()) as any;
    const confirmation = { epoch, confirmed: true };
    assert.equal(
      (await post("/exports", { epoch, confirmed: false })).status,
      400,
    );
    assert.equal(
      (await post("/exports", confirmation, scoped.token)).status,
      403,
    );
    assert.equal((await get("/quota", scoped.token)).status, 403);
    assert.equal((await post("/exports", confirmation, root)).status, 401);
    const payload = JSON.stringify({ draft: "处理".repeat(100000) });
    for (let i = 0; i < 2; i++)
      await db.batch([
        {
          sql: "INSERT INTO proposals VALUES(?,?,?,?,?,NULL)",
          args: [
            ns,
            epoch,
            crypto.randomUUID(),
            payload,
            await digest(payload),
          ],
        },
      ]);
    const key = crypto.randomUUID();
    const start = () => post("/exports", confirmation, admin.token, key);
    const response = await start();
    assert.equal(response.status, 201);
    const manifest = (await response.json()) as any;
    assert.deepEqual(await (await start()).json(), manifest);
    const { digest: hash, ...fields } = manifest;
    assert.equal(hash, await digest(fields));
    assert.equal(fields.complete, true);
    assert.equal(fields.chunks.length, 2);
    const route = "/exports/" + hash + "/chunks/";
    const buffers = [];
    for (const [i, expected] of fields.chunks.entries()) {
      const chunk = await get(route + i);
      assert.equal(chunk.status, 200);
      assert.equal(chunk.headers.get("cache-control"), "no-store");
      const bytes = new Uint8Array(await chunk.arrayBuffer());
      assert.equal(await sha256(bytes), expected);
      buffers.push(bytes);
    }
    const text = Buffer.concat(buffers).toString("utf8");
    for (const secret of [
      root,
      scoped.token,
      admin.token,
      await verifier(admin.token),
      await verifier(scoped.token),
    ])
      assert.ok(!text.includes(secret));
    const drafts = text
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line))
      .filter((r) => r.section === "proposals");
    assert.deepEqual(
      drafts.map((r) => r.record.body),
      [payload, payload],
    );
    assert.equal((await get(route + "0", scoped.token)).status, 403);
    assert.equal((await get(route + "2")).status, 404);
    await db.batch([
      {
        sql: "UPDATE namespaces SET generation=generation+1 WHERE id=?",
        args: [ns],
      },
    ]);
    assert.equal((await start()).status, 410);
    assert.equal((await get(route + "0")).status, 410);
    await db.batch([
      {
        sql: "UPDATE tokens SET info=json_set(info,'$.state','revoked') WHERE id=?",
        args: [admin.info.tokenId],
      },
    ]);
    assert.equal((await get(route + "1")).status, 401);
  }
});

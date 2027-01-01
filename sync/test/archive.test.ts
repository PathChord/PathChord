import { readFileSync } from "node:fs";
import { transfer } from "../tools/import.ts";
import { openSQLite } from "../src/storage/sqlite.ts";
import { cleanup } from "../src/storage/retention.ts";
import { authenticate } from "../src/storage/access.ts";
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

test("complete migrations preserve the head and sensitive history in both adapter directions", async (t) => {
  const adapters = await hosts(t);
  for (const [from, to] of [adapters, [...adapters].reverse()]) {
    const root = secret();
    let failActivation = true;
    const source = createApp(from, root),
      dest = createApp(
        {
          read: to.read.bind(to),
          batch: async (statements) => {
            if (
              failActivation &&
              statements.some((s) => s.sql.includes("SET activated="))
            ) {
              failActivation = false;
              return to.batch([
                ...statements,
                { sql: "INSERT INTO sync_guard VALUES(0)" },
              ]);
            }
            return to.batch(statements);
          },
        },
        root,
      );
    const id = () => crypto.randomUUID();
    const headers = (token: string, key: string = id()) => ({
      Authorization: "Bearer " + token,
      "Content-Type": "application/json",
      "Idempotency-Key": key,
    });
    const { namespace, admin } = await createNamespace(
      from,
      { name: "moving" },
      id(),
    );
    const { namespaceId, epoch } = namespace;
    const path = "/api/v1/namespaces/" + namespaceId;
    const get = async (server: typeof source, token: string) =>
      server.request(path, { headers: headers(token) });
    const submit = async (
      server: typeof source,
      token: string,
      route: string,
      data: unknown,
      tag?: string,
      key?: string,
    ) =>
      server.request(route, {
        method: "POST",
        headers: {
          ...headers(token, key),
          ...(tag ? { "If-Match": tag } : {}),
        },
        body: JSON.stringify(data),
      });
    const old = await get(source, admin.token);
    const content = {
      resource: {
        kind: "Subscription",
        spec: { source: { url: "https://example.invalid/retained-sensitive" } },
      },
    };
    const change = {
      resourceId: id(),
      kind: "Subscription",
      metadata: { name: "daily", namespace: "default" },
      operation: "create",
      base: null,
      groupId: id(),
      content,
      digest: await digest(content),
      nonce: "01".repeat(16),
    };
    const commit = {
      namespaceId,
      epoch,
      commitId: id(),
      changes: [change],
      signatures: [],
    };
    const body = {
      operation: "publish",
      candidate: { namespaceId, epoch, revision: 1 },
      commit,
      checkpoint: null,
    };
    assert.equal(
      (
        await submit(source, admin.token, path + "/commits", {
          ...commit,
          commitId: id(),
        })
      ).status,
      201,
    );
    const first = await submit(
      source,
      admin.token,
      path + "/publications",
      body,
      old.headers.get("etag")!,
    );
    assert.equal(first.status, 201);
    const next = {
      ...body,
      candidate: { ...body.candidate, revision: 2 },
      commit: {
        ...commit,
        commitId: id(),
        changes: [{ ...change, operation: "update", base: { revision: 1 } }],
      },
    };
    assert.equal(
      (
        await submit(
          source,
          admin.token,
          path + "/publications",
          next,
          (await get(source, admin.token)).headers.get("etag")!,
        )
      ).status,
      201,
    );
    await from.batch([
      {
        sql: "INSERT INTO policies(ns,retention) VALUES(?,?)",
        args: [
          namespaceId,
          JSON.stringify({ keepLatest: 1, keepDays: 0, rejectedDays: 1 }),
        ],
      },
    ]);
    const cleaned = await cleanup(
      from,
      (await authenticate(from, namespaceId, admin.token)).row,
    );
    assert.equal(cleaned.result.removed, 1);
    await from.batch(cleaned.changes);
    const current = await get(source, admin.token);
    const backup = await submit(source, admin.token, path + "/exports", {
      epoch,
      confirmed: true,
    });
    assert.equal(backup.status, 201);
    const archive = (await backup.json()) as {
      digest: string;
      chunks: string[];
    };
    const target = await submit(dest, root, "/api/v1/namespaces", {
      name: "staging",
      namespaceId,
    });
    assert.equal(target.status, 201);
    const token = (await target.json()).admin.token;
    assert.notEqual(token, admin.token);
    assert.equal((await get(dest, token)).status, 409);
    const start = (data: unknown, credential = token) =>
      submit(dest, credential, "/api/v1/imports", data);
    assert.equal((await start({ archive, confirmed: true }, root)).status, 401);
    assert.equal((await start({ archive, confirmed: false })).status, 400);
    assert.equal(
      (
        await start({
          archive: { ...archive, complete: false },
          confirmed: true,
        })
      ).status,
      400,
    );
    const pending = await start({ archive, confirmed: true });
    assert.equal(pending.status, 201);
    const etag = pending.headers.get("etag")!;
    const route = path + "/imports/" + archive.digest;
    const key = id();
    const activate = (tag = etag) =>
      submit(dest, token, route + "/activate", {}, tag, key);
    assert.equal((await activate()).status, 409);
    assert.equal((await activate("wrong")).status, 412);
    for (let i = 0; i < archive.chunks.length; i++) {
      const response = await source.request(
        path + "/exports/" + archive.digest + "/chunks/" + i,
        { headers: headers(admin.token) },
      );
      const data = await response.arrayBuffer();
      const raw = new TextDecoder().decode(data);
      assert.ok(!raw.includes(admin.token));
      assert.ok(raw.includes("retained-sensitive"));
      const putHeaders = {
        ...headers(token),
        "Content-Type": "application/octet-stream",
      };
      const put = (body: ArrayBuffer) =>
        dest.request(route + "/chunks/" + i, {
          method: "PUT",
          headers: putHeaders,
          body,
        });
      assert.equal((await put(new ArrayBuffer(4))).status, 409);
      assert.equal((await put(data)).status, 204);
      assert.equal((await put(data)).status, 204);
    }
    assert.equal((await get(dest, token)).status, 409);
    assert.equal((await activate()).status, 412);
    assert.equal((await get(dest, token)).status, 409);
    assert.deepEqual(
      await to.read(
        "SELECT revision FROM publications WHERE ns=?",
        namespaceId,
      ),
      [],
    );
    assert.equal((await activate()).status, 204);
    assert.equal((await activate()).status, 204);
    assert.equal((await get(dest, admin.token)).status, 401);
    assert.deepEqual(
      await to.read("SELECT through FROM pruning WHERE ns=?", namespaceId),
      [{ through: 1 }],
    );
    const restored = await get(dest, token);
    assert.equal(restored.headers.get("etag"), current.headers.get("etag"));
    assert.deepEqual(await restored.json(), await current.json());
    const exported = await submit(dest, token, path + "/exports", {
      epoch,
      confirmed: true,
    });
    assert.deepEqual(await exported.json(), archive);
    assert.equal(
      (await submit(dest, token, path + "/publications", body, etag)).status,
      412,
    );
    assert.equal(
      (await to.read("SELECT part FROM import_chunks WHERE ns=?", namespaceId))
        .length,
      0,
    );
  }
});

test("signed archive transfer requires two confirmations and rejects rewritten history", async (t) => {
  const [from, to] = await hosts(t);
  const {
    empty: { body },
  } = JSON.parse(
    readFileSync(
      new URL("../fixtures/publications.json", import.meta.url),
      "utf8",
    ),
  );
  const { namespaceId, epoch } = body.candidate;
  const root = secret(),
    source = createApp(from, root);
  const { admin } = await createNamespace(
    from,
    { name: "signed", namespaceId },
    crypto.randomUUID(),
  );
  await from.batch([
    {
      sql: "UPDATE namespaces SET epoch=?,head=json_set(head,'$.epoch',?) WHERE id=?",
      args: [epoch, epoch, namespaceId],
    },
  ]);
  const path = "/api/v1/namespaces/" + namespaceId;
  const headers = { Authorization: "Bearer " + admin.token };
  const send = async (route: string, payload: unknown) =>
    source.request(path + route, {
      method: "POST",
      headers: {
        ...headers,
        "Content-Type": "application/json",
        "Idempotency-Key": crypto.randomUUID(),
        "If-Match": (await source.request(path, { headers })).headers.get(
          "etag",
        )!,
      },
      body: JSON.stringify(payload),
    });
  assert.equal((await send("/publications", body)).status, 201);
  const archive = await (
    await send("/exports", { epoch, confirmed: true })
  ).json();
  const raw = await (
    await source.request(path + "/exports/" + archive.digest + "/chunks/0", {
      headers,
    })
  ).text();
  const backup = JSON.stringify({
    archive,
    chunks: [Buffer.from(raw).toString("base64")],
  });
  const origin = "https://target.invalid";
  const damaged = openSQLite(":memory:", true);
  t.after(() => damaged.close());
  await initialize(damaged);
  for (const db of [damaged, to]) {
    const dest = createApp(db, root);
    const {
      admin: { token },
    } = await createNamespace(
      db,
      { name: "new", namespaceId },
      crypto.randomUUID(),
      true,
    );
    let requests = 0;
    const dispatch: typeof fetch = async (url, init) => {
      requests++;
      assert.equal(init?.redirect, "error");
      return dest.request(String(url), init);
    };
    const yes = async () => true;
    assert.equal(
      await transfer(origin, backup, token, async () => false, dispatch),
      false,
    );
    await assert.rejects(
      transfer(
        origin,
        JSON.stringify({ archive, chunks: [] }),
        token,
        yes,
        dispatch,
      ),
    );
    assert.equal(requests, 0);
    if (db === damaged) {
      const bytes = Buffer.from(
        raw
          .split("\n")
          .filter((line: string) => !line.includes('"section":"receipts"'))
          .join("\n"),
      );
      const manifest = {
        namespaceId,
        epoch,
        complete: true,
        chunks: [await sha256(bytes)],
      };
      const altered = JSON.stringify({
        archive: { ...manifest, digest: await digest(manifest) },
        chunks: [bytes.toString("base64")],
      });
      await assert.rejects(
        transfer(origin, altered, token, yes, dispatch),
        /409/,
      );
      assert.deepEqual(await db.read("SELECT revision FROM publications"), []);
      continue;
    }
    assert.equal(
      await transfer(
        origin,
        backup,
        token,
        async () => requests === 0,
        dispatch,
      ),
      false,
    );
    assert.equal(requests, 2);
    assert.deepEqual(await db.read("SELECT revision FROM publications"), []);
    assert.equal(await transfer(origin, backup, token, yes, dispatch), true);
    assert.deepEqual(
      await db.read("SELECT head FROM namespaces"),
      await from.read("SELECT head FROM namespaces"),
    );
  }
});

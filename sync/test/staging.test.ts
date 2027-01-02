import assert from "node:assert/strict";
import { test } from "node:test";
import { createApp } from "../src/app.ts";
import { createNamespace, secret } from "../src/storage/namespaces.ts";
import { expireStage } from "../src/storage/retirement.ts";
import { hosts } from "./hosts.ts";
import type { Database } from "../src/storage/db.ts";
import { digest, nonce } from "../src/merkle.ts";
import { describe, manifest } from "../src/segments.ts";
import type { Change } from "../src/protocol.ts";
const id = () => crypto.randomUUID();
async function fixture(db: Database, sizes = [1, 1], padding = 5) {
  const {
    namespace: { namespaceId, epoch },
    admin,
  } = await createNamespace(db, { name: "recover" }, id());
  const path = "/api/v1/namespaces/" + namespaceId;
  const headers = (tag?: string) => ({
    Authorization: "Bearer " + admin.token,
    "Idempotency-Key": id(),
    "Content-Type": "application/json",
    ...(tag ? { "If-Match": tag } : {}),
  });
  const send = async (
    suffix: string,
    method = "GET",
    body?: unknown,
    tag?: string,
  ) =>
    createApp(db, secret()).request(path + suffix, {
      method,
      headers: headers(tag),
      body: body ? JSON.stringify(body) : undefined,
    });
  const head = async () => (await send("")).headers.get("etag")!;
  const content = {
      resource: { kind: "Test", spec: { padding: "x".repeat(padding) } },
    },
    hash = await digest(content);
  const parts: Change[][] = [];
  let last = "";
  for (const [i, count] of sizes.entries()) {
    const changes = Array.from({ length: count }, (_, j): Change => ({
      resourceId: id(),
      kind: "Test",
      metadata: { name: "test-" + i + "-" + j, namespace: "default" },
      base: null,
      operation: "create",
      groupId: id(),
      nonce: nonce(),
      content,
      digest: hash,
    }));
    const commitId = id();
    const r = await send(
      "/publications",
      "POST",
      {
        operation: "publish",
        candidate: { namespaceId, epoch, revision: i + 1 },
        commit: { namespaceId, epoch, commitId, changes, signatures: [] },
        checkpoint: null,
      },
      await head(),
    );
    assert.equal(r.status, 201);
    last = (await r.json()).digest;
    parts.push(
      changes.map((c) => ({
        ...c,
        operation: "update",
        nonce: nonce(),
        base: { commitId },
      })),
    );
  }
  const next = id(),
    revision = parts.length + 1,
    commitId = id();
  const transition = {
    previousEpoch: epoch,
    previousRevision: revision - 1,
    previousDigest: last,
    previousCheckpoint: null,
    revision,
    decisionDigest: "ca".repeat(32),
    covered: [{ revision: revision - 1, digest: last }],
    incomplete: true,
  };
  const index = await manifest(
    await Promise.all(parts.map((part, i) => describe(i, part))),
  );
  const body = {
    operation: "epoch",
    candidate: { namespaceId, epoch: next, revision },
    commit: {
      namespaceId,
      epoch: next,
      commitId,
      transition,
      manifest: index.value,
      changes: [],
      signatures: [],
    },
    checkpoint: null,
  };
  const start = async () => send("/epoch-staging", "POST", body, await head());
  const stage = async () => {
    const r = await start();
    assert.equal(r.status, 200);
    return r.headers.get("etag")!;
  };
  const put = (tag: string, i: number, changes: Change[] = parts[i]) =>
    send("/epoch-staging/" + i, "PUT", changes, tag);
  return {
    admin,
    namespaceId,
    epoch,
    next,
    path,
    headers,
    send,
    parts,
    start,
    stage,
    put,
    body,
    head,
  };
}
test("staging survives restart, charges quota, accepts exact retries and expires safely", async (t) => {
  for (const db of await hosts(t)) {
    const f = await fixture(db);
    const original = f.body.commit.manifest.bytes;
    f.body.commit.manifest.bytes = 200000000;
    assert.equal((await f.start()).status, 507);
    f.body.commit.manifest.bytes = original;
    const tag = await f.stage();
    assert.equal((await f.put(tag, 0)).status, 200);
    assert.equal((await f.put(tag, 0)).status, 200);
    assert.equal((await f.put(tag, 0, f.parts[1])).status, 409);
    const snapshot = await (await f.send("/epoch-staging")).json();
    assert.equal(snapshot.stage.parts.length, 1);
    assert.equal(snapshot.stage.used, snapshot.stage.parts[0].bytes);
    assert.equal(
      (await f.send("/epoch-staging", "DELETE", undefined, tag)).status,
      200,
    );
    assert.equal((await f.put(tag, 1)).status, 409);
    assert(await expireStage(db));
    assert.equal((await (await f.send("/epoch-staging")).json()).stage, null);
    assert.equal((await (await f.send("")).json()).epoch, f.epoch);
  }
});

test("uncommitted segments stay invisible and duplicate or substituted predecessors fail", async (t) => {
  for (const db of await hosts(t)) {
    const f = await fixture(db);
    const before = await f.head();
    const tag = await f.stage();
    const change = f.parts[0][0];
    assert.equal(
      (await f.put(tag, 0, [{ ...change, base: { commitId: id() } }])).status,
      409,
    );
    assert.equal(
      (
        await f.put(tag, 0, [
          { ...change, metadata: { ...change.metadata, name: "substitute" } },
        ])
      ).status,
      409,
    );
    assert.equal((await f.put(tag, 0)).status, 200);
    assert.equal((await f.put(tag, 1, f.parts[0])).status, 409);
    assert.equal(await f.head(), before);
    assert.equal((await (await f.send("/changes")).json()).items.length, 2);
    assert.equal((await f.put(tag, 1)).status, 200);
    assert.equal(
      (await (await f.send("/epoch-staging")).json()).stage.parts.length,
      2,
    );
  }
});

test("final activation is atomic, conditional and replayable", async (t) => {
  for (const db of await hosts(t)) {
    const f = await fixture(db),
      tag = await f.stage();
    const path = "/epoch-staging/activate",
      key = id();
    const activate = () =>
      createApp(db, secret()).request(f.path + path, {
        method: "POST",
        headers: { ...f.headers(tag), "Idempotency-Key": key },
      });
    await f.put(tag, 0);
    assert.equal((await activate()).status, 409);
    await f.put(tag, 1);
    await db.batch([
      {
        sql: "CREATE TRIGGER fail_stage BEFORE INSERT ON receipts WHEN NEW.operation='stage-activation' BEGIN SELECT RAISE(ABORT,'sync_precondition'); END",
      },
    ]);
    assert.equal((await activate()).status, 412);
    assert.equal((await (await f.send("")).json()).epoch, f.epoch);
    await db.batch([{ sql: "DROP TRIGGER fail_stage" }]);
    const response = await activate();
    assert.equal(response.status, 200);
    assert.deepEqual(await (await activate()).json(), await response.json());
    assert.equal((await (await f.send("")).json()).epoch, f.next);
    assert.equal(await expireStage(db), false);
    const race = await fixture(db),
      stale = await race.stage();
    for (const i of [0, 1]) await race.put(stale, i);
    assert.equal(
      (
        await race.send("/tokens", "POST", {
          permission: "read",
          expiresAt: null,
          name: "other",
        })
      ).status,
      201,
    );
    assert.equal((await race.send(path, "POST", undefined, stale)).status, 409);
    assert.equal((await (await race.send("")).json()).epoch, race.epoch);
  }
});

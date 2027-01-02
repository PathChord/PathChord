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
import { transfer } from "../tools/import.ts";
import { verifyDescriptor } from "../src/segments.ts";
import { verifyInclusion } from "../src/merkle.ts";
import { issueDevice, authenticate } from "../src/storage/access.ts";

test("segmented history carries scoped proofs and survives complete export and import", async (t) => {
  const [db, to] = await hosts(t);
  const f = await fixture(db, [3, 3, 3]);
  const reader = await issueDevice(
    db,
    await authenticate(db, f.namespaceId, f.admin.token),
    id(),
    {
      name: "limited",
      permission: "read",
      scope: { names: ["test-1-0"] },
      expiresAt: null,
    },
  );
  const tag = await f.stage();
  for (const i of [2, 0, 1]) assert.equal((await f.put(tag, i)).status, 200);
  assert.equal(
    (await f.send("/epoch-staging/activate", "POST", undefined, tag)).status,
    200,
  );
  const response = await createApp(db, secret()).request(f.path + "/changes", {
    headers: { Authorization: "Bearer " + reader.token },
  });
  assert.equal(response.status, 200);
  const { items } = await response.json();
  assert.equal(items.length, 1);
  const item = items[0];
  assert(!JSON.stringify(item).includes("test-2-1"));
  const { descriptor, siblings, manifest: m } = item.segment;
  assert(await verifyDescriptor(descriptor, siblings, m));
  assert(await verifyInclusion(item.change, item.proof, descriptor));
  const archive = await (
    await f.send("/exports", "POST", { epoch: f.next, confirmed: true })
  ).json();
  const chunks = [];
  for (const i of archive.chunks.keys())
    chunks.push(
      Buffer.from(
        await (
          await f.send("/exports/" + archive.digest + "/chunks/" + i)
        ).arrayBuffer(),
      ).toString("base64"),
    );
  const dest = await createNamespace(
    to,
    { namespaceId: f.namespaceId, name: "new" },
    id(),
    true,
  );
  const app = createApp(to, secret());
  const send: typeof fetch = async (url, init) =>
    app.request(String(url), init);
  assert(
    await transfer(
      "https://new.invalid",
      JSON.stringify({ archive, chunks }),
      dest.admin.token,
      async () => true,
      send,
    ),
  );
  const copy = await app.request(f.path + "/changes", {
    headers: { Authorization: "Bearer " + dest.admin.token },
  });
  assert.equal((await copy.json()).items.length, 9);
});

import { readFileSync } from "node:fs";
import { epochStatement, type EpochPublication } from "../src/epochs.ts";
test("signed segment archives preserve Genesis and conditional approval evidence", async (t) => {
  const [db, to] = await hosts(t);
  const vectors = JSON.parse(
    readFileSync(
      new URL("../fixtures/publications.json", import.meta.url),
      "utf8",
    ),
  );
  const { namespaceId, epoch } = vectors.legacy.body.candidate;
  const { admin } = await createNamespace(
    db,
    { namespaceId, name: "signed" },
    id(),
  );
  await db.batch([
    {
      sql: "UPDATE namespaces SET epoch=?,head=json_set(head,'$.epoch',?) WHERE id=?",
      args: [epoch, epoch, namespaceId],
    },
  ]);
  const path = "/api/v1/namespaces/" + namespaceId;
  const app = createApp(db, secret());
  const headers = {
    Authorization: "Bearer " + admin.token,
    "Content-Type": "application/json",
  };
  const head = async () =>
    (await app.request(path, { headers })).headers.get("etag")!;
  const send = async (
    route: string,
    method: string,
    body?: unknown,
    tag?: string,
  ) =>
    app.request(path + route, {
      method,
      headers: {
        ...headers,
        "If-Match": tag ?? (await head()),
        "Idempotency-Key": id(),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
  for (const v of [vectors.legacy, vectors.populated])
    assert.equal((await send("/publications", "POST", v.body)).status, 201);
  const previous = vectors.populated.head;
  const changes = vectors.legacy.body.commit.changes.map((c: Change) => ({
    ...c,
    nonce: nonce(),
    operation: "update",
    base: { commitId: vectors.legacy.body.commit.commitId },
  }));
  const next = id(),
    commitId = id(),
    candidate = { namespaceId, epoch: next, revision: 3 };
  const commit = {
    namespaceId,
    epoch: next,
    commitId,
    signatures: vectors.populated.body.commit.signatures,
    changes: [],
    manifest: (await manifest([await describe(0, changes)])).value,
    transition: {
      incomplete: true as const,
      revision: 3,
      previousEpoch: epoch,
      previousRevision: 2,
      previousDigest: previous.digest,
      previousCheckpoint: previous.checkpoint,
      covered: [{ revision: 2, digest: previous.checkpoint }],
      decisionDigest: "ab".repeat(32),
    },
  };
  const checkpoint = {
    ...vectors.populated.body.checkpoint,
    ...candidate,
    commitId,
    parentDigest: previous.checkpoint,
    root: (await epochStatement(commit)).root,
  };
  delete checkpoint.genesis;
  const body: EpochPublication = {
    operation: "epoch",
    commit,
    candidate,
    checkpoint,
  };
  const start = await send("/epoch-staging", "POST", body);
  assert.equal(start.status, 200);
  const tag = start.headers.get("etag")!;
  assert.equal(
    (await send("/epoch-staging/0", "PUT", changes, tag)).status,
    200,
  );
  assert.equal(
    (await send("/epoch-staging/activate", "POST", undefined, tag)).status,
    200,
  );
  const archive = await (
    await send("/exports", "POST", { epoch: next, confirmed: true })
  ).json();
  const chunks = [];
  for (const i of archive.chunks.keys())
    chunks.push(
      Buffer.from(
        await (
          await app.request(
            path + "/exports/" + archive.digest + "/chunks/" + i,
            { headers },
          )
        ).arrayBuffer(),
      ).toString("base64"),
    );
  const dest = await createNamespace(
    to,
    { namespaceId, name: "restore" },
    id(),
    true,
  );
  const restored = createApp(to, secret());
  assert(
    await transfer(
      "https://new.invalid",
      JSON.stringify({ archive, chunks }),
      dest.admin.token,
      async () => true,
      async (url, init) => restored.request(String(url), init),
    ),
  );
  const evidence = await restored.request(path + "/trust-evidence", {
    headers: { Authorization: "Bearer " + dest.admin.token },
  });
  assert.deepEqual(
    (await evidence.json()).items.map((i: { type: string }) => i.type),
    ["genesis", "epoch"],
  );
});

import { canonicalize } from "../src/jcs.ts";
test("recovery limits are per segment and resumable on each host", async (t) => {
  const adapters = await hosts(t);
  for (const [index, db] of adapters.entries()) {
    const start = performance.now();
    const f = await fixture(db, [1024, 1], 500);
    const tag = await f.stage();
    const sample = f.parts[1][0];
    const leaf = async (length: number) => {
      const content = {
        resource: { kind: "Test", spec: { padding: "x".repeat(length) } },
      };
      return { ...sample, content, digest: await digest(content) };
    };
    const overhead = Buffer.byteLength(canonicalize([await leaf(0)]));
    const exact = await leaf(1048576 - overhead);
    assert.equal((await describe(0, [exact])).bytes, 1048576);
    const oversized = await leaf(1048577 - overhead);
    await assert.rejects(describe(0, [oversized]));
    assert.equal((await f.put(tag, 1, [oversized])).status, 413);
    assert.equal((await f.put(tag, 1, [exact])).status, 409);
    assert.equal((await f.put(tag, 0, [...f.parts[0], sample])).status, 400);
    assert.equal((await f.put(tag, 0)).status, 200);
    const resume = await f.send("/epoch-staging?page=0");
    assert.equal(resume.headers.get("etag"), tag);
    const status = await resume.json();
    assert.equal(status.stage.parts.length, 1);
    assert.equal(status.stage.parts[0].count, 1024);
    assert.equal((await f.put(tag, 1)).status, 200);
    assert.equal(
      (await f.send("/epoch-staging/activate", "POST", undefined, tag)).status,
      200,
    );
    assert.equal(
      (
        (await db.read(
          "SELECT count(*) n FROM resources WHERE ns=? AND epoch=?",
          f.namespaceId,
          f.next,
        )) as { n: number }[]
      )[0].n,
      1025,
    );
    t.diagnostic(
      `${index ? "Miniflare D1" : "SQLite"} 1025 changes, 5 recovery requests including progress check, ${Math.round(performance.now() - start)} ms including setup and negative cases, process peak RSS ${process.resourceUsage().maxRSS} KiB`,
    );
  }
});

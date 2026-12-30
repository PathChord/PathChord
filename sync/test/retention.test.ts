import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createApp } from "../src/app.ts";
import { digest, nonce } from "../src/merkle.ts";
import type { Commit, Publication } from "../src/protocol.ts";
import type { Database } from "../src/storage/db.ts";
import {
  createNamespace,
  secret,
  type NamespaceRow,
} from "../src/storage/namespaces.ts";
import { publicationTag, publish } from "../src/storage/publish.ts";
import { hosts } from "./hosts.ts";

type Vector = { body: Publication };
const { legacy, populated, history } = JSON.parse(
  readFileSync(
    new URL("../fixtures/publications.json", import.meta.url),
    "utf8",
  ),
) as { legacy: Vector; populated: Vector; history: Vector[] };
const zero = { keepLatest: 0, keepDays: 0, rejectedDays: 0 };
const { namespaceId, epoch } = legacy.body.commit;
const scope = { namespaceId, epoch };
const resource = "/resources/" + legacy.body.commit.changes[0].resourceId;

async function start(db: Database) {
  const root = secret();
  const { admin } = await createNamespace(
    db,
    { namespaceId, name: "space" },
    crypto.randomUUID(),
  );
  await db.batch([
    {
      sql: "UPDATE namespaces SET epoch=?,head=json_set(head,'$.epoch',?) WHERE id=?",
      args: [epoch, epoch, namespaceId],
    },
  ]);
  const load = async () =>
    (
      await db.read<NamespaceRow>(
        "SELECT * FROM namespaces WHERE id=?",
        namespaceId,
      )
    )[0];
  const send = async (body: Publication) => {
    const row = await load();
    return publish(
      db,
      row,
      admin.info,
      body,
      crypto.randomUUID(),
      await publicationTag(row),
    );
  };
  const app = createApp(db, root);
  const call = (
    path: string,
    method = "GET",
    body?: unknown,
    match?: string,
    token = admin.token,
    id = crypto.randomUUID(),
    service = app,
  ) =>
    service.request(
      "/api/v1" + (token === root ? "" : "/namespaces/" + namespaceId) + path,
      {
        method,
        body: JSON.stringify(body),
        headers: {
          Authorization: "Bearer " + token,
          "Content-Type": "application/json",
          "Idempotency-Key": id,
          ...(match ? { "If-Match": match } : {}),
        },
      },
    );
  const etag = async (token = admin.token) =>
    (await call("/retention", "GET", undefined, undefined, token)).headers.get(
      "ETag",
    )!;
  const pin = (revision: number, pinned: boolean) =>
    call(resource + "/pins", "PUT", {
      version: { ...scope, revision },
      pinned,
    });
  const sweep = (id = crypto.randomUUID(), service = app) =>
    call(
      "/retention/cleanup",
      "POST",
      undefined,
      undefined,
      admin.token,
      id,
      service,
    );
  const change = async (
    revision: number,
    content: Record<string, unknown> | null,
    base: { revision: number } | { commitId: string } = {
      revision: revision - 1,
    },
  ): Promise<Publication> => ({
    operation: "publish",
    checkpoint: null,
    candidate: { ...scope, revision },
    commit: {
      ...scope,
      commitId: crypto.randomUUID(),
      signatures: [],
      changes: [
        {
          ...legacy.body.commit.changes[0],
          content,
          base,
          operation: content === null ? "delete" : "update",
          digest: await digest(content),
          nonce: nonce(),
        },
      ],
    },
  });
  return { root, call, etag, pin, sweep, send, load, change };
}

test("instance defaults, Namespace overrides, and pinning require the correct authority and preconditions", async (t) => {
  for (const db of await hosts(t)) {
    const { root, call, etag, pin } = await start(db);
    const stale = await etag();
    assert.equal(
      (await call("/retention", "PUT", zero, await etag(root), root)).status,
      204,
    );
    assert.deepEqual(await (await call("/retention")).json(), {
      ...zero,
      inherited: true,
      pins: [],
    });
    assert.equal((await call("/retention", "PUT", zero, stale)).status, 412);
    assert.equal((await call("/retention", "PUT", zero)).status, 428);
    assert.equal(
      (await call("/retention", "PUT", { ...zero, keepDays: -1 }, await etag()))
        .status,
      400,
    );
    const override = { ...zero, keepDays: 8 };
    assert.equal(
      (await call("/retention", "PUT", override, await etag())).status,
      204,
    );
    assert.deepEqual(await (await call("/retention")).json(), {
      ...override,
      inherited: false,
      pins: [],
    });
    assert.equal((await pin(1, true)).status, 404);
    const issued = await call("/tokens", "POST", {
      name: "limited",
      permission: "admin",
      expiresAt: null,
      scope: { kinds: ["Example"] },
    });
    const { token } = (await issued.json()) as { token: string };
    for (const [path, method] of [
      ["/retention", "GET"],
      ["/retention", "PUT"],
      ["/retention/cleanup", "POST"],
      [resource + "/pins", "PUT"],
      [resource + "/revisions/1/restore", "GET"],
    ]) {
      assert.equal(
        (await call(path, method, undefined, undefined, token)).status,
        403,
      );
    }
  }
});

test("pruning rechecks pins, survives interrupted cleanup, preserves ancestry and tombstones and refunds only once", async (t) => {
  for (const db of await hosts(t)) {
    const { root, call, etag, pin, sweep, send, load, change } =
      await start(db);
    const first = await send(legacy.body);
    await send(await change(2, { value: "新" }, { commitId: first.commitId }));
    await send(await change(3, { value: "head" }));
    assert.equal(
      (await call("/retention", "PUT", zero, await etag())).status,
      204,
    );
    const before = await load();
    const race = createApp(
      {
        read: db.read.bind(db),
        batch: async (steps) => {
          assert.equal((await pin(2, true)).status, 204);
          await db.batch(steps);
        },
      },
      root,
    );
    assert.equal((await sweep(crypto.randomUUID(), race)).status, 412);
    assert.deepEqual(await (await sweep()).json(), {
      removed: 0,
      freedBytes: 0,
    });
    assert.equal((await pin(2, false)).status, 204);
    const interrupted = createApp(
      {
        read: db.read.bind(db),
        batch: (steps) =>
          db.batch([...steps, { sql: "INSERT INTO sync_guard VALUES(0)" }]),
      },
      root,
    );
    const request = crypto.randomUUID();
    assert.equal((await sweep(request, interrupted)).status, 412);
    assert.equal((await load()).used, before.used);
    assert.equal((await call(resource + "/revisions/1/restore")).status, 200);
    await db.batch([{ sql: "UPDATE namespaces SET quota=1" }]);
    const result = (await (await sweep(request)).json()) as {
      removed: number;
      freedBytes: number;
    };
    assert.equal(result.removed, 2);
    assert.ok(result.freedBytes > 0);
    assert.deepEqual(await (await sweep(request)).json(), result);
    const after = await load();
    assert.equal(before.used - after.used, result.freedBytes);
    assert.deepEqual(
      await db.read(
        "SELECT sum(length(CAST(body AS BLOB))) used FROM publications",
      ),
      [{ used: after.used }],
    );
    assert.equal(before.head, after.head);
    assert.equal((await pin(1, true)).status, 410);
    assert.equal((await call(resource + "/revisions/1/restore")).status, 410);
    const retained = (await (await call(resource + "/revisions")).json()) as {
      items: { revision: number }[];
    };
    assert.deepEqual(
      retained.items.map((x) => x.revision),
      [3],
    );
    await db.batch([{ sql: "UPDATE namespaces SET quota=1000000" }]);
    assert.equal((await pin(3, true)).status, 204);
    await send(await change(4, null));
    assert.equal((await call(resource + "/revisions/4/restore")).status, 409);
    const commit = (await (
      await call(resource + "/revisions/3/restore")
    ).json()) as Commit;
    assert.equal(commit.changes[0].operation, "restore");
    assert.deepEqual(commit.changes[0].base, { revision: 4 });
    const version = await send({
      operation: "publish",
      candidate: { ...scope, revision: 5 },
      checkpoint: null,
      commit,
    });
    assert.equal(version.revision, 5);
    await pin(3, false);
    assert.equal(
      ((await (await sweep()).json()) as { removed: number }).removed,
      1,
    );
    const items = (await (await call(resource + "/revisions")).json()) as {
      items: { revision: number }[];
    };
    assert.deepEqual(
      items.items.map((x) => x.revision),
      [4, 5],
    );
  }
});

test("signed history restores an entire atomic group as a fresh unsigned proposal without moving the head", async (t) => {
  for (const db of await hosts(t)) {
    const { call, etag, sweep, send, load } = await start(db);
    for (const vector of [legacy, populated, ...history])
      await send(vector.body);
    await call("/retention", "PUT", zero, await etag());
    const source = history[0].body.commit;
    const path =
      "/resources/" + source.changes[0].resourceId + "/revisions/3/restore";
    const draft = (await (await call(path)).json()) as Commit;
    assert.deepEqual(draft.signatures, []);
    assert.notEqual(draft.commitId, source.commitId);
    assert.equal(draft.changes.length, 2);
    assert.notEqual(draft.changes[0].nonce, source.changes[0].nonce);
    assert.deepEqual(
      draft.changes.map((ch) => ch.base),
      [{ revision: 5 }, { revision: 3 }],
    );
    const prior = await load();
    assert.equal((await call("/commits", "POST", draft)).status, 201);
    await assert.rejects(
      send({
        operation: "publish",
        candidate: { ...scope, revision: 6 },
        checkpoint: null,
        commit: draft,
      }),
      /mode mismatch/,
    );
    await sweep();
    assert.equal((await load()).head, prior.head);
    assert.equal((await call(path)).status, 200);
  }
});

test("rejected proposal retention cannot recycle IDs and pending work protects its merge bases", async (t) => {
  for (const db of await hosts(t)) {
    const { call, etag, sweep, send, change } = await start(db);
    await send(legacy.body);
    const pending = (await change(2, { pending: true })).commit;
    const denied = await change(2, { denied: true });
    assert.equal((await call("/commits", "POST", pending)).status, 201);
    const receipt = (await (
      await call("/commits", "POST", denied.commit)
    ).json()) as { digest: string };
    assert.equal(
      (
        await call("/commits/" + denied.commit.commitId + "/reviews", "POST", {
          decision: "reject",
          epoch,
          digest: receipt.digest,
        })
      ).status,
      201,
    );
    await send(await change(2, { other: true }));
    await call("/retention", "PUT", zero, await etag());
    const result = (await (await sweep()).json()) as { removed: number };
    assert.equal(result.removed, 1);
    assert.equal((await call("/commits", "POST", denied.commit)).status, 409);
    await assert.rejects(
      send({ ...denied, candidate: { ...scope, revision: 3 } }),
      /reused/,
    );
    assert.equal((await call(resource + "/revisions/1/restore")).status, 200);
    assert.deepEqual(await db.read("SELECT id FROM proposals"), [
      { id: pending.commitId },
    ]);
  }
});

test("cleanup respects both retention windows and charges the retained review and publication evidence", async (t) => {
  for (const db of await hosts(t)) {
    const { call, etag, send, load, sweep, change } = await start(db);
    const id = legacy.body.commit.commitId;
    const request = crypto.randomUUID();
    const proposal = await call(
      "/commits",
      "POST",
      legacy.body.commit,
      undefined,
      undefined,
      request,
    );
    const { digest } = (await proposal.json()) as { digest: string };
    assert.equal(
      (
        await call("/commits/" + id + "/reviews", "POST", {
          epoch,
          digest,
          decision: "approve",
        })
      ).status,
      201,
    );
    await send(legacy.body);
    await send(await change(2, { v: 2 }));
    await send(await change(3, { v: 3 }));
    await call("/retention", "PUT", { ...zero, keepDays: 1 }, await etag());
    assert.deepEqual(await (await sweep()).json(), {
      removed: 0,
      freedBytes: 0,
    });
    await call("/retention", "PUT", { ...zero, keepLatest: 2 }, await etag());
    const before = await load();
    const result = (await (await sweep()).json()) as {
      removed: number;
      freedBytes: number;
    };
    assert.equal(result.removed, 1);
    assert.ok(result.freedBytes > 0);
    const after = await load();
    assert.equal(before.used - after.used, result.freedBytes);
    const [evidence] = await db.read<{ body: string; decision: string }>(
      "SELECT body,decision FROM proposals",
    );
    assert.equal(JSON.parse(evidence.body).pruned, true);
    assert.equal(JSON.parse(evidence.decision).decision, "approve");
    assert.deepEqual(
      await db.read(`
    SELECT sum(length(CAST(body AS BLOB)))+
    (SELECT sum(length(CAST(body AS BLOB))+length(CAST(decision AS BLOB))) FROM proposals) used
    FROM publications`),
      [{ used: after.used }],
    );
    assert.equal(
      (
        await call(
          "/receipts/" +
            id +
            "?epoch=" +
            epoch +
            "&operation=proposal&requestId=" +
            request,
        )
      ).status,
      200,
    );
  }
});

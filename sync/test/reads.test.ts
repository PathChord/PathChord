import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { Hono } from "hono";
import type { TokenInfo, Selector } from "../src/grants.ts";
import { verifyInclusion } from "../src/merkle.ts";
import { Conflict, type Head, type Receipt } from "../src/publication.ts";
import type { Publication } from "../src/protocol.ts";
import { reads } from "../src/reads.ts";
import {
  createNamespace,
  type NamespaceRow,
} from "../src/storage/namespaces.ts";
import type { Access } from "../src/storage/access.ts";
import type { Bind, Database } from "../src/storage/db.ts";
import { publish, publicationTag } from "../src/storage/publish.ts";
import { hosts } from "./hosts.ts";

type Vector = { body: Publication; receipt: Receipt; head: Head };
const { history } = JSON.parse(
  readFileSync(
    new URL("../fixtures/publications.json", import.meta.url),
    "utf8",
  ),
) as { history: Vector[] };
const { namespaceId: ns, epoch } = history[0].receipt;
const [visible, hidden, separate] = history[0].body.commit.changes;
const filter = (selector: Selector) =>
  "filter=" + encodeURIComponent(JSON.stringify(selector));

async function fixture(db: Database) {
  const { admin } = await createNamespace(
    db,
    { name: "test", namespaceId: ns },
    crypto.randomUUID(),
  );
  const head: Head = {
    namespaceId: ns,
    epoch,
    revision: history[0].receipt.revision - 1,
    digest: null,
    checkpoint: history[0].body.checkpoint!.parentDigest,
    frozen: false,
  };
  await db.batch([
    {
      sql: "UPDATE namespaces SET epoch=?,head=? WHERE id=?",
      args: [epoch, JSON.stringify(head), ns],
    },
  ]);
  async function load() {
    return (
      await db.read<NamespaceRow>("SELECT * FROM namespaces WHERE id=?", ns)
    )[0];
  }
  async function write(index: number) {
    const row = await load();
    await publish(
      db,
      row,
      admin.info,
      history[index].body,
      crypto.randomUUID(),
      await publicationTag(row),
    );
  }
  const app = new Hono<{ Variables: { access: Access } }>().basePath("/api/v1");
  let actor: TokenInfo = admin.info;
  app.onError(
    (error) =>
      new Response(null, {
        status: error instanceof Conflict ? error.status : 500,
      }),
  );
  app.use("*", async (c, next) => {
    c.set("access", { row: await load(), actor });
    await next();
  });
  reads(app, db);
  await write(0);
  return {
    write,
    as(info: TokenInfo) {
      actor = info;
    },
    reader(scope?: Selector): TokenInfo {
      return {
        ...admin.info,
        grant: {
          name: "reader",
          permission: "read",
          expiresAt: null,
          ...(scope ? { scope } : {}),
        },
      };
    },
    get(path: string, headers: Record<string, string> = {}) {
      return app.request("/api/v1/namespaces/" + ns + path, { headers });
    },
  };
}

test("changes and history respect both visibility checks and filter boundaries", async (t) => {
  for (const db of await hosts(t)) {
    const f = await fixture(db);
    const sel = { names: ["visible"] };
    f.as(f.reader(sel));
    const r = await f.get("/changes");
    assert.equal(r.status, 200);
    const page = (await r.json()) as any;
    assert.equal(page.items.length, 1);
    const item = page.items[0];
    assert.deepEqual(item.change, visible);
    assert.equal(item.groupEnd, true);
    assert.equal(item.truncated, false);
    assert.ok(
      await verifyInclusion(item.change, item.proof, {
        root: history[0].body.checkpoint!.root,
        count: 3,
      }),
    );
    assert.equal(JSON.stringify(page).includes(hidden.resourceId), false);
    const historyFor = (id: string) => f.get("/resources/" + id + "/revisions");
    for (const id of [hidden.resourceId, crypto.randomUUID()])
      assert.equal((await historyFor(id)).status, 404);
    f.as(f.reader());
    const filtered = (await (
      await f.get("/changes?" + filter(sel))
    ).json()) as any;
    assert.equal(filtered.items.length, 1);
    assert.equal(filtered.items[0].truncated, true);
    assert.equal(JSON.stringify(filtered).includes(hidden.resourceId), false);
    await f.write(1);
    f.as(f.reader(sel));
    assert.equal((await historyFor(visible.resourceId)).status, 404);
    f.as(f.reader({ names: ["renamed"] }));
    const renamed = (await (
      await historyFor(visible.resourceId)
    ).json()) as any;
    assert.deepEqual(
      renamed.items.map((x: any) => x.change.metadata.name),
      ["renamed"],
    );
    await f.write(2);
    assert.equal((await historyFor(visible.resourceId)).status, 404);
  }
});

test("manifest resumes visible deltas, isolates hidden writes and scopes page cursors", async (t) => {
  for (const db of await hosts(t)) {
    const f = await fixture(db);
    const all = f.reader();
    f.as(all);
    const m = await f.get("/manifest");
    const tag = m.headers.get("etag")!;
    assert.ok(tag);
    assert.equal(
      (await f.get("/manifest", { "If-None-Match": tag })).status,
      304,
    );
    const anchor = ((await m.json()) as any).cursor;
    const page = (await (await f.get("/changes?limit=1")).json()) as any;
    assert.equal(page.items[0].groupEnd, false);
    const continuation = "/changes?cursor=" + page.nextCursor;
    const end = (await (await f.get(continuation)).json()) as any;
    assert.equal(end.items.length, 2);
    assert.equal(end.items[0].groupEnd, true);
    assert.equal(end.nextCursor, null);
    assert.equal(
      (await f.get(continuation + "&" + filter({ names: ["visible"] }))).status,
      410,
    );
    f.as({ ...all, tokenId: crypto.randomUUID() });
    assert.equal((await f.get(continuation)).status, 410);
    f.as({ ...all, state: "revoked" });
    assert.equal((await f.get(continuation)).status, 401);
    f.as({
      ...all,
      grant: { ...all.grant, expiresAt: new Date(0).toISOString() },
    });
    assert.equal(
      (await f.get("/manifest", { "If-None-Match": tag })).status,
      401,
    );
    const scoped = f.reader({ names: [separate.metadata.name] });
    f.as(scoped);
    const limitedTag = (await f.get("/manifest")).headers.get("etag")!;
    assert.notEqual(tag, limitedTag);
    assert.equal((await f.get(continuation)).status, 410);
    await f.write(1);
    assert.equal(
      (await f.get("/manifest", { "If-None-Match": limitedTag })).status,
      304,
    );
    f.as(all);
    assert.equal(
      (await f.get("/manifest", { "If-None-Match": tag })).status,
      200,
    );
    assert.equal((await f.get(continuation)).status, 410);
    const delta = (await (
      await f.get("/changes?cursor=" + anchor)
    ).json()) as any;
    assert.deepEqual(
      delta.items.map((x: any) => x.change.metadata.name),
      ["renamed"],
    );
  }
});

test("invalid cursors, repeated parameters and malformed selectors are rejected", async (t) => {
  for (const db of await hosts(t)) {
    const f = await fixture(db);
    for (const query of [
      "limit=0",
      "limit=101",
      "limit=1&limit=2",
      "limit=x",
      "filter=null",
      "filter=%7B%7D",
      "filter=%7D",
      "filter=abc",
      "extra=1",
      "filter=" + encodeURIComponent('{"names":["x"],"names":["y"]}'),
    ]) {
      assert.equal((await f.get("/changes?" + query)).status, 400, query);
    }
    assert.equal((await f.get("/changes?cursor=bad")).status, 410);
    assert.equal(
      (
        await f.get(
          "/resources/" + visible.resourceId + "/revisions?filter=%7B%7D",
        )
      ).status,
      400,
    );
  }
});

test("generation changes during projection discard both bodies and cached responses", async (t) => {
  for (const db of await hosts(t)) {
    let race = false;
    const f = await fixture({
      batch: db.batch.bind(db),
      async read<T>(sql: string, ...params: Bind[]) {
        const rows = await db.read<T>(sql, ...params);
        if (
          race &&
          sql.includes("FROM publications p") &&
          sql.includes("AS position")
        ) {
          race = false;
          await db.batch([
            {
              sql: "UPDATE namespaces SET generation=generation+1 WHERE id=?",
              args: [ns],
            },
          ]);
        }
        return rows;
      },
    });
    const tag = (await f.get("/manifest")).headers.get("etag")!;
    race = true;
    assert.equal(
      (await f.get("/manifest", { "If-None-Match": tag })).status,
      410,
    );
    race = true;
    assert.equal((await f.get("/changes")).status, 410);
    assert.equal((await f.get("/changes")).status, 200);
  }
});

test("partial exports and two-sided comparisons reauthorize every version and proof", async (t) => {
  for (const db of await hosts(t)) {
    const f = await fixture(db);
    const initial = (await (await f.get("/export?limit=1")).json()) as any;
    assert.equal(initial.complete, false);
    assert.ok(initial.nextCursor);
    const continuation = "/export?cursor=" + initial.nextCursor;
    assert.equal(
      (await f.get("/changes?cursor=" + initial.nextCursor)).status,
      410,
    );
    await f.write(1);
    assert.equal((await f.get(continuation)).status, 410);
    const path = (id: string) =>
      "/resources/" +
      id +
      "/diff?from=" +
      history[0].receipt.revision +
      "&to=" +
      history[1].receipt.revision;
    const diff = path(visible.resourceId);
    const result = (await (await f.get(diff)).json()) as any;
    assert.deepEqual(result.before.change, visible);
    assert.equal(result.after.change.metadata.name, "renamed");
    assert.equal(JSON.stringify(result).includes(hidden.resourceId), false);
    assert.equal((await f.get(diff + "&from=1")).status, 400);
    for (const name of ["visible", "renamed"]) {
      f.as(f.reader({ names: [name] }));
      for (const url of [
        diff,
        path(hidden.resourceId),
        path(crypto.randomUUID()),
      ])
        assert.equal((await f.get(url)).status, 404);
      const partial = (await (await f.get("/export")).json()) as any;
      assert.equal(JSON.stringify(partial).includes(hidden.resourceId), false);
      assert.equal(partial.items.length, name === "visible" ? 0 : 1);
      assert.equal(partial.complete, false);
    }
    f.as({ ...f.reader(), state: "revoked" });
    for (const url of [diff, continuation])
      assert.equal((await f.get(url)).status, 401);
  }
});

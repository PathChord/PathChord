import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { Hono } from "hono";
import type { TokenInfo } from "../src/grants.ts";
import { verifyInclusion } from "../src/merkle.ts";
import { proposals } from "../src/proposals.ts";
import type { Commit, Publication } from "../src/protocol.ts";
import { Conflict } from "../src/publication.ts";
import type { Access } from "../src/storage/access.ts";
import type { Database } from "../src/storage/db.ts";
import {
  createNamespace,
  type NamespaceRow,
} from "../src/storage/namespaces.ts";
import { publish, publicationTag } from "../src/storage/publish.ts";
import { hosts } from "./hosts.ts";

const {
  history,
  legacy,
}: { history: { body: Publication }[]; legacy: { body: Publication } } =
  JSON.parse(
    readFileSync(
      new URL("../fixtures/publications.json", import.meta.url),
      "utf8",
    ),
  );

async function setup(db: Database, quotaBytes = 1024 * 1024) {
  const { namespace, admin } = await createNamespace(
    db,
    { name: "test", quotaBytes },
    crypto.randomUUID(),
  );
  const { namespaceId, epoch } = namespace;
  const commit: Commit = {
    ...structuredClone(history[0].body.commit),
    namespaceId,
    epoch,
    signatures: [],
  };
  const load = async () =>
    (
      await db.read<NamespaceRow>(
        "SELECT * FROM namespaces WHERE id=?",
        namespaceId,
      )
    )[0];
  const app = new Hono<{ Variables: { access: Access } }>();
  let actor = admin.info;
  app.onError(
    (err) =>
      new Response(null, {
        status: err instanceof Conflict ? err.status : 500,
      }),
  );
  app.use("/namespaces/:ns/*", async (c, next) => {
    c.set("access", { row: await load(), actor });
    await next();
  });
  proposals(app, db);
  const base = "/namespaces/" + namespaceId;
  function get(path: string) {
    return app.request(base + path);
  }
  function post(
    path: string,
    body: unknown,
    request: string = crypto.randomUUID(),
  ) {
    return app.request(base + path, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "idempotency-key": request,
      },
      body: JSON.stringify(body),
    });
  }
  const receipt = (operation: string, requestId: string) =>
    get(
      "/receipts/" +
        commit.commitId +
        "?" +
        new URLSearchParams({ epoch, operation, requestId }),
    );
  return {
    post,
    get,
    load,
    commit,
    receipt,
    admin: actor,
    setActor: (value: TokenInfo) => {
      actor = value;
    },
  };
}

test("proposal, review and publication receipts have independent operations and do not retry a mutation", async (t) => {
  for (const db of await hosts(t)) {
    const { post, get, load, commit, receipt, admin } = await setup(db);
    const request = crypto.randomUUID();
    const initial = await load();
    const res = await post("/commits", commit, request);
    assert.equal(res.status, 201);
    const saved = (await res.json()) as { digest: string; revision?: number };
    assert.equal(saved.revision, undefined);
    assert.deepEqual(await (await receipt("proposal", request)).json(), saved);
    assert.equal((await receipt("review", request)).status, 404);
    const path = "/commits/" + commit.commitId + "/reviews";
    const decision = {
      epoch: commit.epoch,
      digest: saved.digest,
      decision: "approve",
    };
    assert.equal(
      (await post(path, { ...decision, digest: "0".repeat(64) })).status,
      412,
    );
    const review = await post(path, decision, request);
    assert.equal(review.status, 201);
    assert.deepEqual(await (await receipt("review", request)).json(), saved);
    const reviewed = await load();
    assert.equal(reviewed.head, initial.head);
    assert.equal(reviewed.generation, initial.generation + 2);
    assert.equal((await post(path, decision, request)).status, 201);
    assert.equal(
      (await post(path, { ...decision, decision: "reject" }, request)).status,
      409,
    );
    assert.deepEqual(await load(), reviewed);
    const result = await publish(
      db,
      reviewed,
      admin,
      {
        ...legacy.body,
        commit,
        candidate: {
          epoch: commit.epoch,
          namespaceId: commit.namespaceId,
          revision: 1,
        },
      },
      request,
      await publicationTag(reviewed),
    );
    const after = await load();
    assert.deepEqual(await (await receipt("publish", request)).json(), result);
    assert.deepEqual(await (await receipt("proposal", request)).json(), saved);
    assert.deepEqual(
      ((await (await get("/commits")).json()) as { items: unknown[] }).items,
      [],
    );
    assert.deepEqual(await load(), after);
  }
});

test("scope precedes local filters, including across pages and replays", async (t) => {
  for (const db of await hosts(t)) {
    const { post, get, load, commit, receipt, admin, setActor } =
      await setup(db);
    const request = crypto.randomUUID();
    assert.equal((await post("/commits", commit, request)).status, 201);
    type Page = {
      items: Array<{
        change: Commit["changes"][number];
        proof: Parameters<typeof verifyInclusion>[1];
        root: string;
        groupEnd: boolean;
        truncated: boolean;
      }>;
      nextCursor: string | null;
    };
    const page = async (query: string) =>
      (await get("/commits?" + query)).json() as Promise<Page>;
    const first = await page("limit=1");
    const item = first.items[0];
    assert.equal(item.groupEnd, false);
    assert.equal(item.truncated, false);
    assert.ok(
      await verifyInclusion(item.change, item.proof, {
        root: item.root,
        count: item.proof.count,
      }),
    );
    const onward = "cursor=" + first.nextCursor;
    const second = await page(onward);
    assert.equal(second.items.length, 2);
    assert.equal(second.items[0].groupEnd, true);
    const filter =
      "filter=" + encodeURIComponent(JSON.stringify({ names: ["visible"] }));
    assert.equal((await page(filter)).items[0].truncated, true);
    assert.equal((await get("/commits?" + onward + "&" + filter)).status, 410);
    setActor({
      ...admin,
      grant: { ...admin.grant, scope: { names: ["visible"] } },
    });
    const scoped = await page("");
    assert.equal(scoped.items.length, 1);
    assert.equal(scoped.items[0].truncated, false);
    assert.equal(scoped.items[0].groupEnd, true);
    assert.doesNotMatch(
      JSON.stringify(scoped),
      /hidden\.example|separate|ExampleExit/,
    );
    assert.equal((await receipt("proposal", request)).status, 404);
    assert.equal((await post("/commits", commit, request)).status, 404);
    assert.equal((await get("/commits?" + onward)).status, 410);
    setActor({ ...admin, tokenId: crypto.randomUUID() });
    assert.equal((await receipt("proposal", request)).status, 404);
    setActor(admin);
    const next = { ...commit, commitId: crypto.randomUUID() };
    assert.equal((await post("/commits", next)).status, 201);
    assert.equal((await get("/commits?" + onward)).status, 410);
    assert.equal((await load()).generation, 2);
  }
});

test("rejection, access checks, freezing and quota never silently publish", async (t) => {
  for (const db of await hosts(t)) {
    const { post, get, load, commit, receipt, admin, setActor } =
      await setup(db);
    setActor({ ...admin, grant: { ...admin.grant, permission: "read" } });
    assert.equal((await post("/commits", commit)).status, 403);
    setActor(admin);
    const key = crypto.randomUUID();
    const res = await post("/commits", commit, key);
    assert.equal(res.status, 201);
    const { digest } = (await res.json()) as { digest: string };
    const review = "/commits/" + commit.commitId + "/reviews";
    assert.equal(
      (await post(review, { epoch: commit.epoch, digest, decision: "reject" }))
        .status,
      201,
    );
    assert.equal((await get("/commits")).status, 200);
    assert.deepEqual(
      ((await (await get("/commits")).json()) as { items: unknown[] }).items,
      [],
    );
    const current = await load();
    await db.batch([
      {
        sql: "UPDATE namespaces SET head=? WHERE id=?",
        args: [
          JSON.stringify({ ...JSON.parse(current.head), frozen: true }),
          current.id,
        ],
      },
    ]);
    assert.equal(
      (await post("/commits", { ...commit, commitId: crypto.randomUUID() }))
        .status,
      409,
    );
    assert.equal((await receipt("proposal", key)).status, 200);
    assert.equal((await load()).generation, current.generation);
    const small = await setup(db, 1);
    assert.equal((await small.post("/commits", small.commit)).status, 507);
    assert.equal((await small.load()).used, 0);
  }
});

test("an offline draft must reference a known parent for the same authorized resource", async (t) => {
  for (const db of await hosts(t)) {
    const { post, get, load, commit, admin, setActor } = await setup(db);
    const child = {
      ...structuredClone(history[1].body.commit),
      namespaceId: commit.namespaceId,
      epoch: commit.epoch,
      signatures: [],
    };
    assert.equal((await post("/commits", child)).status, 404);
    assert.equal((await post("/commits", commit)).status, 201);
    const wrong = structuredClone(child);
    wrong.changes[0].resourceId = crypto.randomUUID();
    assert.equal((await post("/commits", wrong)).status, 404);
    setActor({
      ...admin,
      grant: { ...admin.grant, scope: { names: ["renamed"] } },
    });
    assert.equal((await post("/commits", child)).status, 404);
    setActor(admin);
    assert.equal((await post("/commits", child)).status, 201);
    setActor({
      ...admin,
      grant: { ...admin.grant, scope: { names: ["renamed"] } },
    });
    assert.deepEqual(
      ((await (await get("/commits")).json()) as { items: unknown[] }).items,
      [],
    );
    assert.equal((await load()).generation, 2);
  }
});

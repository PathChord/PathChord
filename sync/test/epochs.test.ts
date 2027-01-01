import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createApp } from "../src/app.ts";
import { createNamespace, secret } from "../src/storage/namespaces.ts";
import { authenticate, issueDevice } from "../src/storage/access.ts";
import { epochStatement, type EpochPublication } from "../src/epochs.ts";
import { digest, nonce } from "../src/merkle.ts";
import type { Change } from "../src/protocol.ts";
import { transfer } from "../tools/import.ts";
import { hosts } from "./hosts.ts";

const vectors = JSON.parse(
  readFileSync(
    new URL("../fixtures/publications.json", import.meta.url),
    "utf8",
  ),
);
const id = () => crypto.randomUUID();
for (const signed of [false, true])
  test(`Epoch change preserves ${signed ? "signed" : "unsigned"} evidence and high-water marks on both stores`, async (t) => {
    const adapters = await hosts(t);
    // Storage checks structural signature evidence. Trust is checked by the client.
    const fixture = signed ? vectors.empty : vectors.legacy;
    const { namespaceId, epoch } = fixture.body.candidate;
    const [from, to] = signed ? adapters.reverse() : adapters;
    const app = createApp(from, secret());
    const { admin } = await createNamespace(
      from,
      { namespaceId, name: "epoch" },
      id(),
    );
    await from.batch([
      {
        sql: "UPDATE namespaces SET epoch=?,head=json_set(head,'$.epoch',?) WHERE id=?",
        args: [epoch, epoch, namespaceId],
      },
    ]);
    const restricted = await issueDevice(
      from,
      await authenticate(from, namespaceId, admin.token),
      id(),
      {
        permission: "admin",
        name: "restricted",
        expiresAt: null,
        scope: { names: ["no-matches"] },
      },
    );
    const base = "/api/v1/namespaces/" + namespaceId;
    function get(path: string, token = admin.token) {
      return app.request(base + path, {
        headers: { Authorization: "Bearer " + token },
      });
    }
    function post(
      path: string,
      body: unknown,
      tag: string,
      key: string = id(),
      token = admin.token,
    ) {
      return app.request(base + path, {
        method: "POST",
        headers: {
          Authorization: "Bearer " + token,
          "Content-Type": "application/json",
          "Idempotency-Key": key,
          "If-Match": tag,
        },
        body: JSON.stringify(body),
      });
    }
    const first = id();
    const tag = async () => (await get("")).headers.get("etag")!;
    const original = await post(
      "/publications",
      fixture.body,
      await tag(),
      first,
    );
    assert.equal(original.status, 201);
    const old = await original.json();
    const before = await tag();
    const previousCheckpoint = fixture.head.checkpoint;
    const transition = {
      incomplete: true as const,
      previousEpoch: epoch,
      previousRevision: 1,
      previousDigest: old.digest,
      previousCheckpoint,
      covered: [
        { revision: 1, digest: previousCheckpoint ?? old.digest },
        { revision: 100, digest: "23".repeat(32) },
      ],
      decisionDigest: await digest({ approved: "local plan" }),
      revision: 101,
    };
    const next = id();
    const candidate = { namespaceId, epoch: next, revision: 101 };
    const commit = {
      namespaceId,
      epoch: next,
      commitId: id(),
      transition,
      signatures: fixture.body.commit.signatures,
      changes: fixture.body.commit.changes.map((c: Change) => ({
        ...c,
        operation: "update",
        base: { commitId: old.commitId },
        nonce: nonce(),
      })),
    };
    const statement = await epochStatement(commit);
    const checkpoint = signed
      ? {
          ...fixture.body.checkpoint,
          ...candidate,
          commitId: commit.commitId,
          parentDigest: previousCheckpoint,
          root: statement.root,
        }
      : null;
    if (checkpoint) delete checkpoint.genesis;
    const body: EpochPublication = {
      operation: "epoch",
      candidate,
      commit,
      checkpoint,
    };
    assert.equal(
      (await post("/epochs", body, before, id(), restricted.token)).status,
      403,
    );
    assert.equal((await post("/epochs", body, "stale")).status, 412);
    assert.equal(
      (
        await post(
          "/epochs",
          { ...body, candidate: { ...candidate, revision: 100 } },
          before,
        )
      ).status,
      409,
    );
    assert.equal(
      (
        await post(
          "/epochs",
          {
            ...body,
            commit: {
              ...commit,
              transition: { ...transition, previousDigest: "34".repeat(32) },
            },
          },
          before,
        )
      ).status,
      409,
    );
    if (signed) {
      assert.equal(
        (await post("/epochs", { ...body, checkpoint: null }, before)).status,
        409,
      );
      assert.equal(
        (
          await post(
            "/epochs",
            { ...body, commit: { ...commit, signatures: [] } },
            before,
          )
        ).status,
        409,
      );
    } else {
      assert.equal(
        (
          await post(
            "/epochs",
            { ...body, commit: { ...commit, changes: [] } },
            before,
          )
        ).status,
        409,
      );
    }
    assert.equal(await tag(), before);
    const key = id();
    await from.batch([
      {
        sql: "CREATE TRIGGER interrupt_transition BEFORE INSERT ON receipts WHEN NEW.operation='epoch' BEGIN SELECT RAISE(ABORT,'sync_precondition'); END",
      },
    ]);
    assert.equal((await post("/epochs", body, before, key)).status, 412);
    assert.equal(await tag(), before);
    assert.deepEqual(
      await from.read("SELECT epoch FROM publications WHERE epoch=?", next),
      [],
    );
    await from.batch([{ sql: "DROP TRIGGER interrupt_transition" }]);
    const accepted = await post("/epochs", body, before, key);
    assert.equal(accepted.status, 201);
    const receipt = await accepted.json();
    assert.equal(receipt.revision, 101);
    assert.deepEqual(
      await (await post("/epochs", body, before, key)).json(),
      receipt,
    );
    assert.notEqual(
      (await post("/publications", fixture.body, await tag())).status,
      201,
    );
    const tip = await (await get("/publications/candidate")).json();
    assert.deepEqual(tip.candidate, { ...candidate, revision: 102 });
    const publicEvidence = await (
      await get("/epochs/" + next, restricted.token)
    ).json();
    assert.deepEqual(publicEvidence.statement, statement);
    assert(!JSON.stringify(publicEvidence).includes("resourceId"));
    const allEvidence = await (
      await get("/trust-evidence", restricted.token)
    ).json();
    assert.equal(allEvidence.items.at(-1).type, "epoch");
    if (signed) assert.equal(allEvidence.items[0].type, "genesis");
    const changes = await (await get("/changes")).json();
    assert.equal(changes.items.length, commit.changes.length);
    const oldReceipt = await get(
      "/receipts/" +
        old.commitId +
        "?epoch=" +
        epoch +
        "&operation=" +
        fixture.body.operation +
        "&requestId=" +
        first,
    );
    assert.equal(oldReceipt.status, 200);
    const archive = await (
      await post("/exports", { epoch: next, confirmed: true }, await tag())
    ).json();
    const chunks = [];
    for (const i of archive.chunks.keys())
      chunks.push(
        Buffer.from(
          await (
            await get("/exports/" + archive.digest + "/chunks/" + i)
          ).arrayBuffer(),
        ).toString("base64"),
      );
    const dest = createApp(to, secret());
    const fresh = await createNamespace(
      to,
      { namespaceId, name: "backup" },
      id(),
      true,
    );
    const send: typeof fetch = async (url, init) =>
      dest.request(String(url), init);
    assert(
      await transfer(
        "https://new.invalid",
        JSON.stringify({ archive, chunks }),
        fresh.admin.token,
        async () => true,
        send,
      ),
    );
    assert.deepEqual(
      await to.read("SELECT head FROM namespaces"),
      await from.read("SELECT head FROM namespaces"),
    );
    assert.deepEqual(
      await to.read(
        "SELECT epoch,revision FROM publications ORDER BY revision",
      ),
      [
        { epoch, revision: 1 },
        { epoch: next, revision: 101 },
      ],
    );
  });

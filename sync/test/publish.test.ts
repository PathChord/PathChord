import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { canonicalize } from "../src/jcs.ts";
import type { TokenInfo } from "../src/grants.ts";
import type { Publication } from "../src/protocol.ts";
import { Conflict, type Head, type Receipt } from "../src/publication.ts";
import { propose } from "../src/review.ts";
import type { Database } from "../src/storage/db.ts";
import {
  createNamespace,
  type NamespaceRow,
} from "../src/storage/namespaces.ts";
import { publicationTag, publish } from "../src/storage/publish.ts";
import { hosts } from "./hosts.ts";

type Vector = { body: Publication; receipt: Receipt; head: Head };
const { empty, legacy, populated, history } = JSON.parse(
  readFileSync(
    new URL("../fixtures/publications.json", import.meta.url),
    "utf8",
  ),
) as {
  empty: Vector;
  legacy: Vector;
  populated: Vector;
  history: Vector[];
};

async function start(
  db: Database,
  first: Vector,
  quotaBytes = 10 * 1024 * 1024,
) {
  const { namespaceId, epoch, revision } = first.receipt;
  const { admin } = await createNamespace(
    db,
    { namespaceId, name: "fixture", quotaBytes },
    crypto.randomUUID(),
  );
  const initial: Head = {
    namespaceId,
    epoch,
    revision: revision - 1,
    checkpoint: first.body.checkpoint?.parentDigest ?? null,
    digest: null,
    frozen: false,
  };
  await db.batch([
    {
      sql: "UPDATE namespaces SET epoch=?,head=? WHERE id=?",
      args: [epoch, canonicalize(initial), namespaceId],
    },
  ]);
  const load = async () =>
    (
      await db.read<NamespaceRow>(
        "SELECT * FROM namespaces WHERE id=?",
        namespaceId,
      )
    )[0];
  const row = await load();
  const tag = await publicationTag(row);
  return { load, row, tag, admin: admin.info };
}

const status = (code: number) => (error: unknown) =>
  error instanceof Conflict && error.status === code;
const scoped = (admin: TokenInfo, ...names: string[]): TokenInfo => ({
  ...admin,
  grant: { ...admin.grant, permission: "write", scope: { names } },
});

test("publication persists every member, head, receipt and audit atomically on both hosts", async (t) => {
  for (const db of await hosts(t)) {
    const { load, row, admin, tag } = await start(db, history[0]);
    const firstRequest = crypto.randomUUID();
    let expectedUsage = 0;
    for (const [i, v] of history.entries()) {
      const snapshot = await load();
      const request = i === 0 ? firstRequest : crypto.randomUUID();
      const result = await publish(
        db,
        snapshot,
        admin,
        v.body,
        request,
        await publicationTag(snapshot),
      );
      assert.deepEqual(result, v.receipt);
      expectedUsage += new TextEncoder().encode(
        canonicalize(v.body),
      ).byteLength;
      const advanced = await load();
      assert.deepEqual(JSON.parse(advanced.head), v.head);
      assert.equal(advanced.generation, i + 1);
      assert.equal(advanced.used, expectedUsage);
      assert.deepEqual(
        await db.read(
          "SELECT body,receipt FROM publications WHERE ns=? AND revision=?",
          row.id,
          v.receipt.revision,
        ),
        [{ body: canonicalize(v.body), receipt: canonicalize(v.receipt) }],
      );
      assert.deepEqual(
        await db.read(
          "SELECT fingerprint,result FROM receipts WHERE ns=? AND request=?",
          row.id,
          request,
        ),
        [{ fingerprint: v.receipt.digest, result: canonicalize(v.receipt) }],
      );
      assert.deepEqual(
        await db.read(
          "SELECT target,actor FROM audit WHERE ns=? AND operation='publish' ORDER BY seq",
          row.id,
        ),
        history
          .slice(0, i + 1)
          .map((x) => ({ target: x.receipt.commitId, actor: admin.tokenId })),
      );
    }
    const result = await db.read<{ change: string }>(
      "SELECT change FROM resources WHERE ns=?",
      row.id,
    );
    assert.equal(result.length, 3);
    assert.deepEqual(
      result.map((r) => JSON.parse(r.change).metadata.name).sort(),
      ["final", "private-hongkong", "separate"],
    );
    // Replay succeeds after a later head with the original stale tag.
    const before = await load();
    assert.deepEqual(
      await publish(db, before, admin, history[0].body, firstRequest, tag),
      history[0].receipt,
    );
    await assert.rejects(
      publish(db, before, admin, history[1].body, firstRequest, tag),
      status(409),
    );
    assert.deepEqual(await load(), before);
  }
});

test("Genesis is full-admin-only, conditional on the original baseline and idempotent", async (t) => {
  for (const db of await hosts(t)) {
    for (const [startAt, v] of [
      [empty, empty],
      [legacy, populated],
    ]) {
      const { load, row, admin, tag } = await start(db, startAt);
      if (startAt === legacy) {
        await assert.rejects(
          publish(db, row, admin, v.body, crypto.randomUUID(), tag),
          status(412),
        );
        await publish(db, row, admin, legacy.body, crypto.randomUUID(), tag);
      }
      const current = await load();
      const precondition = await publicationTag(current);
      const request = crypto.randomUUID();
      const limited = {
        ...admin,
        grant: { ...admin.grant, scope: { kinds: ["Example"] } },
      };
      await assert.rejects(
        publish(db, current, limited, v.body, request, precondition),
        status(403),
      );
      await assert.rejects(
        publish(db, current, admin, v.body, request, ""),
        status(428),
      );
      assert.deepEqual(
        await publish(db, current, admin, v.body, request, precondition),
        v.receipt,
      );
      assert.deepEqual(
        await publish(db, await load(), admin, v.body, request, precondition),
        v.receipt,
      );
      await assert.rejects(
        publish(db, await load(), limited, v.body, request, precondition),
        status(403),
      );
      assert.deepEqual(JSON.parse((await load()).head), v.head);
    }
  }
});

test("a competing writer cannot advance the same candidate twice", async (t) => {
  for (const db of await hosts(t)) {
    const { load, row, admin, tag } = await start(db, legacy);
    const other = structuredClone(legacy.body);
    other.commit.commitId = crypto.randomUUID();
    const results = await Promise.allSettled(
      [legacy.body, other].map((body) =>
        publish(db, row, admin, body, crypto.randomUUID(), tag),
      ),
    );
    assert.equal(results.filter((r) => r.status === "fulfilled").length, 1);
    for (const result of results)
      if (result.status === "rejected")
        assert.ok(status(412)(result.reason), String(result.reason));
    assert.equal((await load()).generation, 1);
    for (const table of ["publications", "resources", "receipts", "audit"]) {
      const filter = table === "audit" ? " AND operation='publish'" : "";
      assert.equal(
        (
          await db.read(
            "SELECT 1 FROM " + table + " WHERE ns=?" + filter,
            row.id,
          )
        ).length,
        1,
      );
    }
  }
});

test("late storage failure and quota exhaustion leave no partial state", async (t) => {
  for (const db of await hosts(t)) {
    const { load, row, tag, admin } = await start(db, history[0]);
    const broken: Database = {
      read: db.read.bind(db),
      batch: (statements) =>
        db.batch([...statements, { sql: "INSERT INTO sync_guard VALUES(0)" }]),
    };
    const request = crypto.randomUUID();
    await assert.rejects(
      publish(broken, row, admin, history[0].body, request, tag),
    );
    assert.deepEqual(await load(), row);
    for (const table of ["publications", "resources", "receipts"]) {
      assert.deepEqual(
        await db.read("SELECT 1 FROM " + table + " WHERE ns=?", row.id),
        [],
      );
    }
    assert.deepEqual(
      await db.read(
        "SELECT 1 FROM audit WHERE ns=? AND operation='publish'",
        row.id,
      ),
      [],
    );
    assert.deepEqual(
      await publish(db, row, admin, history[0].body, request, tag),
      history[0].receipt,
    );
    const limited = await start(db, empty, 1);
    await assert.rejects(
      publish(db, limited.row, limited.admin, empty.body, request, limited.tag),
      status(507),
    );
    assert.deepEqual(await limited.load(), limited.row);
  }
});

test("every side of a rename, including on receipt replay, requires current permission", async (t) => {
  for (const db of await hosts(t)) {
    const { load, row, tag, admin } = await start(db, history[0]);
    const first = history[0].body;
    await assert.rejects(
      publish(
        db,
        row,
        scoped(admin, "visible"),
        first,
        crypto.randomUUID(),
        tag,
      ),
      status(403),
    );
    await publish(db, row, admin, first, crypto.randomUUID(), tag);
    const current = await load();
    const next = await publicationTag(current);
    const edit = history[1].body;
    const request = crypto.randomUUID();
    for (const name of ["visible", "renamed"]) {
      await assert.rejects(
        publish(db, current, scoped(admin, name), edit, request, next),
        status(403),
      );
    }
    const allowed = scoped(admin, "visible", "renamed");
    assert.deepEqual(
      await publish(db, current, allowed, edit, request, next),
      history[1].receipt,
    );
    assert.deepEqual(
      await publish(db, await load(), allowed, edit, request, next),
      history[1].receipt,
    );
    await assert.rejects(
      publish(db, await load(), scoped(admin, "renamed"), edit, request, next),
      status(403),
    );
    const after = await load();
    await publish(
      db,
      after,
      admin,
      history[2].body,
      crypto.randomUUID(),
      await publicationTag(after),
    );
    await assert.rejects(
      publish(db, await load(), allowed, edit, request, next),
      status(403),
    );
    await assert.rejects(
      publish(
        db,
        await load(),
        { ...admin, state: "revoked" },
        edit,
        request,
        next,
      ),
      status(403),
    );
  }
});

test("a draft receipt does not supply a formal predecessor", async (t) => {
  for (const db of await hosts(t)) {
    const { row, load, admin, tag } = await start(db, history[0]);
    const parent = history[0].body.commit;
    const receipt = await propose(history[0].head, parent);
    await db.batch([
      {
        sql: "INSERT INTO proposals(ns,epoch,id,body,digest) VALUES (?,?,?,?,?)",
        args: [
          row.id,
          row.epoch,
          parent.commitId,
          canonicalize(parent),
          receipt.digest,
        ],
      },
    ]);
    const orphan = structuredClone(history[1].body);
    orphan.candidate = history[0].body.candidate;
    await assert.rejects(
      publish(db, row, admin, orphan, crypto.randomUUID(), tag),
      status(412),
    );
    const unknown = structuredClone(orphan);
    unknown.commit.changes[0].base = { commitId: crypto.randomUUID() };
    await assert.rejects(
      publish(db, row, admin, unknown, crypto.randomUUID(), tag),
      status(412),
    );
    assert.deepEqual(await load(), row);
    await publish(db, row, admin, history[0].body, crypto.randomUUID(), tag);
  }
});

test("draft integrity, rejected proposals and payload checks precede mutation", async (t) => {
  for (const db of await hosts(t)) {
    const { row, admin, load, tag } = await start(db, legacy);
    const { commit } = legacy.body;
    const request = crypto.randomUUID();
    const receipt = await propose(legacy.head, commit);
    await db.batch([
      {
        sql: "INSERT INTO proposals(ns,epoch,id,body,digest) VALUES(?,?,?,?,?)",
        args: [
          row.id,
          row.epoch,
          commit.commitId,
          canonicalize(commit),
          receipt.digest,
        ],
      },
    ]);
    const malformed = structuredClone(legacy.body);
    malformed.commit.changes[0].content = { changed: true };
    await assert.rejects(
      publish(db, row, admin, malformed, request, tag),
      status(400),
    );
    const replacement = structuredClone(legacy.body);
    replacement.commit.changes[0].metadata.name = "changed";
    await assert.rejects(
      publish(db, row, admin, replacement, request, tag),
      status(409),
    );
    await assert.rejects(
      publish(db, row, scoped(admin, "changed"), replacement, request, tag),
      status(403),
    );
    await db.batch([
      {
        sql: "UPDATE proposals SET decision='reject' WHERE ns=?",
        args: [row.id],
      },
    ]);
    await assert.rejects(
      publish(db, row, admin, legacy.body, request, tag),
      status(409),
    );
    assert.deepEqual(await load(), row);
  }
});

test("Genesis races an unsigned publish or second initialization, never splits the two heads", async (t) => {
  for (const db of await hosts(t)) {
    for (const first of [empty, legacy]) {
      const { row, admin, tag, load } = await start(db, first);
      const genesis = structuredClone(empty.body);
      const other = structuredClone(first.body);
      // Structural host test: authorization of the actual signatures belongs to clients.
      for (const item of [
        genesis.candidate,
        genesis.commit,
        genesis.checkpoint!,
      ]) {
        item.namespaceId = row.id;
        item.epoch = row.epoch;
      }
      if (other.commit.genesis) {
        const { commitStatement } = await import("../src/merkle.ts");
        other.commit.commitId = crypto.randomUUID();
        const alternate = Buffer.from(
          other.commit.genesis.owner.split(" ")[1],
          "base64",
        );
        alternate[alternate.length - 1] ^= 1;
        other.commit.genesis.owner =
          "ssh-ed25519 " + alternate.toString("base64");
        const { createHash } = await import("node:crypto");
        const keyId =
          "SHA256:" +
          createHash("sha256")
            .update(alternate)
            .digest("base64")
            .replace(/=+$/, "");
        other.commit.signatures[0].keyId = keyId;
        other.checkpoint!.signatures[0].keyId = keyId;
        other.checkpoint!.genesis = other.commit.genesis;
        other.checkpoint!.commitId = other.commit.commitId;
        other.checkpoint!.root = (await commitStatement(other.commit)).root;
      }
      const failure: Database = {
        read: db.read.bind(db),
        batch: (statements) =>
          db.batch([
            ...statements,
            { sql: "INSERT INTO sync_guard VALUES(0)" },
          ]),
      };
      await assert.rejects(
        publish(failure, row, admin, genesis, crypto.randomUUID(), tag),
      );
      assert.deepEqual(await load(), row);
      const requests = [crypto.randomUUID(), crypto.randomUUID()];
      const bodies = [genesis, other];
      const results = await Promise.allSettled(
        bodies.map((body, i) =>
          publish(db, row, admin, body, requests[i], tag),
        ),
      );
      const winner = results.findIndex((r) => r.status === "fulfilled");
      assert.ok(winner >= 0);
      assert.equal(results[1 - winner].status, "rejected");
      const after = await load();
      const head = JSON.parse(after.head);
      assert.equal(head.revision, 1);
      assert.equal(!!head.checkpoint, !!bodies[winner].checkpoint);
      const receipt = await publish(
        db,
        after,
        admin,
        bodies[winner],
        requests[winner],
        tag,
      );
      assert.equal(receipt.revision, 1);
      const stale = structuredClone(legacy.body);
      stale.commit.namespaceId = row.id;
      stale.commit.epoch = row.epoch;
      stale.commit.commitId = crypto.randomUUID();
      stale.candidate = { namespaceId: row.id, epoch: row.epoch, revision: 2 };
      if (head.checkpoint)
        await assert.rejects(
          publish(
            db,
            after,
            admin,
            stale,
            crypto.randomUUID(),
            await publicationTag(after),
          ),
          status(412),
        );
      assert.deepEqual(await load(), after);
    }
  }
});

test("pruning ordinary payloads does not rewind the head or open a force path", async (t) => {
  for (const db of await hosts(t)) {
    const { admin, row, tag, load } = await start(db, history[0]);
    await publish(db, row, admin, history[0].body, crypto.randomUUID(), tag);
    const second = await load();
    await publish(
      db,
      second,
      admin,
      history[1].body,
      crypto.randomUUID(),
      await publicationTag(second),
    );
    // Simulate compaction of the first publication, keeping head, scope
    // metadata, receipts and checkpoint evidence in this fixture.
    await db.batch([
      {
        sql: "UPDATE publications SET body=json_remove(body,'$.commit.changes[0].content') WHERE ns=? AND revision=?",
        args: [row.id, history[0].receipt.revision],
      },
    ]);
    const current = await load();
    await assert.rejects(
      publish(db, current, admin, history[2].body, crypto.randomUUID(), "*"),
      status(412),
    );
    const next = await publish(
      db,
      current,
      admin,
      history[2].body,
      crypto.randomUUID(),
      await publicationTag(current),
    );
    assert.equal(next.revision, history[1].receipt.revision + 1);
  }
});

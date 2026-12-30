import assert from "node:assert/strict";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import {
  assertChanged,
  checkSchema,
  initialize,
  schemaVersion,
  type Database,
} from "../src/storage/db.ts";
import { canonicalize } from "../src/jcs.ts";
import type { Publication } from "../src/protocol.ts";
import type { Receipt } from "../src/publication.ts";
import { openSQLite } from "../src/storage/sqlite.ts";
import { hosts, openLocalD1 } from "./hosts.ts";

function tempDir(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "pathchord-sync-storage-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

const createExample = {
  sql: "CREATE TABLE example (id INTEGER PRIMARY KEY, name TEXT UNIQUE, note TEXT)",
};
const insertExample = {
  sql: "INSERT INTO example VALUES (?, ?, ?)",
  args: [1, "个人 'test' ?", null],
};
const readExample = (db: Database) =>
  db.read("SELECT id, name, note FROM example WHERE id = ?", 1);
const stored = [{ id: 1, name: "个人 'test' ?", note: null }];

test("both adapters require explicit provisioning and reject incompatible upgrades", async (t) => {
  for (const db of await hosts(t, false)) {
    await assert.rejects(checkSchema(db));
    await initialize(db);
    await initialize(db);
    await checkSchema(db);
    await db.batch([
      { sql: "UPDATE sync_schema SET version = ?", args: [schemaVersion + 1] },
    ]);
    await assert.rejects(checkSchema(db), /incompatible sync schema/);
    await assert.rejects(initialize(db), /incompatible sync schema/);
    assert.deepEqual(await db.read("SELECT version FROM sync_schema"), [
      { version: schemaVersion + 1 },
    ]);
  }
});

test("failed schema creation rolls back all prior DDL", async (t) => {
  for (const db of await hosts(t, false)) {
    await assert.rejects(db.batch([createExample, createExample]));
    assert.deepEqual(
      await db.read("SELECT name FROM sqlite_master WHERE name = 'example'"),
      [],
    );
    await db.batch([createExample, insertExample]);
    await assert.rejects(initialize(db));
    assert.deepEqual(await readExample(db), stored);
  }
});

test("both adapters enforce foreign keys and roll back failed batch preconditions", async (t) => {
  for (const db of await hosts(t)) {
    await db.batch([]);
    await db.batch([createExample, insertExample]);
    assert.deepEqual(await readExample(db), stored);
    await assert.rejects(
      db.batch([
        { sql: "UPDATE example SET name='invalid' WHERE id=1" },
        {
          sql: "INSERT INTO tokens(ns,id,verifier,info) VALUES (?, ?, ?, ?)",
          args: ["missing", "id", "verify", "{}"],
        },
      ]),
    );
    assert.deepEqual(await readExample(db), stored);
    await assert.rejects(
      db.batch([
        { sql: "UPDATE example SET name='unexpected' WHERE id=1" },
        { sql: "DELETE FROM example WHERE id=?", args: [2] },
        assertChanged(),
      ]),
    );
    assert.deepEqual(await readExample(db), stored);
    await db.batch([
      { sql: "UPDATE example SET note=? WHERE id=1", args: ["committed"] },
      assertChanged(),
    ]);
    assert.deepEqual(await readExample(db), [
      { ...stored[0], note: "committed" },
    ]);
  }
});

test("two simultaneous conditional batches leave exactly one outcome", async (t) => {
  for (const db of await hosts(t)) {
    await db.batch([createExample, insertExample]);
    const contenders = ["first", "second"];
    const results = await Promise.allSettled(
      contenders.map((winner) =>
        db.batch([
          { sql: "INSERT INTO example (name) VALUES (?)", args: [winner] },
          {
            sql: "UPDATE example SET note=? WHERE id=1 AND note IS NULL",
            args: [winner],
          },
          assertChanged(),
        ]),
      ),
    );
    assert.equal(results.filter((r) => r.status === "fulfilled").length, 1);
    const winner =
      contenders[results.findIndex((r) => r.status === "fulfilled")];
    assert.deepEqual(await db.read("SELECT name FROM example WHERE id > 1"), [
      { name: winner },
    ]);
    assert.deepEqual(await readExample(db), [{ ...stored[0], note: winner }]);
  }
});

test("SQLite requires a real existing file on restart and preserves data", async (t) => {
  const file = join(tempDir(t), "sync #state.sqlite");
  assert.throws(() => openSQLite(file, false));
  assert.equal(existsSync(file), false);
  const first = openSQLite(file, true);
  try {
    await initialize(first);
    await first.batch([createExample, insertExample]);
  } finally {
    first.close();
  }
  if (process.platform !== "win32")
    assert.equal(statSync(file).mode & 0o077, 0);
  const second = openSQLite(file, false);
  try {
    await checkSchema(second);
    assert.deepEqual(await readExample(second), stored);
  } finally {
    second.close();
  }
});

test("D1 preserves schema and records across local Worker restarts", async (t) => {
  const dir = tempDir(t);
  const first = await openLocalD1(dir);
  try {
    await initialize(first.db);
    await first.db.batch([createExample, insertExample]);
  } finally {
    await first.close();
  }
  const second = await openLocalD1(dir);
  try {
    await checkSchema(second.db);
    assert.deepEqual(await readExample(second.db), stored);
  } finally {
    await second.close();
  }
});

test("both adapters preserve canonical publication and receipt bytes", async (t) => {
  type Vector = { body: Publication; receipt: Receipt };
  const sample: {
    empty: Vector;
    legacy: Vector;
    populated: Vector;
    history: Vector[];
  } = JSON.parse(
    readFileSync(
      new URL("../fixtures/publications.json", import.meta.url),
      "utf8",
    ),
  );
  const publications = [
    sample.empty,
    sample.legacy,
    sample.populated,
    ...sample.history,
  ].map(({ body, receipt }) => {
    const { namespaceId, epoch, revision, commitId } = receipt;
    return {
      sql: "INSERT INTO publications(ns,epoch,revision,commit_id,body,receipt) VALUES(?,?,?,?,?,?)",
      args: [
        namespaceId,
        epoch,
        revision,
        commitId,
        canonicalize(body),
        canonicalize(receipt),
      ],
    };
  });
  for (const db of await hosts(t)) {
    await db.batch(publications);
    for (const {
      args: [ns, epoch, revision, commitId, body, receipt],
    } of publications) {
      assert.deepEqual(
        await db.read(
          "SELECT body,receipt FROM publications WHERE ns=? AND epoch=? AND revision=? AND commit_id=?",
          ns,
          epoch,
          revision,
          commitId,
        ),
        [{ body, receipt }],
      );
    }
  }
});

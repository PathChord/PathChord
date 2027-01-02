import { test } from "node:test";
import assert from "node:assert/strict";
import { hosts } from "./hosts.ts";
import { createNamespace } from "../src/storage/namespaces.ts";
import { initialize, migrations, retirement } from "../src/storage/db.ts";
const id = () => crypto.randomUUID();
test("retirement migration is atomic and leaves unrelated rows intact", async (t) => {
  for (const db of await hosts(t, false)) {
    await db.batch(
      migrations
        .slice(0, 4)
        .flat()
        .map((sql) => ({ sql })),
    );
    await createNamespace(db, { name: "saved" }, id());
    const rows = await db.read("SELECT * FROM namespaces");
    await assert.rejects(
      db.batch([...retirement, retirement[1]].map((sql) => ({ sql }))),
    );
    assert.deepEqual(await db.read("SELECT version FROM sync_schema"), [
      { version: 4 },
    ]);
    await initialize(db);
    assert.deepEqual(await db.read("SELECT * FROM namespaces"), rows);
    assert.deepEqual(await db.read("SELECT * FROM retirements"), []);
  }
});

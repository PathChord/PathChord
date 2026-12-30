import type { TestContext } from "node:test";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { wrapD1 } from "../src/storage/d1.ts";
import { initialize, type Database } from "../src/storage/db.ts";
import { openSQLite } from "../src/storage/sqlite.ts";

export async function openLocalD1(resourcePersistencePath?: string) {
  const runtime = new Miniflare(
    convertV4MiniflareOptions({
      script:
        "export default { fetch() { return new Response(null, {status: 404}) } }",
      modules: true,
      cf: false,
      compatibilityDate: "2026-01-01",
      d1Databases: ["DB"],
      resourcePersistencePath,
    }),
  );
  try {
    const db = wrapD1(await runtime.getD1Database("DB"));
    return { db, close: () => runtime.dispose() };
  } catch (error) {
    await runtime.dispose();
    throw error;
  }
}

export async function hosts(
  t: TestContext,
  provision = true,
): Promise<Database[]> {
  const sqlite = openSQLite(":memory:", true);
  t.after(() => sqlite.close());
  const d1 = await openLocalD1();
  t.after(d1.close);
  const stores = [sqlite, d1.db];
  if (provision) for (const db of stores) await initialize(db);
  return stores;
}

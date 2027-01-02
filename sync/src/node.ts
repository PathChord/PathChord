// Bind only to the private loopback upstream. Use an HTTPS reverse proxy.
import { readFileSync } from "node:fs";
import { serve } from "@hono/node-server";
import { openSQLite } from "./storage/sqlite.ts";
import { checkSchema, initialize } from "./storage/db.ts";
import { reclaim } from "./storage/retirement.ts";
import { createApp } from "./app.ts";
const path = process.env.SYNC_DB;
if (!path) throw new Error("Set SYNC_DB to the persistent SQLite file");
const init = process.argv[2] === "init";
const db = openSQLite(path, init);
if (init) {
  try {
    await initialize(db);
  } finally {
    db.close();
  }
} else {
  await checkSchema(db);
  const file = process.env.SYNC_ROOT_TOKEN_FILE;
  if (file && process.env.SYNC_ROOT_TOKEN)
    throw new Error("Select one Root Token source");
  const root = file
    ? readFileSync(file, "utf8").trimEnd()
    : (process.env.SYNC_ROOT_TOKEN ?? "");
  const app = createApp(db, root);
  const server = serve(
    {
      fetch: app.fetch,
      hostname: "127.0.0.1",
      port: Number(process.env.PORT ?? 8787),
    },
    ({ port }) => console.log("http://127.0.0.1:" + port),
  );
  const cleanup = setInterval(() => {
    void reclaim(db).catch(() => console.error("Namespace cleanup deferred"));
  }, 1000);
  const stop = () => {
    clearInterval(cleanup);
    server.close(() => db.close());
  };
  process.once("SIGTERM", stop);
  process.once("SIGINT", stop);
}

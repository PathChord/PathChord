// Bind only to the private loopback upstream. Use an HTTPS reverse proxy.
import { serve } from "@hono/node-server";
import { openSQLite } from "./storage/sqlite.ts";
import { checkSchema, initialize } from "./storage/db.ts";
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
  const app = createApp(db, process.env.SYNC_ROOT_TOKEN ?? "");
  const server = serve(
    {
      fetch: app.fetch,
      hostname: "127.0.0.1",
      port: Number(process.env.PORT ?? 8787),
    },
    ({ port }) => console.log("http://127.0.0.1:" + port),
  );
  const stop = () => server.close(() => db.close());
  process.once("SIGTERM", stop);
  process.once("SIGINT", stop);
}

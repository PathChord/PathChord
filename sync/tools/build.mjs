import { build } from "esbuild";
import { writeFileSync } from "node:fs";
import { schema } from "../src/storage/db.ts";
await build({
  entryPoints: ["src/node.ts"],
  bundle: true,
  platform: "node",
  format: "esm",
  outfile: "dist/node.mjs",
  target: "node24",
});
await build({
  entryPoints: ["src/worker.ts"],
  bundle: true,
  platform: "browser",
  format: "esm",
  outfile: "dist/worker.mjs",
  target: "es2024",
});
writeFileSync("dist/0001.sql", schema.map((s) => s + ";").join("\n") + "\n");

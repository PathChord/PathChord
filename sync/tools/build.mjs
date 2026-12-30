import { build } from "esbuild";
import { writeFileSync } from "node:fs";
import { initial, upgrade } from "../src/storage/db.ts";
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
for (const [index, statements] of [initial, upgrade].entries())
  writeFileSync(
    "dist/000" + (index + 1) + ".sql",
    statements.map((s) => s + ";").join("\n") + "\n",
  );

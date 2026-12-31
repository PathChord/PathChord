import { build } from "esbuild";
import { mkdirSync, writeFileSync } from "node:fs";
import { migrations } from "../src/storage/db.ts";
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
mkdirSync("dist/migrations", { recursive: true });
for (const [index, statements] of migrations.entries()) {
  const file = String(index + 1).padStart(4, "0") + ".sql";
  const contents = statements.map((s) => s + ";").join("\n") + "\n";
  writeFileSync("dist/" + file, contents);
  writeFileSync("dist/migrations/" + file, contents);
}

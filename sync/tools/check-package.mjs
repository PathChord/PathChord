import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { migrations } from "../src/storage/db.ts";

const dir = "dist/package";
const archives = readdirSync(dir).filter((s) => s.endsWith(".tar.gz"));
assert.equal(archives.length, 1);
const tar = (...args) => execFileSync("tar", args);
const archive = dir + "/" + archives[0];
const files = tar("-tzf", archive).toString().trim().split("\n");
const sql = migrations.map(
  (_, i) => "dist/migrations/" + String(i + 1).padStart(4, "0") + ".sql",
);
assert.deepEqual(files, [
  "dist/worker.mjs",
  ...sql,
  "wrangler.jsonc",
  "openapi.yaml",
  "README.md",
]);
for (const file of files) {
  assert.deepEqual(tar("-xzOf", archive, file), readFileSync(file));
}
const config = JSON.parse(readFileSync(dir + "/wrangler.jsonc", "utf8"));
assert.equal(config.main, "dist/worker.mjs");
assert.equal(config.d1_databases[0].binding, "DB");
assert.equal(config.d1_databases[0].database_id, undefined);
assert.deepEqual(config.secrets.required, ["SYNC_ROOT_TOKEN"]);
assert.match(
  readFileSync("README.md", "utf8"),
  /deploy\.workers\.cloudflare\.com\/\?url=.*PathChord\/tree\/main\/sync/,
);

// Build from a clean dist directory. Only the explicit file list can ship.
import { readFileSync, mkdirSync, copyFileSync, appendFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { migrations } from "../src/storage/db.ts";

const { version } = JSON.parse(readFileSync("package.json", "utf8"));
const {
  GITHUB_REF: ref = "",
  GITHUB_SHA: sha,
  GITHUB_OUTPUT: output,
} = process.env;
if (
  !/^([0-9a-f]{40})$/.test(sha) ||
  !/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(version)
)
  throw new Error("Missing commit or invalid service version");
const stable = ref.startsWith("refs/tags/");
if (stable && ref !== "refs/tags/sync-v" + version)
  throw new Error("Service tag/version mismatch");
const channel = stable ? version : "nightly-" + sha.slice(0, 12);
const tags = stable
  ? [version, version.split(".").slice(0, 2).join("."), "latest"]
  : ["nightly", channel];
const archive = "pathchord-sync-" + channel + "-worker.tar.gz";
const dir = "dist/package";
mkdirSync(dir, { recursive: true });
const sql = migrations.map(
  (_, i) => "dist/migrations/" + String(i + 1).padStart(4, "0") + ".sql",
);
execFileSync("tar", [
  "-czf",
  dir + "/" + archive,
  "dist/worker.mjs",
  ...sql,
  "wrangler.jsonc",
  "openapi.yaml",
  "README.md",
]);
for (const name of ["compose.yaml", "wrangler.jsonc", "openapi.yaml"])
  copyFileSync(name, dir + "/" + name);
for (const file of sql) copyFileSync(file, dir + "/" + file.split("/").at(-1));
if (output) {
  appendFileSync(output, `version=${channel}\ntags=${tags.join(" ")}\n`);
}

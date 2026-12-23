import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const triple =
  process.env.TAURI_ENV_TARGET_TRIPLE ||
  execFileSync("rustc", ["-vV"], { encoding: "utf8" }).match(
    /^host: (.+)$/m,
  )[1];
const suffix = triple.includes("windows") ? ".exe" : "";
const source = process.env.PATHCHORD_BIN_DIR || "../target/release";
mkdirSync("src-tauri/binaries", { recursive: true });
for (const [bin, role] of [
  ["pathchordctl", "ctl"],
  ["pathchord-ingressd", "ingressd"],
]) {
  copyFileSync(
    join(source, bin + suffix),
    "src-tauri/binaries/pathchord-desktop-" + role + "-" + triple + suffix,
  );
}
const version = process.env.PATHCHORD_BUILD_VERSION ||
  readFileSync("../Cargo.toml", "utf8").match(/^version = "([^"]+)"$/m)?.[1];
if (!version || !/^[0-9][0-9A-Za-z.+-]*$/.test(version))
  throw new Error("Missing or invalid build version");
writeFileSync("dist/index.html", readFileSync("src/index.html", "utf8")
  .replace("<html ", `<html data-version="${version}" `));
copyFileSync("src/app.css", "dist/app.css");
copyFileSync("../assets/pathchord-logo.svg", "dist/logo.svg");

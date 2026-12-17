import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync } from "node:fs";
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
for (const file of ["index.html", "app.css"])
  copyFileSync("src/" + file, "dist/" + file);
copyFileSync("../assets/pathchord-logo.svg", "dist/logo.svg");

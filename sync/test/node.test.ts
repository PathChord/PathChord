import assert from "node:assert/strict";
import { test } from "node:test";
import { spawn, execFileSync } from "node:child_process";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import { secret } from "../src/storage/namespaces.ts";

test("bundled Node server provisions once and reuses the same private Admin file after restart", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "sync-loopback-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const env = {
    ...process.env,
    PORT: "0",
    SYNC_DB: join(dir, "state.db"),
    SYNC_ADMIN_FILE: join(dir, "admin.secret"),
    SYNC_ROOT_TOKEN: secret(),
    SYNC_DEFAULT_NAMESPACE: "home",
  };
  execFileSync(process.execPath, ["dist/node.mjs", "init"], { env });
  let initial = "";
  for (let pass = 0; pass < 2; pass++) {
    const serviceEnv: NodeJS.ProcessEnv = { ...env };
    if (pass === 1) {
      const tokenFile = join(dir, "root.secret");
      writeFileSync(tokenFile, env.SYNC_ROOT_TOKEN + "\n", { mode: 0o600 });
      delete serviceEnv.SYNC_ROOT_TOKEN;
      serviceEnv.SYNC_ROOT_TOKEN_FILE = tokenFile;
    }
    const child = spawn(process.execPath, ["dist/node.mjs"], {
      env: serviceEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const exit = once(child, "exit");
    try {
      const [line] = await once(child.stdout, "data", {
        signal: AbortSignal.timeout(10000),
      });
      const origin = String(line).trim();
      assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
      const page = await fetch(origin);
      assert.equal(page.status, 200);
      assert.match(await page.text(), /PathChord Sync/);
      if (!pass) {
        for (let n = 0; n < 2; n++)
          assert.equal(
            execFileSync(process.execPath, ["tools/provision.mjs"], {
              env: { ...env, SYNC_ORIGIN: origin },
            }).length,
            0,
          );
        if (process.platform !== "win32")
          assert.equal(statSync(env.SYNC_ADMIN_FILE).mode & 0o077, 0);
        initial = readFileSync(env.SYNC_ADMIN_FILE, "utf8");
      }
      const { namespace, admin } = JSON.parse(initial);
      const res = await fetch(
        origin + "/api/v1/namespaces/" + namespace.namespaceId,
        { headers: { Authorization: "Bearer " + admin.token } },
      );
      assert.equal(res.status, 200);
      assert.deepEqual(await res.json(), namespace);
    } finally {
      child.kill();
      await exit;
    }
  }
});

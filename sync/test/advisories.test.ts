import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { parse } from "yaml";
// @ts-expect-error The apt probe runs as a standalone Node script.
import { pendingUpdates } from "../tools/check-signing-host.mjs";

test("scheduled checks cover both lockfiles and report actionable signing host updates", () => {
  const workflow = parse(
    readFileSync(
      new URL("../../.github/workflows/sync-advisories.yml", import.meta.url),
      "utf8",
    ),
  );
  assert.ok(workflow.on.schedule[0].cron);
  const jobs = workflow.jobs;
  assert.equal(jobs.rust.steps.at(-1).with.command, "check advisories");
  assert.match(jobs.typescript.steps.at(-1).run, /npm audit .*--include=dev/);
  assert.ok(
    jobs["signing-host"].steps.some((s: { run?: string }) =>
      s.run?.includes("check-signing-host.mjs"),
    ),
  );
  const updates = pendingUpdates(
    "Inst openssh-client [1:9.0] (1:9.1 Ubuntu [amd64])\nInst libssl3t64:amd64 [3.1] (3.2 Ubuntu)\nInst other [1] (2 Ubuntu)",
  );
  assert.equal(updates.length, 2);
  assert.match(updates[0], /openssh-client 1:9.0 -> 1:9.1.*update/);
  assert.match(updates[1], /libssl3t64 3.1 -> 3.2/);
  assert.deepEqual(pendingUpdates("0 upgraded"), []);
});

// Run after npm run build:schema with the desktop Playwright browser installed.
// Route an isolated HTTPS origin directly to the shared Hono app. No live
// credentials, server process, public network or test-only HTTP invite bypass.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { chromium } from "../../desktop/node_modules/playwright/index.mjs";
import { createApp } from "../src/app.ts";
import { createNamespace, secret } from "../src/storage/namespaces.ts";
import { openSQLite } from "../src/storage/sqlite.ts";
import { initialize } from "../src/storage/db.ts";
import { publish, publicationTag } from "../src/storage/publish.ts";
import {
  authenticate,
  issueDevice,
  issueInvite,
} from "../src/storage/access.ts";

const uuid = () => crypto.randomUUID();
const origin = "https://sync.invalid";
const root = secret();
const db = openSQLite(":memory:", true);
await initialize(db);
const app = createApp(db, root);
const { history } = JSON.parse(
  readFileSync(new URL("../fixtures/publications.json", import.meta.url)),
);
const { namespaceId, epoch, revision } = history[0].receipt;
const { admin } = await createNamespace(
  db,
  { name: "<b>home</b>", namespaceId },
  uuid(),
);
const head = {
  namespaceId,
  epoch,
  revision: revision - 1,
  digest: null,
  checkpoint: history[0].body.checkpoint.parentDigest,
  frozen: false,
};
await db.batch([
  {
    sql: "UPDATE namespaces SET epoch=?,head=? WHERE id=?",
    args: [epoch, JSON.stringify(head), namespaceId],
  },
]);
const access = (issued) => authenticate(db, namespaceId, issued.token);
for (const { body } of history) {
  const { row, actor } = await access(admin);
  await publish(db, row, actor, body, uuid(), await publicationTag(row));
}
const issue = async (by, name, permission = "admin", scope) =>
  issueDevice(db, await access(by), uuid(), {
    name,
    permission,
    expiresAt: null,
    ...(scope ? { scope } : {}),
  });
const parent = await issue(admin, "Parent");
const scoped = await issue(parent, "Scoped", "admin", { names: ["separate"] });
const direct = await issue(scoped, "Direct");
const reader = await issue(direct, "Reader", "read");
const pending = await issueInvite(db, await access(direct), uuid(), {
  grant: { name: "Private invite", permission: "read", expiresAt: null },
  expiresAt: new Date(Date.now() + 300000).toISOString(),
});
const errors = [];
let mutations = 0;
let backups = 0;
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.CHROMIUM_PATH,
});
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(6000);
  page.on("pageerror", (error) => errors.push(error.message));
  let lose = false;
  await page.route("**/*", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    assert.equal(url.origin, origin);
    if (url.pathname.endsWith("/exports")) backups++;
    if (req.method() !== "GET") mutations++;
    const response = await app.request(req.url(), {
      method: req.method(),
      body: req.postDataBuffer(),
      headers: req.headers(),
    });
    if (lose && req.method() === "DELETE" && response.status === 204) {
      lose = false;
      await route.abort();
      return;
    }
    await route.fulfill({
      status: response.status,
      headers: Object.fromEntries(response.headers),
      body: Buffer.from(await response.arrayBuffer()),
    });
  });
  const btn = (name) => page.getByRole("button", { name, exact: true });
  const click = async (name) => {
    await btn(name).click();
    await page.locator("#close:enabled").waitFor({ state: "attached" });
  };
  const wait = async (name) => btn(name).first().waitFor();
  const login = async (token, instance = false) => {
    await page.goto(origin);
    if (instance) await page.selectOption("#action", "root");
    else await page.fill("#identity", namespaceId);
    await page.fill("#token", token);
    await click("Connect");
    await wait("Refresh");
    assert.equal(await page.inputValue("#token"), "");
    assert.equal(await page.locator("#name b").count(), 0);
  };
  const download = async (name) => {
    const [file] = await Promise.all([
      page.waitForEvent("download"),
      click(name),
    ]);
    return JSON.parse(readFileSync(await file.path()));
  };
  const fits = async () =>
    assert(
      await page.evaluate(
        () =>
          document.documentElement.scrollWidth <= innerWidth &&
          [...document.querySelectorAll("dialog[open]")].every(
            (e) => e.scrollWidth <= e.clientWidth + 1,
          ),
      ),
    );
  const review = async (name) => {
    await page
      .locator(".entry")
      .filter({ hasText: name })
      .getByRole("button", { name: "Review revocation" })
      .click();
    await wait("Revoke mandatory set");
  };
  const empty = async () =>
    assert.deepEqual(
      await page.evaluate(() => [localStorage.length, sessionStorage.length]),
      [0, 0],
    );

  await login(root, true);
  assert.equal(await btn("Access").count(), 0);
  await click("Edit quota");
  await page.getByLabel("Ordinary quota in bytes").fill("3000000");
  await click("Save quota");
  assert.equal((await access(admin)).row.quota, 3000000);
  await click("Retention");
  await click("Save defaults");
  await click("Namespaces");
  await click("Create Namespace");
  await page.getByLabel("Namespace name").fill("New");
  await click("Create");
  await wait("Done");
  await click("Done");
  await page.getByText("New", { exact: true }).waitFor();
  await empty();

  const [created] = await db.read("SELECT id FROM namespaces WHERE name='New'");
  const retire = async () => {
    await page
      .locator(".entry")
      .filter({ hasText: "New" })
      .getByRole("button", { name: "Delete Namespace" })
      .click();
    await page.getByLabel("Type the Namespace UUID").fill(created.id);
  };
  const prior = mutations;
  await retire();
  await click("Close");
  assert.equal(mutations, prior);
  await retire();
  await db.batch([
    {
      sql: "UPDATE namespaces SET generation=generation+1 WHERE id=?",
      args: [created.id],
    },
  ]);
  await click("Confirm deletion");
  assert.match(await page.innerText("#message"), /Data changed/);
  await click("Close");
  await click("Refresh");
  await retire();
  lose = true;
  await click("Confirm deletion");
  assert(!lose);
  await click("Confirm deletion");
  await page.getByText("New", { exact: true }).waitFor({ state: "detached" });
  assert.equal((await db.read("SELECT ns FROM retirements")).length, 1);
  await login(admin.token);
  await click("Storage");
  await click("Save override");
  await page.getByText("Namespace retention").waitFor();
  await click("Publications");
  await btn("History").first().click();
  await click("Compare");
  await page.getByText("Compare versions").waitFor();
  assert.match(await page.innerText(".split"), /visible/);
  assert.match(await page.innerText(".split"), /final/);
  await click("Close");
  await btn("History").first().click();
  await btn("Pin").first().click();
  await wait("Unpin");
  const draft = await (async () => {
    await btn("Restore").first().click();
    return download("Download draft");
  })();
  assert.deepEqual(draft.signatures, []);
  assert.equal(draft.changes.length, 2);
  await click("Exports");
  await click("Prepare complete backup");
  await click("Close");
  assert.equal(backups, 0);
  await click("Prepare complete backup");
  const backup = await download("Confirm download");
  assert.equal(backups, 1);
  assert(backup.archive.complete);
  assert.equal(backup.chunks.length, backup.archive.chunks.length);
  const rows = backup.chunks
    .map((c) => Buffer.from(c, "base64").toString())
    .join("");
  assert(rows.includes('"section":"pins"'));
  assert(!rows.includes(admin.token));
  await click("Access");
  await review("Parent");
  assert.match(await page.innerText("#details"), /1 active Token ·/);
  await click("Review optional full cascade");
  assert.match(await page.innerText("#details"), /4 active Tokens/);
  assert.match(await page.innerText("#details"), /Directly issued/);
  assert.match(await page.innerText("#details"), /Further descendants/);
  assert(
    (await page.innerText("#details")).includes(pending.info.invitationId),
  );
  assert((await page.innerText("#details")).includes(reader.info.tokenId));
  await click("Close");

  await page.setViewportSize({ width: 390, height: 844 });
  await login(scoped.token);
  await fits();
  assert.equal(await btn("Storage").count(), 0);
  assert(!(await page.innerText("#content")).includes("final"));
  await click("Exports");
  assert.equal(await btn("Prepare complete backup").count(), 0);
  await click("Prepare partial export");
  const partial = await download("Confirm download");
  assert.equal(partial.complete, false);
  assert.deepEqual(
    partial.items.map((i) => i.change.metadata.name),
    ["separate"],
  );
  await click("Access");
  await fits();
  const lineage = await page.innerText("#content");
  assert(lineage.includes(direct.info.tokenId));
  assert(!lineage.includes(reader.info.tokenId));
  assert(!lineage.includes(parent.info.tokenId));
  assert(!lineage.includes(pending.info.invitationId));
  await click("Issue Token");
  await page.getByLabel("Device name").fill("Sensor");
  await page.getByLabel("Resource selector").fill('{"names":["final"]}');
  const submitIssue = page
    .locator("dialog")
    .getByRole("button", { name: "Issue Token" });
  await submitIssue.click();
  await page.getByText(/outside your grant/).waitFor();
  await page.getByLabel("Resource selector").fill("");
  await submitIssue.click();
  await wait("Done");
  const issued = await access({
    token: await page.getByLabel("One-time display").inputValue(),
  });
  assert.deepEqual(issued.actor.grant.scope, scoped.info.grant.scope);
  await click("Done");
  await click("Create invitation");
  await page.getByLabel("Device name").fill("Tablet");
  await page
    .locator("dialog")
    .getByRole("button", { name: "Create invitation" })
    .click();
  await page.locator("canvas").waitFor();
  await fits();
  const file = await download("Download invitation");
  assert.equal(file.verification, "unverified");
  assert.equal(file.origin, origin);
  assert.deepEqual(file.grant.scope, scoped.info.grant.scope);
  assert(!JSON.stringify(file).includes(scoped.token));
  await click("Done");
  await click("Cancel invitation");
  await click("Confirm cancellation");
  await page.getByText(/read · cancelled/).waitFor();
  await review("Direct");
  assert.equal(await btn("Review optional full cascade").count(), 0);
  assert.match(
    await page.innerText("#details"),
    /2 active Tokens · 1 pending invitation/,
  );
  assert(
    !(await page.innerText("#details")).includes(pending.info.invitationId),
  );
  assert(!(await page.innerText("#details")).includes(reader.info.tokenId));
  await fits();
  await issue(direct, "Late", "read");
  await click("Revoke mandatory set");
  await page.getByText(/Data changed/).waitFor();
  await access(reader);
  await click("Close");
  await click("Refresh");
  await review("Direct");
  assert.match(await page.innerText("#details"), /3 active Tokens/);
  await click("Revoke mandatory set");
  await assert.rejects(access(reader));

  const independent = await issue(admin, "Independent", "read");
  await login(independent.token);
  assert.equal(await btn("Access").count(), 0);
  assert.equal(await btn("Storage").count(), 0);
  const before = await db.read("SELECT * FROM resources");
  const url =
    origin +
    "/api/v1/namespaces/" +
    namespaceId +
    "/tokens/" +
    independent.info.tokenId;
  const headers = {
    Authorization: "Bearer " + admin.token,
    "Idempotency-Key": uuid(),
  };
  const preview = await app.request(url + "/impact", { headers });
  const revoked = await app.request(url, {
    method: "DELETE",
    headers: { ...headers, "If-Match": preview.headers.get("etag") },
  });
  assert.equal(revoked.status, 204);
  // API access loss is a console session event. No cleanup calls are
  // permitted, and unrelated client state must survive the disconnect.
  const writes = mutations;
  await empty();
  const accepted = {
    configuration: history.at(-1).body.commit.changes,
    grants: ["accepted-peer"],
  };
  await page.evaluate(
    (value) => localStorage.setItem("client-fixture", JSON.stringify(value)),
    accepted,
  );
  await click("Refresh");
  await wait("Connect");
  assert.match(await page.innerText("#notice"), /traffic grants remain/);
  assert.equal(await page.textContent("#content"), "");
  assert.deepEqual(await db.read("SELECT * FROM resources"), before);
  assert.equal(mutations, writes);
  assert.deepEqual(
    await page.evaluate(() =>
      JSON.parse(localStorage.getItem("client-fixture")),
    ),
    accepted,
  );
  assert.deepEqual(errors, []);
  console.log("Sync console passed in Chromium with local Hono + SQLite");
} finally {
  await browser.close();
  db.close();
}

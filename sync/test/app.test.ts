import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { createApp } from "../src/app.ts";
import { secret } from "../src/storage/namespaces.ts";
import { hosts } from "./hosts.ts";
import { digest, nonce } from "../src/merkle.ts";

const root = secret();
const issueHeaders = (token?: string) => ({
  "Content-Type": "application/json",
  "Idempotency-Key": crypto.randomUUID(),
  ...(token ? { Authorization: "Bearer " + token } : {}),
});
test("Worker bundle opens an explicitly provisioned local D1 binding", async (t) => {
  const mf = new Miniflare(
    convertV4MiniflareOptions({
      modules: true,
      scriptPath: "dist/worker.mjs",
      cf: false,
      compatibilityDate: "2026-01-01",
      d1Databases: ["DB"],
      bindings: { SYNC_ROOT_TOKEN: root },
    }),
  );
  t.after(() => mf.dispose());
  const endpoint = "https://sync.example.invalid/api/v1";
  assert.equal((await mf.dispatchFetch(endpoint + "/health")).status, 503);
  const db = await mf.getD1Database("DB");
  for (const file of ["0001", "0002", "0003", "0004", "0005", "0006", "0007"])
    await db.exec(readFileSync("dist/" + file + ".sql", "utf8").trim());
  assert.equal((await mf.dispatchFetch(endpoint + "/health")).status, 200);
  const response = await mf.dispatchFetch(endpoint + "/namespaces", {
    method: "POST",
    headers: issueHeaders(root),
    body: JSON.stringify({ name: "test" }),
  });
  assert.equal(response.status, 201);
});

test("HTTP bootstrap, isolated credentials and single-use invitation", async (t) => {
  for (const db of await hosts(t)) {
    const app = createApp(db, root);
    const post = (
      url: string,
      payload: unknown,
      token?: string,
      headers = issueHeaders(token),
    ) =>
      app.request("/api/v1/" + url, {
        method: "POST",
        headers,
        body: typeof payload === "string" ? payload : JSON.stringify(payload),
      });
    const get = (url: string, token: string) =>
      app.request("/api/v1/" + url, { headers: issueHeaders(token) });
    assert.equal((await post("namespaces", { name: "anonymous" })).status, 401);
    assert.equal(
      (await post("namespaces", '{"name":"X","name":"Y"}', root)).status,
      400,
    );
    assert.equal(
      (await post("namespaces", { name: "X", unknown: 1 }, root)).status,
      400,
    );
    const init = issueHeaders(root);
    const created = await post("namespaces", { name: "personal" }, root, init);
    assert.equal(created.status, 201);
    assert.equal(created.headers.get("cache-control"), "no-store");
    const { namespace, admin } = (await created.json()) as any;
    const ns = "namespaces/" + namespace.namespaceId;
    const duplicate = await post(
      "namespaces",
      { name: "personal" },
      root,
      init,
    );
    assert.equal(duplicate.status, 409);
    assert.ok(!(await duplicate.text()).includes(admin.token));
    assert.equal((await get(ns, root)).status, 401);
    const grant = { name: "phone", permission: "read", expiresAt: null };
    const issued = await post(
      ns + "/invitations",
      { grant, expiresAt: new Date(Date.now() + 60000).toISOString() },
      admin.token,
    );
    assert.equal(issued.status, 201);
    const invite = (await issued.json()) as any;
    const redemption = {
      namespaceId: namespace.namespaceId,
      invitationId: invite.info.invitationId,
      secret: invite.secret,
    };
    const replies = await Promise.all([
      post("invitations/redeem", redemption),
      post("invitations/redeem", redemption),
    ]);
    const successful = replies.filter((r) => r.status === 201);
    assert.equal(successful.length, 1);
    assert.ok(replies.every((r) => [201, 403, 412].includes(r.status)));
    const device = (await successful[0].json()) as any;
    assert.equal((await get(ns, device.token)).status, 200);
    assert.equal((await post(ns + "/tokens", grant, device.token)).status, 403);
    const other = (await (
      await post("namespaces", { name: "other" }, root)
    ).json()) as any;
    assert.equal((await get(ns, other.admin.token)).status, 401);
    assert.equal((await post("invitations/redeem", redemption)).status, 403);
    const rows = await db.read(
      "SELECT * FROM tokens UNION ALL SELECT * FROM invitations",
    );
    const storage = JSON.stringify([
      rows,
      await db.read("SELECT * FROM audit"),
      await db.read("SELECT * FROM receipts"),
    ]);
    for (const value of [device.token, admin.token, invite.secret, root])
      assert.ok(!storage.includes(value));
    const candidate = await get(ns + "/publications/candidate", admin.token);
    const version = ((await candidate.json()) as any).candidate;
    const headers = {
      ...issueHeaders(admin.token),
      "If-Match": candidate.headers.get("etag")!,
    };
    const content = { key: "test" };
    const change = {
      operation: "create",
      resourceId: crypto.randomUUID(),
      kind: "Example",
      metadata: { namespace: "default", name: "example" },
      content,
      digest: await digest(content),
      nonce: nonce(),
      groupId: crypto.randomUUID(),
      base: null,
    };
    const commit = {
      namespaceId: version.namespaceId,
      epoch: version.epoch,
      commitId: crypto.randomUUID(),
      changes: [change],
      signatures: [],
    };
    const publication = {
      operation: "publish",
      commit,
      candidate: version,
      checkpoint: null,
    };
    const manifest = await get(ns + "/manifest", device.token);
    assert.equal(manifest.status, 200);
    const { cursor } = (await manifest.json()) as { cursor: string };
    const proposed = await post(ns + "/commits", commit, admin.token);
    assert.equal(proposed.status, 201);
    assert.equal((await get(ns + "/commits", device.token)).status, 200);
    assert.deepEqual(
      ((await (await get(ns + "/changes", device.token)).json()) as any).items,
      [],
    );
    const accepted = await post(
      ns + "/publications",
      publication,
      admin.token,
      headers,
    );
    assert.equal(accepted.status, 201);
    assert.deepEqual(await accepted.json(), {
      ...version,
      commitId: commit.commitId,
      digest: await digest(publication),
    });
    assert.equal(
      (await post(ns + "/publications", publication, admin.token, headers))
        .status,
      201,
    );
    assert.equal((await db.read("SELECT * FROM publications")).length, 1);
    const check = await get(
      ns +
        "/receipts/" +
        commit.commitId +
        "?" +
        new URLSearchParams({
          epoch: version.epoch,
          operation: "publish",
          requestId: headers["Idempotency-Key"],
        }),
      admin.token,
    );
    assert.equal(check.status, 200);
    assert.equal(((await check.json()) as any).revision, 1);
    const delta = await get(ns + "/changes?cursor=" + cursor, device.token);
    assert.equal(delta.status, 200);
    assert.deepEqual(((await delta.json()) as any).items[0].change, change);
    const target = ns + "/tokens/" + device.info.tokenId;
    const impact = await get(target + "/impact", admin.token);
    assert.equal(impact.status, 200);
    const removed = await app.request("/api/v1/" + target, {
      method: "DELETE",
      headers: {
        ...issueHeaders(admin.token),
        "If-Match": impact.headers.get("etag")!,
      },
    });
    assert.equal(removed.status, 204);
    assert.equal((await get(ns + "/changes", device.token)).status, 401);
  }
});

test("both stores accept an exact 1 MiB publication and reject an extra byte", async (t) => {
  const { maxBodyBytes } = await import("../src/protocol.ts");
  for (const db of await hosts(t)) {
    const app = createApp(db, root);
    const created = await app.request("/api/v1/namespaces", {
      method: "POST",
      headers: issueHeaders(root),
      body: JSON.stringify({ name: "limit" }),
    });
    const { admin, namespace } = (await created.json()) as any;
    const url = "/api/v1/namespaces/" + namespace.namespaceId + "/publications";
    const candidate = await app.request(url + "/candidate", {
      headers: issueHeaders(admin.token),
    });
    const version = ((await candidate.json()) as any).candidate;
    const headers = {
      ...issueHeaders(admin.token),
      "If-Match": candidate.headers.get("etag")!,
    };
    const content = { padding: "" };
    const change = {
      operation: "create",
      resourceId: crypto.randomUUID(),
      kind: "Example",
      metadata: { namespace: "default", name: "limit" },
      content,
      digest: await digest(content),
      nonce: nonce(),
      groupId: crypto.randomUUID(),
      base: null,
    };
    const commit = {
      namespaceId: version.namespaceId,
      epoch: version.epoch,
      commitId: crypto.randomUUID(),
      changes: [change],
      signatures: [],
    };
    const publication = {
      operation: "publish",
      commit,
      candidate: version,
      checkpoint: null,
    };
    content.padding = "x".repeat(
      maxBodyBytes - JSON.stringify(publication).length,
    );
    change.digest = await digest(content);
    const body = JSON.stringify(publication);
    assert.equal(body.length, maxBodyBytes);
    assert.equal(
      (await app.request(url, { method: "POST", headers, body: body + " " }))
        .status,
      413,
    );
    assert.equal(
      (await app.request(url, { method: "POST", headers, body })).status,
      201,
    );
    const page = await app.request(url.replace(/publications$/, "changes"), {
      headers: issueHeaders(admin.token),
    });
    assert.equal(page.status, 200);
    const payload = (await page.json()) as {
      items: { change: typeof change }[];
    };
    assert.equal(
      payload.items[0].change.content.padding.length,
      content.padding.length,
    );
  }
});

test("only the inviting client attaches known history, and redemption grants no local trust", async (t) => {
  const { invitationFile } = await import("../src/invitation.ts");
  for (const db of await hosts(t)) {
    const app = createApp(db, root);
    const create = await app.request("/api/v1/namespaces", {
      method: "POST",
      headers: issueHeaders(root),
      body: JSON.stringify({ name: "test" }),
    });
    const { namespace, admin } = (await create.json()) as {
      namespace: { namespaceId: string; epoch: string };
      admin: { token: string };
    };
    const { namespaceId, epoch } = namespace;
    const origin = "https://sync.example.invalid";
    const url = "/api/v1/namespaces/" + namespaceId + "/invitations";
    const grant = { name: "test", permission: "read", expiresAt: null };
    const send = (token: string, expire: number) =>
      app.request(url, {
        method: "POST",
        headers: issueHeaders(token),
        body: JSON.stringify({
          grant,
          expiresAt: new Date(Date.now() + expire).toISOString(),
        }),
      });
    assert.equal((await send(root, 60000)).status, 401);
    assert.equal((await send(admin.token, -1000)).status, 403);
    const received = await send(admin.token, 60000);
    assert.equal(received.status, 201);
    const issued =
      (await received.json()) as import("../src/invitation.ts").IssuedInvitation;
    assert.equal(issued.baseline, "unverified");
    assert.equal(
      invitationFile(origin, namespaceId, epoch, issued, null).verification,
      "unverified",
    );
    const known = {
      version: { namespaceId, epoch, revision: 42 },
      checkpointDigest: "a".repeat(64),
      ownerFingerprint: "public-owner",
      recoveryFingerprint: null,
    };
    const file = invitationFile(origin, namespaceId, epoch, issued, known);
    assert.deepEqual(file.baseline, known);
    assert.equal(file.verification, "confirm-locally");
    assert.ok(!JSON.stringify(file).includes(admin.token));
    assert.throws(() =>
      invitationFile(origin, namespaceId, crypto.randomUUID(), issued, known),
    );
    assert.throws(() =>
      invitationFile("http://localhost", namespaceId, epoch, issued, null),
    );
  }
});

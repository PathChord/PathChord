import assert from "node:assert/strict";
import { test } from "node:test";
import { createApp } from "../src/app.ts";
import { createNamespace, secret } from "../src/storage/namespaces.ts";
import { digest } from "../src/merkle.ts";
import { transfer } from "../tools/import.ts";
import { verifyCutover } from "../tools/verify-cutover.ts";
import { hosts } from "./hosts.ts";

test("a large SQLite snapshot cuts over to D1 only after a complete independent comparison", async (t) => {
  const [from, to] = await hosts(t);
  const old = createApp(from, secret()),
    next = createApp(to, secret());
  const id = () => crypto.randomUUID();
  const {
    namespace: { namespaceId, epoch },
    admin,
  } = await createNamespace(from, { name: "load" }, id());
  const target = await createNamespace(
    to,
    { namespaceId, name: "new" },
    id(),
    true,
  );
  const a = { origin: "https://old.invalid", token: admin.token };
  const b = { origin: "https://new.invalid", token: target.admin.token };
  const path = "/api/v1/namespaces/" + namespaceId;
  let requests = 0;
  const send: typeof fetch = async (url, init) => {
    requests++;
    const origin = new URL(String(url)).origin;
    assert([a.origin, b.origin].includes(origin));
    const dest = origin === b.origin;
    assert.equal(
      new Headers(init?.headers).get("Authorization"),
      "Bearer " + (dest ? b : a).token,
    );
    assert.equal(init?.redirect, "error");
    return (dest ? next : old).request(String(url), init);
  };
  const yes = async () => true;
  const headers = (token: string) => ({
    Authorization: "Bearer " + token,
    "Content-Type": "application/json",
    "Idempotency-Key": id(),
  });
  const publish = async (
    app: typeof old,
    token: string,
    revision: number,
    count: number,
  ) => {
    const tag = (
      await app.request(path, { headers: headers(token) })
    ).headers.get("etag")!;
    const content = {
      resource: { kind: "Test", spec: { value: "测".repeat(390) } },
    };
    const hash = await digest(content);
    const groupId = id();
    const changes = Array.from({ length: count }, (_, i) => ({
      resourceId: id(),
      kind: "Test",
      metadata: { namespace: "default", name: "entry-" + revision + "-" + i },
      content,
      operation: "create",
      digest: hash,
      base: null,
      groupId,
      nonce: id().replaceAll("-", ""),
    }));
    const body = {
      operation: "publish",
      candidate: { namespaceId, epoch, revision },
      commit: { namespaceId, epoch, commitId: id(), changes, signatures: [] },
      checkpoint: null,
    };
    return app.request(path + "/publications", {
      method: "POST",
      headers: { ...headers(token), "If-Match": tag },
      body: JSON.stringify(body),
    });
  };
  for (let revision = 1; revision <= 4; revision++)
    assert.equal((await publish(old, a.token, revision, 512)).status, 201);
  const archive = await (
    await old.request(path + "/exports", {
      method: "POST",
      headers: headers(a.token),
      body: JSON.stringify({ epoch, confirmed: true }),
    })
  ).json();
  assert(archive.chunks.length >= 6);
  const chunks = [];
  let bytes = 0;
  for (const i of archive.chunks.keys()) {
    const res = await old.request(
      path + "/exports/" + archive.digest + "/chunks/" + i,
      { headers: headers(a.token) },
    );
    assert.equal(res.status, 200);
    const data = Buffer.from(await res.arrayBuffer());
    bytes += data.length;
    chunks.push(data.toString("base64"));
  }
  const start = performance.now();
  assert(
    await transfer(
      b.origin,
      JSON.stringify({ archive, chunks }),
      b.token,
      yes,
      send,
    ),
  );
  t.diagnostic(
    `2048 resources, ${bytes} bytes, ${chunks.length} chunks, import ${Math.round(performance.now() - start)} ms`,
  );
  const before = requests;
  assert.equal(
    await verifyCutover(a, b, archive, async () => false, send),
    false,
  );
  assert.equal(requests, before);
  await assert.rejects(
    verifyCutover(a, { ...b, token: a.token }, archive, yes, send),
  );
  assert.equal(requests, before);
  assert(await verifyCutover(a, b, archive, yes, send));
  assert.equal((await publish(next, b.token, 5, 1)).status, 201);
  await assert.rejects(verifyCutover(a, b, archive, yes, send));
});

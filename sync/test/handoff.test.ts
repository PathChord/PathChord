import { test } from "node:test";
import assert from "node:assert/strict";
import { hosts } from "./hosts.ts";
import { issueDevice, authenticate } from "../src/storage/access.ts";
import { createNamespace, secret } from "../src/storage/namespaces.ts";
import { createApp } from "../src/app.ts";
const id = () => crypto.randomUUID();
test("handoff requires a full Admin and validated distinct origins", async (t) => {
  for (const db of await hosts(t)) {
    const { admin, namespace } = await createNamespace(
      db,
      { name: "source" },
      id(),
    );
    const ns = namespace.namespaceId;
    const a = await authenticate(db, ns, admin.token);
    const limited = await issueDevice(db, a, id(), {
      name: "limited",
      permission: "admin",
      scope: { names: ["x"] },
      expiresAt: null,
    });
    const app = createApp(db, secret());
    const url = "/api/v1/namespaces/" + ns + "/handoff";
    const call = (token: string, body?: unknown) =>
      app.request(url, {
        method: body ? "POST" : "GET",
        headers: {
          Authorization: "Bearer " + token,
          "Idempotency-Key": id(),
          "Content-Type": "application/json",
        },
        body: body ? JSON.stringify(body) : undefined,
      });
    assert.equal((await call(limited.token)).status, 403);
    assert.equal((await call(limited.token, {})).status, 403);
    assert.equal((await call(admin.token, {})).status, 400);
    assert.equal(
      (
        await call(admin.token, {
          action: "seal",
          plan: {
            namespaceId: ns,
            epoch: namespace.epoch,
            id: id(),
            source: "https://bad:pass@old.invalid",
            target: "https://target.invalid",
            generation: 1,
            archive: "aa".repeat(32),
            head: '"tag"',
          },
        })
      ).status,
      400,
    );
    assert.deepEqual(await (await call(admin.token)).json(), {
      version: 1,
      phase: "idle",
      generation: 1,
    });
  }
});

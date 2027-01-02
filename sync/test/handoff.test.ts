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
test("source seal fences writes across app recreation and racing issue invalidates preparation", async (t) => {
  for (const db of await hosts(t)) {
    const root = secret();
    const {
      namespace: { namespaceId, epoch },
      admin,
    } = await createNamespace(db, { name: "source" }, id());
    const path = "/api/v1/namespaces/" + namespaceId;
    const app = () => createApp(db, root);
    const headers = {
      Authorization: "Bearer " + admin.token,
      "Content-Type": "application/json",
    };
    const head = (await app().request(path, { headers })).headers.get("etag")!;
    const post = (suffix: string, body: unknown) =>
      app().request(path + suffix, {
        method: "POST",
        headers: { ...headers, "Idempotency-Key": id(), "If-Match": head },
        body: JSON.stringify(body),
      });
    const archive = await (
      await post("/exports", { epoch, confirmed: true })
    ).json();
    const plan = {
      namespaceId,
      epoch,
      head,
      source: "https://old.invalid",
      target: "https://new.invalid",
      id: id(),
      generation: 0,
      archive: archive.digest,
    };
    const hand = (action: string) =>
      post("/handoff", {
        action,
        plan,
        proof: action === "seal" ? "ab".repeat(32) : undefined,
      });
    assert.equal((await hand("prepare")).status, 200);
    const issue = () =>
      post("/tokens", { name: "fresh", permission: "read", expiresAt: null });
    assert.equal((await issue()).status, 201);
    assert.equal((await hand("seal")).status, 409);
    assert.equal((await hand("cancel")).status, 200);
    plan.id = id();
    plan.generation = 3;
    await post("/exports", { epoch, confirmed: true });
    assert.equal((await hand("prepare")).status, 200);
    assert.equal((await hand("seal")).status, 200);
    assert.equal((await issue()).status, 409);
    assert.equal((await hand("release")).status, 409);
    assert.equal(
      (await (await app().request(path + "/handoff", { headers })).json())
        .phase,
      "sealed",
    );
    assert.equal(
      (await post("/exports", { epoch, confirmed: true })).status,
      201,
    );
  }
});
import { transfer } from "../tools/import.ts";
test("target needs a matching seal, activation is replayable and cancellation releases only an unactivated source", async (t) => {
  const adapters = await hosts(t);
  for (const cancel of [false, true]) {
    const [from, to] = cancel ? adapters.reverse() : adapters;
    const {
      namespace: { namespaceId, epoch },
      admin,
    } = await createNamespace(from, { name: "from" }, id());
    const target = await createNamespace(
      to,
      { name: "to", namespaceId },
      id(),
      true,
    );
    const old = createApp(from, secret()),
      next = createApp(to, secret());
    const path = "/api/v1/namespaces/" + namespaceId;
    const headers = (token: string) => ({
      Authorization: "Bearer " + token,
      "Content-Type": "application/json",
      "Idempotency-Key": id(),
    });
    const original = await old.request(path, { headers: headers(admin.token) });
    const head = original.headers.get("etag")!;
    const archive = await (
      await old.request(path + "/exports", {
        method: "POST",
        headers: headers(admin.token),
        body: JSON.stringify({ epoch, confirmed: true }),
      })
    ).json();
    const bytes = await (
      await old.request(path + "/exports/" + archive.digest + "/chunks/0", {
        headers: headers(admin.token),
      })
    ).arrayBuffer();
    const plan = {
      namespaceId,
      epoch,
      id: id(),
      archive: archive.digest,
      head,
      generation: 0,
      source: "https://source.invalid",
      target: "https://target.invalid",
    };
    const move = async (source: boolean, action: string, proof?: string) => {
      const app = source ? old : next,
        h = headers(source ? admin.token : target.admin.token),
        route = path + "/handoff";
      const tag = (await app.request(route, { headers: h })).headers.get(
        "etag",
      )!;
      return app.request(route, {
        method: "POST",
        headers: { ...h, "If-Match": tag },
        body: JSON.stringify({ action, plan, proof }),
      });
    };
    const prepared = await (await move(true, "prepare")).json();
    const staged = await (
      await move(false, "prepare", prepared.commitment)
    ).json();
    const sealed = await (await move(true, "seal", staged.commitment)).json();
    assert.equal(sealed.phase, "sealed");
    const activate = async (proof?: string) =>
      transfer(
        plan.target,
        JSON.stringify({
          archive,
          chunks: [Buffer.from(bytes).toString("base64")],
        }),
        target.admin.token,
        async () => true,
        async (url, init) => {
          const h = new Headers(init?.headers);
          if (proof && String(url).endsWith("/activate"))
            h.set("X-Handoff-Seal", proof);
          return next.request(String(url), { ...init, headers: h });
        },
      );
    await assert.rejects(activate());
    await assert.rejects(activate("ab".repeat(32)));
    if (cancel) {
      const cancelled = await (await move(false, "cancel")).json();
      assert.equal((await move(true, "release", cancelled.proof)).status, 200);
      await assert.rejects(activate(sealed.proof));
    } else {
      assert(await activate(sealed.proof));
      assert.equal((await move(false, "cancel")).status, 409);
      assert.equal((await move(true, "release", sealed.proof)).status, 409);
      assert.equal(
        (
          await next.request(path, { headers: headers(target.admin.token) })
        ).headers.get("etag"),
        head,
      );
    }
  }
});

import { createApp } from "../src/app.ts";
import { secret } from "../src/storage/namespaces.ts";
import { test } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import {
  type Grant,
  type TokenInfo,
  type InvitationInfo,
} from "../src/grants.ts";
import { management } from "../src/management.ts";
import { Conflict } from "../src/publication.ts";
import {
  type Access,
  authenticate,
  exchange,
  issueDevice,
  issueInvite,
} from "../src/storage/access.ts";
import type { Database } from "../src/storage/db.ts";
import { createNamespace } from "../src/storage/namespaces.ts";
import { hosts } from "./hosts.ts";

const admin: Grant = { name: "admin", permission: "admin", expiresAt: null };
const scoped: Grant = {
  ...admin,
  name: "family",
  scope: { kinds: ["Egress", "TrafficPolicy"], labels: { team: "family" } },
};
const phone: Grant = { name: "phone", permission: "read", expiresAt: null };
const fresh = () => crypto.randomUUID();

async function setup(db: Database) {
  const created = await createNamespace(db, { name: "home" }, fresh());
  const ns = created.namespace.namespaceId;
  const root = created.admin.token;
  const access = (value: string) => authenticate(db, ns, value);
  const device = async (actor: string, grant: Grant) =>
    issueDevice(db, await access(actor), fresh(), grant);
  const invitation = async (actor: string) =>
    issueInvite(db, await access(actor), fresh(), {
      grant: phone,
      expiresAt: new Date(Date.now() + 60000).toISOString(),
    });
  const app = new Hono<{ Variables: { access: Access } }>().basePath("/api/v1");
  app.onError(
    (err) =>
      new Response(null, {
        status:
          err instanceof Conflict
            ? err.status
            : /sync_precondition/.test(err.message)
              ? 412
              : 500,
      }),
  );
  app.use("/namespaces/:ns/*", async (c, next) => {
    c.set("access", await access(c.req.header("test-actor")!));
    await next();
  });
  management(app, db);
  function request(
    token: string,
    path: string,
    method = "GET",
    ifMatch?: string,
    payload?: Grant,
    requestId: string = fresh(),
  ) {
    return app.request("/api/v1/namespaces/" + ns + "/" + path, {
      method,
      headers: {
        "test-actor": token,
        "Idempotency-Key": requestId,
        "Content-Type": "application/json",
        ...(ifMatch ? { "If-Match": ifMatch } : {}),
      },
      body: payload ? JSON.stringify(payload) : undefined,
    });
  }
  async function preview(actor: string, id: string, historical = false) {
    const result = await request(
      actor,
      "tokens/" + id + "/impact" + (historical ? "?cascade=historical" : ""),
    );
    assert.equal(result.status, 200);
    const tag = result.headers.get("etag");
    assert.ok(tag);
    return { tag, impact: await result.json() };
  }
  return { ns, root, request, access, device, invitation, preview };
}

test("scoped inventories and cancellation never expose credentials or other issuers", async (t) => {
  for (const db of await hosts(t)) {
    const { ns, root, request, device, invitation } = await setup(db);
    const a = await device(root, scoped);
    const b = await device(root, scoped);
    const child = await device(a.token, phone);
    const other = await device(b.token, phone);
    const mine = await invitation(a.token);
    const theirs = await invitation(b.token);
    type Page<T> = { items: T[]; nextCursor: string | null };
    const tokens = (await (
      await request(a.token, "tokens")
    ).json()) as Page<TokenInfo>;
    assert.deepEqual(tokens.items, [child.info]);
    const invites = (await (
      await request(a.token, "invitations")
    ).json()) as Page<InvitationInfo>;
    assert.deepEqual(invites.items, [mine.info]);
    const preview = await request(
      a.token,
      "tokens/" + other.info.tokenId + "/impact",
    );
    assert.equal(preview.status, 404);
    assert.equal((await request(child.token, "tokens")).status, 403);
    assert.equal((await request(root, "tokens?limit=101")).status, 400);
    const first = (await (
      await request(root, "tokens?limit=1")
    ).json()) as Page<TokenInfo>;
    assert.equal(first.items.length, 1);
    assert.ok(first.nextCursor);
    const next = "tokens?limit=1&cursor=" + first.nextCursor;
    assert.equal((await request(root, next)).status, 200);
    assert.equal((await request(a.token, next)).status, 410);
    const path = "invitations/" + mine.info.invitationId;
    assert.equal((await request(b.token, path, "DELETE")).status, 404);
    const key = fresh();
    assert.equal(
      (await request(a.token, path, "DELETE", undefined, undefined, key))
        .status,
      204,
    );
    assert.equal(
      (await request(a.token, path, "DELETE", undefined, undefined, key))
        .status,
      204,
    );
    assert.equal((await request(root, next)).status, 410);
    await assert.rejects(
      exchange(db, fresh(), {
        namespaceId: ns,
        invitationId: mine.info.invitationId,
        secret: mine.secret,
      }),
    );
    const after = await request(root, "invitations");
    const raw = await after.text();
    for (const secret of [
      mine.secret,
      theirs.secret,
      a.token,
      child.token,
      "originalClass",
      "verifier",
    ])
      assert(!raw.includes(secret));
    assert.deepEqual(
      JSON.parse(raw)
        .items.map((i: InvitationInfo) => i.state)
        .sort(),
      ["cancelled", "pending"],
    );
  }
});

test("revocation requires a fresh per-actor and per-cascade preview and serializes with issuance", async (t) => {
  for (const db of await hosts(t)) {
    const { ns, root, request, device, invitation, access, preview } =
      await setup(db);
    const a = await device(root, scoped);
    const b = await device(a.token, scoped);
    const stale = await preview(a.token, b.info.tokenId);
    const c = await device(b.token, phone);
    const pending = await invitation(b.token);
    const path = "tokens/" + b.info.tokenId;
    assert.equal((await request(a.token, path, "DELETE")).status, 428);
    assert.equal(
      (await request(a.token, path, "DELETE", stale.tag)).status,
      412,
    );
    const current = await preview(a.token, b.info.tokenId);
    assert.deepEqual(current.impact, {
      tokenId: b.info.tokenId,
      cascade: "dependent",
      affectedTokens: 2,
      affectedInvitations: 1,
    });
    assert.equal(
      (await request(root, path, "DELETE", current.tag)).status,
      412,
    );
    assert.equal(
      (
        await request(
          a.token,
          path + "?cascade=historical",
          "DELETE",
          current.tag,
        )
      ).status,
      403,
    );
    const before = await access(b.token);
    const key = fresh();
    assert.equal(
      (await request(a.token, path, "DELETE", current.tag, undefined, key))
        .status,
      204,
    );
    assert.equal(
      (await request(a.token, path, "DELETE", current.tag, undefined, key))
        .status,
      204,
    );
    for (const denied of [b.token, c.token])
      await assert.rejects(access(denied));
    await assert.rejects(issueDevice(db, before, fresh(), phone));
    await assert.rejects(
      exchange(db, fresh(), {
        namespaceId: ns,
        invitationId: pending.info.invitationId,
        secret: pending.secret,
      }),
    );
    const rows = await db.read<{ operation: string; target: string }>(
      "SELECT operation,target FROM audit WHERE ns=? AND actor=?",
      ns,
      a.info.tokenId,
    );
    assert.equal(rows.filter((r) => r.operation === "revoke-token").length, 1);
    for (const id of [
      b.info.tokenId,
      c.info.tokenId,
      pending.info.invitationId,
    ])
      assert(rows.some((r) => r.target === id));
  }
});

test("historical revocation explicitly crosses independent edges and survives routine reset", async (t) => {
  for (const db of await hosts(t)) {
    const { root, device, request, access, preview } = await setup(db);
    const a = await device(root, admin);
    const b = await device(a.token, scoped);
    const c = await device(b.token, phone);
    const path = "tokens/" + a.info.tokenId;
    const first = await preview(root, a.info.tokenId);
    assert.equal(
      (await request(root, path + "?cascade=historical", "DELETE", first.tag))
        .status,
      412,
    );
    assert.equal((await request(root, path, "DELETE", first.tag)).status, 204);
    await assert.rejects(access(a.token));
    await access(b.token);
    await access(c.token);
    const all = await preview(root, a.info.tokenId, true);
    assert.equal(
      (await request(root, path + "?cascade=historical", "DELETE", all.tag))
        .status,
      204,
    );
    await assert.rejects(access(b.token));
    await assert.rejects(access(c.token));
  }
});

test("grant narrowing propagates durably and later expansion never restores descendants", async (t) => {
  for (const db of await hosts(t)) {
    const { root, ns, device, request, access, invitation, preview } =
      await setup(db);
    const a = await device(root, scoped);
    const b = await device(a.token, scoped);
    const c = await device(b.token, {
      ...phone,
      scope: { kinds: ["TrafficPolicy"], labels: { team: "family" } },
    });
    const pending = await invitation(a.token);
    const path = "tokens/" + a.info.tokenId;
    const reduced = {
      ...scoped,
      scope: { kinds: ["Egress"], labels: { team: "family" } },
    };
    const current = await preview(root, a.info.tokenId);
    const key = fresh();
    assert.equal(
      (await request(a.token, path, "PATCH", current.tag, reduced)).status,
      403,
    );
    const prior = await access(b.token);
    assert.equal(
      (await request(root, path, "PATCH", current.tag, reduced, key)).status,
      204,
    );
    assert.equal(
      (await request(root, path, "PATCH", current.tag, reduced, key)).status,
      204,
    );
    assert.equal(
      (await request(root, path, "PATCH", current.tag, scoped, key)).status,
      409,
    );
    await assert.rejects(issueDevice(db, prior, fresh(), phone));
    assert.deepEqual((await access(b.token)).actor.grant.scope, reduced.scope);
    assert.equal((await access(c.token)).actor.grant.scope, null);
    await assert.rejects(
      exchange(db, fresh(), {
        namespaceId: ns,
        invitationId: pending.info.invitationId,
        secret: pending.secret,
      }),
    );
    const next = await preview(root, a.info.tokenId);
    assert.equal(
      (await request(root, path, "PATCH", next.tag, scoped)).status,
      204,
    );
    assert.deepEqual((await access(b.token)).actor.grant.scope, reduced.scope);
    assert.equal((await access(c.token)).actor.grant.scope, null);
    const page = await request(root, "tokens");
    const list = await page.text();
    assert(!list.includes("declaredScope"));
    const entry = JSON.parse(list).items.find(
      (i: TokenInfo) => i.tokenId === c.info.tokenId,
    );
    assert.equal(entry.emptyScope, true);
  }
});

test("redemption racing revocation is rejected or invalidates the preview", async (t) => {
  for (const db of await hosts(t)) {
    const { root, ns, device, request, preview, invitation, access } =
      await setup(db);
    const issuer = await device(root, scoped);
    const pending = await invitation(issuer.token);
    const path = "tokens/" + issuer.info.tokenId;
    const original = await preview(root, issuer.info.tokenId);
    const [revoke, issued] = await Promise.allSettled([
      request(root, path, "DELETE", original.tag),
      exchange(db, fresh(), {
        namespaceId: ns,
        invitationId: pending.info.invitationId,
        secret: pending.secret,
      }),
    ]);
    assert.equal(revoke.status, "fulfilled");
    if (issued.status === "fulfilled") {
      assert.equal(revoke.value.status, 412);
      const latest = await preview(root, issuer.info.tokenId);
      assert.equal(
        (await request(root, path, "DELETE", latest.tag)).status,
        204,
      );
      await assert.rejects(access(issued.value.token));
    } else {
      assert.equal(revoke.value.status, 204);
    }
    await assert.rejects(access(issuer.token));
  }
});

test("both stores enforce issue-time lifetimes across reclassification and invitation redemption", async (t) => {
  for (const db of await hosts(t)) {
    const { root, ns, request, device, invitation, access, preview } =
      await setup(db);
    const issuer = await device(root, admin);
    const independent = await device(issuer.token, phone);
    const before = await invitation(issuer.token);
    const restrict = await preview(root, issuer.info.tokenId);
    const expiry = new Date(Date.now() + 3600000).toISOString();
    const scope = { kinds: ["Egress"] };
    assert.equal(
      (
        await request(
          root,
          "tokens/" + issuer.info.tokenId,
          "PATCH",
          restrict.tag,
          { ...admin, scope, expiresAt: expiry },
        )
      ).status,
      204,
    );
    await assert.rejects(device(issuer.token, phone));
    await assert.rejects(
      exchange(db, fresh(), {
        namespaceId: ns,
        invitationId: before.info.invitationId,
        secret: before.secret,
      }),
    );
    const child = await device(issuer.token, { ...admin, expiresAt: expiry });
    await assert.rejects(
      device(child.token, {
        ...phone,
        expiresAt: new Date(Date.parse(expiry) + 10).toISOString(),
      }),
    );
    const narrower = {
      ...phone,
      scope: { ...scope, names: ["selected"] },
      expiresAt: expiry,
    };
    const pending = await issueInvite(db, await access(child.token), fresh(), {
      grant: narrower,
      expiresAt: new Date(Date.now() + 60000).toISOString(),
    });
    const grandchild = await exchange(db, fresh(), {
      namespaceId: ns,
      invitationId: pending.info.invitationId,
      secret: pending.secret,
    });
    assert.equal(grandchild.info.dependency, "dependent");
    assert.deepEqual(grandchild.info.grant, narrower);
    const forbidden = await request(
      issuer.token,
      "tokens/" + independent.info.tokenId + "/impact",
    );
    assert.equal(forbidden.status, 404);
    const current = await preview(root, issuer.info.tokenId);
    assert.equal(
      (
        await request(
          root,
          "tokens/" + issuer.info.tokenId,
          "DELETE",
          current.tag,
        )
      ).status,
      204,
    );
    await assert.rejects(access(grandchild.token));
    await access(independent.token);
    const unbounded = await device(root, scoped);
    assert.equal(
      (await device(unbounded.token, phone)).info.grant.expiresAt,
      null,
    );
  }
});

test("both stores reject redemption under expired or reset issuers even for unexpired invitations", async (t) => {
  for (const db of await hosts(t)) {
    const { ns, root, access, invitation, device } = await setup(db);
    for (const reason of ["expiry", "reset"]) {
      const parent = await device(root, admin);
      const independent = await device(parent.token, phone);
      const pending = await invitation(parent.token);
      // Model an expiry at a deterministic time or a replaced admin verifier.
      await db.batch([
        {
          sql:
            reason === "expiry"
              ? "UPDATE tokens SET info=json_set(info,'$.grant.expiresAt','2000-01-01T00:00:00Z') WHERE ns=? AND id=?"
              : "UPDATE tokens SET info=json_set(info,'$.state','revoked') WHERE ns=? AND id=?",
          args: [ns, parent.info.tokenId],
        },
        {
          sql: "UPDATE namespaces SET generation=generation+1 WHERE id=?",
          args: [ns],
        },
      ]);
      await assert.rejects(
        exchange(db, fresh(), {
          namespaceId: ns,
          invitationId: pending.info.invitationId,
          secret: pending.secret,
        }),
      );
      assert.equal(
        (await access(independent.token)).actor.tokenId,
        independent.info.tokenId,
      );
    }
  }
});

test("revoked delegation stays denied across restarts with redacted audit", async (t) => {
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const { openLocalD1 } = await import("./hosts.ts");
  const { openSQLite } = await import("../src/storage/sqlite.ts");
  const { initialize, checkSchema } = await import("../src/storage/db.ts");
  const dir = mkdtempSync(join(tmpdir(), "sync-audit-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const server of ["sqlite", "d1"]) {
    const open = async (create: boolean) => {
      if (server === "d1") return openLocalD1(join(dir, "d1"));
      const db = openSQLite(join(dir, "audit.sqlite"), create);
      return { db, close: () => db.close() };
    };
    const first = await open(true);
    const prepare = async () => {
      await initialize(first.db);
      const f = await setup(first.db);
      const parent = await f.device(f.root, scoped);
      const child = await f.device(parent.token, phone);
      const preview = await f.preview(f.root, parent.info.tokenId);
      const res = await f.request(
        f.root,
        "tokens/" + parent.info.tokenId,
        "DELETE",
        preview.tag,
      );
      assert.equal(res.status, 204);
      return { ns: f.ns, root: f.root, parent, child };
    };
    const { ns, root, parent, child } = await prepare().finally(first.close);
    const second = await open(false);
    try {
      await checkSchema(second.db);
      const audit = await second.db.read<{ target: string }>(
        "SELECT * FROM audit WHERE ns=?",
        ns,
      );
      assert.ok(audit.some((r) => r.target === child.info.tokenId));
      for (const value of [root, parent.token, child.token])
        assert.ok(!JSON.stringify(audit).includes(value));
      await authenticate(second.db, ns, root);
      for (const value of [parent.token, child.token])
        await assert.rejects(authenticate(second.db, ns, value));
    } finally {
      await second.close();
    }
  }
});

test("Root reset rotates only bootstrap authority, preserves signing history and never replays secrets", async (t) => {
  for (const db of await hosts(t)) {
    const { ns, root: old, device, access, invitation } = await setup(db);
    const independent = await device(old, scoped);
    const child = await device(independent.token, phone);
    const pending = await invitation(old);
    const root = secret();
    const app = createApp(db, root);
    const before = (await access(old)).row;
    const signed = JSON.stringify({
      ...JSON.parse(before.head),
      revision: 12,
      checkpoint: "12".repeat(32),
      digest: "13".repeat(32),
      frozen: true,
    });
    await db.batch([
      { sql: "UPDATE namespaces SET head=? WHERE id=?", args: [signed, ns] },
    ]);
    const url = "/api/v1/namespaces";
    const tag = async () =>
      (
        await (
          await app.request(url, {
            headers: { Authorization: "Bearer " + root },
          })
        ).json()
      ).namespaces[0].etag;
    const run = (token: string, key: string, match?: string) =>
      app.request(url + "/" + ns + "/admin-reset", {
        method: "POST",
        headers: {
          Authorization: "Bearer " + token,
          "Idempotency-Key": key,
          ...(match ? { "If-Match": match } : {}),
        },
      });
    const observed = await tag();
    assert.equal((await run(old, fresh(), observed)).status, 401);
    assert.equal((await run(root, fresh())).status, 428);
    assert.equal((await run(root, fresh(), "stale")).status, 412);
    const keys = [fresh(), fresh()];
    const race = await Promise.all(keys.map((key) => run(root, key, observed)));
    assert.deepEqual(race.map((r) => r.status).sort(), [201, 412]);
    const i = race.findIndex((r) => r.status === 201);
    const issued = await race[i].json();
    assert.equal((await access(issued.token)).row.head, signed);
    assert.equal((await access(issued.token)).row.epoch, before.epoch);
    assert.equal((await access(issued.token)).actor.grant.permission, "admin");
    await assert.rejects(access(old));
    await access(independent.token);
    await access(child.token);
    assert.equal((await run(root, keys[i], await tag())).status, 409);
    assert.deepEqual(
      await db.read(
        "SELECT json_extract(info,'$.state') state FROM invitations WHERE ns=? AND id=?",
        ns,
        pending.info.invitationId,
      ),
      [{ state: "cancelled" }],
    );
    const rows = await db.read(
      "SELECT * FROM receipts WHERE ns=? AND operation='admin-reset'",
      ns,
    );
    assert.equal(rows.length, 1);
    assert(!JSON.stringify(rows).includes(issued.token));
    assert.equal(
      (
        await db.read(
          "SELECT target FROM audit WHERE ns=? AND operation='admin-reset'",
          ns,
        )
      ).length,
      1,
    );
  }
});

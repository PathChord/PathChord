import { cleanupProgress } from "./storage/retirement.ts";
import type { Hono } from "hono";
import { active, fullAdmin } from "./grants.ts";
import { bearer, input, requestId, uuid } from "./http.ts";
import { digest } from "./merkle.ts";
import { Conflict } from "./publication.ts";
import type { Access } from "./storage/access.ts";
import { assertChanged, type Database } from "./storage/db.ts";
import { reserveBytes } from "./storage/evidence.ts";
import { audit, issue, verifier } from "./storage/namespaces.ts";

type Env = { Variables: { access: Access } };
type Quota = { quotaBytes: number; reserveBytes: number };
type Usage = Quota & {
  namespaceId: string;
  name: string;
  usedBytes: number;
  reserveUsedBytes: number;
  generation: number;
  epoch: string;
};

async function inventory(db: Database, ns?: string) {
  const rows = await db.read<Usage>(
    `SELECT n.id namespaceId,n.name,n.generation,n.epoch,n.quota quotaBytes,n.used usedBytes,
 COALESCE(e.capacity,?) reserveBytes, COALESCE(e.used,0) reserveUsedBytes
 FROM namespaces n LEFT JOIN emergency e ON e.ns=n.id WHERE NOT EXISTS(SELECT 1 FROM retirements WHERE ns=n.id) ${ns === undefined ? "" : "AND n.id=?"} ORDER BY n.id`,
    reserveBytes,
    ...(ns === undefined ? [] : [ns]),
  );
  return Promise.all(
    rows.map(async (row) => ({
      ...row,
      etag: '"' + (await digest(row)) + '"',
    })),
  );
}
export function limits<P extends string>(
  app: Hono<Env, {}, P>,
  db: Database,
  root: Promise<string>,
) {
  async function authorize(token: string) {
    if ((await verifier(token)) !== (await root))
      throw new Conflict("root required", 401);
  }
  app.get("/namespaces", async (c) => {
    await authorize(bearer(c));
    return c.json({
      namespaces: await inventory(db),
      cleanup: await cleanupProgress(db),
    });
  });
  app.delete("/namespaces/:ns", async (c) => {
    await authorize(bearer(c));
    const ns = c.req.param("ns")!;
    if (!uuid.test(ns)) throw new Conflict("missing namespace", 404);
    const request = requestId(c),
      match = c.req.header("if-match");
    if (!match) throw new Conflict("condition required", 428);
    const fingerprint = await digest({ ns, request, match });
    const [current] = await inventory(db, ns);
    if (!current) {
      const [prior] = await db.read<{ fingerprint: string }>(
        "SELECT fingerprint FROM retirements WHERE ns=?",
        ns,
      );
      if (!prior) throw new Conflict("missing namespace", 404);
      if (prior.fingerprint !== fingerprint)
        throw new Conflict("different deletion", 409);
      return c.body(null, 204);
    }
    if (current.etag !== match) throw new Conflict("stale namespace", 412);
    const [state] = await db.read<{ frozen: number }>(
      "SELECT json_extract(head,'$.frozen') AS frozen FROM namespaces WHERE id=? AND generation=?",
      ns,
      current.generation,
    );
    if (!state) throw new Conflict("stale namespace", 412);
    if (state.frozen !== 0) throw new Conflict("protected history", 409);
    await db.batch([
      {
        sql: "UPDATE namespaces SET generation=generation+1 WHERE id=? AND epoch=? AND generation=? AND json_extract(head,'$.frozen')=0",
        args: [ns, current.epoch, current.generation],
      },
      assertChanged(),
      {
        sql: "INSERT INTO sync_guard SELECT 0 WHERE EXISTS(SELECT 1 FROM handoffs WHERE ns=? AND phase IN ('prepared','sealed'))",
        args: [ns],
      },
      {
        sql: "INSERT INTO retirements(ns,request,fingerprint,recorded) VALUES(?,?,?,?)",
        args: [ns, request, fingerprint, Date.now()],
      },
    ]);
    return c.body(null, 204);
  });
  app.post("/namespaces/:ns/admin-reset", async (c) => {
    await authorize(bearer(c));
    const ns = c.req.param("ns")!;
    const request = requestId(c);
    const match = c.req.header("if-match");
    if (!match) throw new Conflict("condition required", 428);
    const [current] = await inventory(db, ns);
    if (!current) throw new Conflict("missing namespace", 404);
    const key = [ns, current.epoch, "root", "admin-reset", request];
    if (
      (
        await db.read(
          "SELECT 1 FROM receipts WHERE ns=? AND epoch=? AND actor=? AND operation=? AND request=?",
          ...key,
        )
      ).length
    )
      throw new Conflict("one-time credential already issued", 409);
    if (match !== current.etag) throw new Conflict("stale target", 412);
    const tokenId = crypto.randomUUID();
    const { insert, response } = await issue(ns, {
      tokenId,
      state: "active",
      grant: {
        name: "replacement admin",
        permission: "admin",
        expiresAt: null,
      },
    });
    // Rotate the instance-issued bootstrap grant. Follow mandatory dependencies
    // only, including those created after the original grant was narrowed.
    const branch = `WITH RECURSIVE affected(id) AS (
      SELECT id FROM tokens WHERE ns=? AND json_extract(info,'$.issuerId') IS NULL
      UNION SELECT t.id FROM tokens t JOIN affected a ON json_extract(t.info,'$.issuerId')=a.id
      WHERE t.ns=? AND json_extract(t.info,'$.dependency')='dependent'
    ) `;
    await db.batch([
      {
        sql: "UPDATE namespaces SET generation=generation+1 WHERE id=? AND epoch=? AND generation=?",
        args: [ns, current.epoch, current.generation],
      },
      assertChanged(),
      {
        sql: "INSERT INTO sync_guard SELECT 0 WHERE EXISTS(SELECT 1 FROM handoffs WHERE ns=? AND phase IN ('prepared','sealed'))",
        args: [ns],
      },
      {
        sql:
          branch +
          `UPDATE invitations SET info=json_set(info,'$.state','cancelled')
        WHERE ns=? AND json_extract(info,'$.issuerId') IN (SELECT id FROM affected)
        AND json_extract(info,'$.state')='pending'`,
        args: [ns, ns, ns],
      },
      {
        sql:
          branch +
          `UPDATE tokens SET info=json_set(info,'$.state','revoked')
        WHERE ns=? AND id IN (SELECT id FROM affected) AND json_extract(info,'$.state')='active'`,
        args: [ns, ns, ns],
      },
      insert,
      // A lost provisioning response must not lock an empty import target.
      // Abandon unactivated staged bytes. A new Admin must consent afresh.
      {
        sql: "DELETE FROM import_chunks WHERE ns=? AND EXISTS(SELECT 1 FROM import_targets WHERE ns=? AND activated IS NULL)",
        args: [ns, ns],
      },
      {
        sql: "UPDATE import_targets SET actor=?,request=NULL,manifest=NULL,digest=NULL,generation=NULL,bytes=0 WHERE ns=? AND activated IS NULL",
        args: [tokenId, ns],
      },
      {
        sql: "INSERT INTO receipts VALUES(?,?,?,?,?,?,?)",
        args: [...key, await digest({ match }), tokenId],
      },
      audit(ns, "root", "admin-reset", tokenId),
    ]);
    return c.json(response, 201);
  });
  app.put("/namespaces/:ns/quota", async (c) => {
    await authorize(bearer(c));
    const ns = c.req.param("ns")!;
    const id = requestId(c);
    const body = await input<Quota>(c, "Quota");
    const match = c.req.header("if-match");
    if (!match) throw new Conflict("condition required", 428);
    const [current] = await inventory(db, ns);
    if (!current) throw new Conflict("missing namespace", 404);
    const key = [ns, current.epoch, "root", "quota", id];
    const fingerprint = await digest(body);
    const [existing] = await db.read<{ fingerprint: string }>(
      "SELECT fingerprint FROM receipts WHERE ns=? AND epoch=? AND actor=? AND operation=? AND request=?",
      ...key,
    );
    if (existing) {
      if (existing.fingerprint !== fingerprint)
        throw new Conflict("request reused", 409);
      return c.body(null, 204);
    }
    if (match !== current.etag) throw new Conflict("stale quota", 412);
    if (body.reserveBytes < current.reserveUsedBytes)
      throw new Conflict("reserve in use", 409);
    await db.batch([
      {
        sql: "UPDATE namespaces SET quota=?,generation=generation+1 WHERE id=? AND epoch=? AND generation=?",
        args: [body.quotaBytes, ns, current.epoch, current.generation],
      },
      assertChanged(),
      {
        sql: "INSERT INTO sync_guard SELECT 0 WHERE EXISTS(SELECT 1 FROM handoffs WHERE ns=? AND phase IN ('prepared','sealed'))",
        args: [ns],
      },
      {
        sql: "INSERT INTO emergency(ns,capacity,used) VALUES(?,?,0) ON CONFLICT(ns) DO UPDATE SET capacity=excluded.capacity",
        args: [ns, body.reserveBytes],
      },
      {
        sql: "INSERT INTO receipts VALUES(?,?,?,?,?,?,?)",
        args: [...key, fingerprint, "null"],
      },
      audit(ns, "root", "quota", fingerprint),
    ]);
    return c.body(null, 204);
  });
}

export function account<P extends string>(app: Hono<Env, {}, P>, db: Database) {
  app.get("/namespaces/:ns/access", (c) => {
    const { actor } = c.get("access");
    return c.json({
      id: actor.tokenId,
      grant: actor.grant,
      fullAdmin: fullAdmin(actor),
    });
  });
  app.get("/namespaces/:ns/quota", async (c) => {
    const { row, actor } = c.get("access");
    if (!fullAdmin(actor)) throw new Conflict("full Admin required", 403);
    const [current] = await inventory(db, row.id);
    if (
      !active(actor, Date.now()) ||
      !current ||
      current.epoch !== row.epoch ||
      current.generation !== row.generation
    )
      throw new Conflict("stale access", 412);
    c.header("ETag", current.etag);
    return c.json(current);
  });
}

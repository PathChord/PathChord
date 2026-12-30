import type { Hono } from "hono";
import { active, fullAdmin } from "./grants.ts";
import { bearer, input, requestId } from "./http.ts";
import { digest } from "./merkle.ts";
import { Conflict } from "./publication.ts";
import type { Access } from "./storage/access.ts";
import { assertChanged, type Database } from "./storage/db.ts";
import { reserveBytes } from "./storage/evidence.ts";
import { audit, verifier } from "./storage/namespaces.ts";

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
 FROM namespaces n LEFT JOIN emergency e ON e.ns=n.id ${ns === undefined ? "" : "WHERE n.id=?"} ORDER BY n.id`,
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
    return c.json({ namespaces: await inventory(db) });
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

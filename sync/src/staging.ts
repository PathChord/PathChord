import type { Hono, Context } from "hono";
import { fullAdmin } from "./grants.ts";
import { input, requestId } from "./http.ts";
import { canonicalize } from "./jcs.ts";
import { digest } from "./merkle.ts";
import { Conflict, type Head } from "./publication.ts";
import {
  checkGenesis,
  type EpochPublication,
  planEpoch,
  validateCarry,
} from "./epochs.ts";
import { limits, describe, type Descriptor, manifest } from "./segments.ts";
import type { Change } from "./protocol.ts";
import { assertChanged, type Database, type Statement } from "./storage/db.ts";
import type { Access } from "./storage/access.ts";
import { guard, audit } from "./storage/namespaces.ts";
import { directoryHead } from "./storage/evidence.ts";
import { verifySnapshot, publicationTag } from "./storage/publish.ts";
type Env = { Variables: { access: Access } };
type Stage = {
  ns: string;
  actor: string;
  epoch: string;
  generation: number;
  request: string;
  body: string;
  expires: number;
  used: number;
};
const route = "/namespaces/:ns/epoch-staging";
const conflict = () => new Conflict("recovery stage conflict", 409);
const clock = "(julianday('now')-2440587.5)*86400000";
function admin(c: Context<Env>) {
  const a = c.get("access");
  if (!fullAdmin(a.actor)) throw new Conflict("full Admin required", 403);
  return a;
}
async function find(db: Database, ns: string) {
  const [s] = await db.read<Stage>("SELECT * FROM epoch_stages WHERE ns=?", ns);
  return s as Stage | undefined;
}
function condition(c: Context<Env>, tag: string) {
  const match = c.req.header("if-match");
  if (!match) throw new Conflict("missing condition", 428);
  if (match !== tag) throw new Conflict("stale condition", 412);
  return requestId(c);
}
async function load(db: Database, c: Context<Env>, a: Access) {
  const s = await find(db, a.row.id);
  if (
    !s ||
    s.actor !== a.actor.tokenId ||
    s.generation !== a.row.generation ||
    s.expires <= Date.now()
  )
    throw conflict();
  condition(c, '"' + (await digest([s.request, s.body])) + '"');
  return s;
}
function fence(s: Stage, a: Access): Statement[] {
  const deadline =
    a.actor.grant.expiresAt === null
      ? Number.MAX_SAFE_INTEGER
      : Date.parse(a.actor.grant.expiresAt);
  return [
    {
      sql: `INSERT INTO sync_guard SELECT 0 WHERE NOT EXISTS(SELECT 1 FROM epoch_stages s JOIN namespaces n ON n.id=s.ns WHERE s.ns=? AND s.actor=? AND s.request=? AND s.generation=n.generation AND s.generation=? AND min(s.expires,?)>${clock})`,
      args: [s.ns, s.actor, s.request, s.generation, deadline],
    },
  ];
}
export function staging<P extends string>(app: Hono<Env, {}, P>, db: Database) {
  app.get(route, async (c) => {
    const a = admin(c),
      s = await find(db, a.row.id);
    const raw = c.req.query("page") ?? "0";
    if (!/^[0-7]$/.test(raw)) throw conflict();
    const parts = s
      ? await db.read<{ part: number; descriptor: string }>(
          "SELECT part,descriptor FROM epoch_parts WHERE ns=? AND epoch=? ORDER BY part LIMIT 128 OFFSET ?",
          s.ns,
          s.epoch,
          Number(raw) * 128,
        )
      : [];
    c.header(
      "ETag",
      s
        ? '"' + (await digest([s.request, s.body])) + '"'
        : await publicationTag(a.row),
    );
    await verifySnapshot(db, a.row, a.actor);
    return c.json({
      limits,
      stage: s
        ? {
            epoch: s.epoch,
            expires: s.expires,
            used: s.used,
            parts: parts.map((p) => JSON.parse(p.descriptor)),
          }
        : null,
    });
  });
  app.post(route, async (c) => {
    const a = admin(c),
      { row, actor } = a;
    const key = condition(c, await publicationTag(row));
    const body = await input<EpochPublication>(c, "EpochPublication");
    const m = body.commit.manifest;
    if (!m || body.commit.changes.length) throw conflict();
    const wire = canonicalize(body);
    const previous = await find(db, row.id);
    if (previous) {
      if (
        previous.actor !== actor.tokenId ||
        previous.request !== key ||
        previous.body !== wire ||
        previous.generation !== row.generation ||
        previous.expires <= Date.now()
      )
        throw conflict();
      await verifySnapshot(db, row, actor);
    } else {
      const head: Head = JSON.parse(row.head);
      await planEpoch(head, body, new Map(), await directoryHead(db, row.id));
      if (
        (
          await db.read(
            "SELECT 1 FROM publications WHERE ns=? AND (epoch=? OR commit_id=?) LIMIT 1",
            row.id,
            body.candidate.epoch,
            body.commit.commitId,
          )
        ).length
      )
        throw conflict();
      const size = m.bytes + new TextEncoder().encode(wire).length;
      if (size + row.used > row.quota)
        throw new Conflict("quota exhausted", 507);
      await db.batch([
        ...guard(row, actor),
        {
          sql: "INSERT INTO epoch_stages(ns,epoch,actor,generation,request,body,expires) VALUES(?,?,?,?,?,?,?)",
          args: [
            row.id,
            body.candidate.epoch,
            actor.tokenId,
            row.generation + 1,
            key,
            wire,
            Date.now() + 86400000,
          ],
        },
      ]);
    }
    c.header("ETag", '"' + (await digest([key, wire])) + '"');
    return c.json({ epoch: body.candidate.epoch });
  });
  app.delete(route, async (c) => {
    const a = admin(c),
      s = await find(db, a.row.id);
    if (!s) throw conflict();
    condition(c, '"' + (await digest([s.request, s.body])) + '"');
    await db.batch([
      ...guard(a.row, a.actor),
      {
        sql: "UPDATE epoch_stages SET expires=0 WHERE ns=? AND request=?",
        args: [s.ns, s.request],
      },
      assertChanged(),
    ]);
    return c.json({ cancelled: true });
  });
  app.post(route + "/activate", async (c) => {
    const a = admin(c),
      { row, actor } = a,
      key = requestId(c);
    const match = c.req.header("if-match");
    if (!match) throw new Conflict("condition required", 428);
    const [saved] = await db.read<{ fingerprint: string; result: string }>(
      "SELECT fingerprint,result FROM receipts WHERE ns=? AND actor=? AND operation='stage-activation' AND request=?",
      row.id,
      actor.tokenId,
      key,
    );
    if (saved) {
      if (saved.fingerprint !== (await digest(match))) throw conflict();
      await verifySnapshot(db, row, actor);
      return c.json(JSON.parse(saved.result));
    }
    const s = await load(db, c, a),
      b: EpochPublication = JSON.parse(s.body);
    const prior: Head = JSON.parse(row.head);
    await checkGenesis(db, row.id, prior);
    await complete(db, a, s, b);
    const { head, receipt } = await planEpoch(
      prior,
      b,
      new Map(),
      await directoryHead(db, row.id),
    );
    const value = canonicalize(receipt),
      size = s.used + new TextEncoder().encode(s.body).length;
    await db.batch([
      ...fence(s, a),
      ...guard(row, actor, size),
      {
        sql: "INSERT INTO publications VALUES(?,?,?,?,?,?)",
        args: [
          row.id,
          s.epoch,
          head.revision,
          b.commit.commitId,
          s.body,
          value,
        ],
      },
      {
        sql: "UPDATE namespaces SET epoch=?,head=? WHERE id=? AND epoch=? AND head=?",
        args: [s.epoch, canonicalize(head), row.id, row.epoch, row.head],
      },
      assertChanged(),
      {
        sql: "INSERT INTO receipts VALUES(?,?,?,?,?,?,?)",
        args: [
          row.id,
          s.epoch,
          actor.tokenId,
          "epoch",
          key,
          receipt.digest,
          value,
        ],
      },
      {
        sql: "INSERT INTO receipts VALUES(?,?,?,?,?,?,?)",
        args: [
          row.id,
          s.epoch,
          actor.tokenId,
          "stage-activation",
          key,
          await digest(match),
          value,
        ],
      },
      {
        sql: "DELETE FROM epoch_stages WHERE ns=? AND request=? AND used=?",
        args: [s.ns, s.request, s.used],
      },
      assertChanged(),
      audit(row.id, actor.tokenId, "epoch", b.commit.commitId),
    ]);
    return c.json(receipt);
  });
  app.put(route + "/:part", async (c) => {
    const a = admin(c),
      s = await load(db, c, a);
    const part = Number(c.req.param("part"));
    const b: EpochPublication = JSON.parse(s.body),
      m = b.commit.manifest!;
    if (
      !Number.isSafeInteger(part) ||
      part < 0 ||
      part >= m.segments ||
      String(part) !== c.req.param("part")
    )
      throw conflict();
    const changes = await input<Change[]>(c, "EpochSegment");
    const d = await describe(part, changes).catch(() => {
      throw conflict();
    });
    const [prior] = await db.read<{ descriptor: string }>(
      "SELECT descriptor FROM epoch_parts WHERE ns=? AND epoch=? AND part=?",
      s.ns,
      s.epoch,
      part,
    );
    if (prior) {
      if (prior.descriptor !== canonicalize(d)) throw conflict();
      await verifySnapshot(db, a.row, a.actor);
    } else {
      if (s.used + d.bytes > m.bytes) throw conflict();
      const ids = JSON.stringify(changes.map((c) => c.resourceId));
      // Bound reads even for an adversarial list of very large predecessors.
      const [size] = await db.read<{ total: number }>(
        "SELECT COALESCE(SUM(length(CAST(change AS BLOB))),0) total FROM resources WHERE ns=? AND epoch=? AND id IN (SELECT value FROM json_each(?))",
        s.ns,
        a.row.epoch,
        ids,
      );
      if (size.total > 2 * limits.maxBytes) throw conflict();
      const rows = await db.read<{
        id: string;
        change: string;
        commit_id: string;
      }>(
        "SELECT id,change,commit_id FROM resources WHERE ns=? AND epoch=? AND id IN (SELECT value FROM json_each(?))",
        s.ns,
        a.row.epoch,
        ids,
      );
      validateCarry(
        b.commit.commitId,
        changes,
        new Map(
          rows.map((r) => [
            r.id,
            { commitId: r.commit_id, change: JSON.parse(r.change) },
          ]),
        ),
      );
      const writes: Statement[] = [
        ...fence(s, a),
        {
          sql: "UPDATE epoch_stages SET used=used+? WHERE ns=? AND used+?<=?",
          args: [d.bytes, s.ns, d.bytes, m.bytes],
        },
        assertChanged(),
        {
          sql: "INSERT INTO epoch_parts VALUES(?,?,?,?,?)",
          args: [s.ns, s.epoch, part, canonicalize(d), canonicalize(changes)],
        },
      ];
      // Rows under the reserved Epoch are invisible until the head switches.
      // Its primary key prevents duplicate UUIDs even across racing requests.
      writes.push({
        sql: `INSERT INTO resources(ns,epoch,id,revision,commit_id,change)
        SELECT ?,?,json_extract(value,'$.resourceId'),?,?,value FROM json_each((SELECT body FROM epoch_parts WHERE ns=? AND epoch=? AND part=?))`,
        args: [
          s.ns,
          s.epoch,
          b.candidate.revision,
          b.commit.commitId,
          s.ns,
          s.epoch,
          part,
        ],
      });
      await db.batch(writes);
    }
    return c.json(d);
  });
}

async function complete(
  db: Database,
  a: Access,
  s: Stage,
  b: EpochPublication,
) {
  const m = b.commit.manifest!;
  if (m.bytes !== s.used) throw conflict();
  const descriptors: Descriptor[] = [];
  for (let offset = 0; offset < m.segments; offset += limits.pageSize) {
    const rows = await db.read<{ descriptor: string }>(
      "SELECT descriptor FROM epoch_parts WHERE ns=? AND epoch=? ORDER BY part LIMIT 128 OFFSET ?",
      s.ns,
      s.epoch,
      offset,
    );
    for (const row of rows) descriptors.push(JSON.parse(row.descriptor));
  }
  if (canonicalize((await manifest(descriptors)).value) !== canonicalize(m))
    throw conflict();
  const [counts] = await db.read<{ old: number; next: number }>(
    "SELECT (SELECT count(*) FROM resources WHERE ns=? AND epoch=?) old,(SELECT count(*) FROM resources WHERE ns=? AND epoch=?) next",
    s.ns,
    a.row.epoch,
    s.ns,
    s.epoch,
  );
  if (counts.old !== m.count || counts.next !== m.count) throw conflict();
}

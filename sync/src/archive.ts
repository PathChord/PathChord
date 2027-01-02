// A bookmark addresses bytes of a deterministic NDJSON snapshot. Never retain
// another copy of sensitive payloads or assemble a whole archive in memory.
import type { Hono } from "hono";
import { fullAdmin } from "./grants.ts";
import { input, requestId } from "./http.ts";
import { canonicalize } from "./jcs.ts";
import { digest, sha256 } from "./merkle.ts";
import { maxBodyBytes } from "./protocol.ts";
import { Conflict } from "./publication.ts";
import type { Access } from "./storage/access.ts";
import { assertChanged, type Database } from "./storage/db.ts";
import { verifySnapshot } from "./storage/publish.ts";

type Env = { Variables: { access: Access } };
type Bookmark = [table: number, offset: number, skip: number];
const encoder = new TextEncoder();
// Only non-secret protocol state is portable. API credentials, invitation
// grants, local storage counters and host administration stay on the source.
const sections = [
  ["namespace", "SELECT id,name,epoch,head FROM namespaces WHERE id=?", 1],
  [
    "epoch_parts",
    "SELECT epoch,part,descriptor,body FROM epoch_parts r WHERE ns=? AND NOT EXISTS(SELECT 1 FROM epoch_stages s WHERE s.ns=r.ns AND s.epoch=r.epoch) ORDER BY epoch,part",
    1,
  ],
  [
    "publications",
    "SELECT epoch,revision,commit_id,body,receipt FROM publications WHERE ns=? ORDER BY revision",
    4,
  ],
  [
    "resources",
    "SELECT epoch,id,revision,commit_id,change FROM resources r WHERE ns=? AND NOT EXISTS(SELECT 1 FROM epoch_stages s WHERE s.ns=r.ns AND s.epoch=r.epoch) ORDER BY epoch,id",
    4,
  ],
  [
    "proposals",
    "SELECT epoch,id,body,digest,decision FROM proposals WHERE ns=? ORDER BY epoch,id",
    4,
  ],
  [
    "receipts",
    "SELECT epoch,actor,operation,request,fingerprint,result FROM receipts WHERE ns=? AND operation IN ('proposal','review','publish','genesis','recover','epoch','restore-genesis') ORDER BY epoch,actor,operation,request",
    4,
  ],
  [
    "genesis_repairs",
    "SELECT epoch,revision,actor,request,observed,body FROM genesis_repairs WHERE ns=? ORDER BY epoch,revision,actor,request",
    4,
  ],
  [
    "pins",
    "SELECT epoch,revision FROM pins WHERE ns=? ORDER BY epoch,revision",
    256,
  ],
  ["policies", "SELECT retention FROM policies WHERE ns=?", 1],
  ["retired", "SELECT epoch,id FROM retired WHERE ns=? ORDER BY epoch,id", 256],
  [
    "denials",
    "SELECT epoch,revision,position,digest FROM denials WHERE ns=? ORDER BY position",
    256,
  ],
  [
    "audit",
    `WITH selected AS (SELECT ? AS id) SELECT seq,actor,operation,target,recorded FROM imported_audit WHERE ns=(SELECT id FROM selected)
      UNION ALL SELECT seq+COALESCE((SELECT MAX(seq) FROM imported_audit WHERE ns=(SELECT id FROM selected)),0),actor,operation,target,recorded
      FROM audit WHERE ns=(SELECT id FROM selected) AND operation IN ('proposal','review','publish','genesis','recover','epoch','freeze','repair','restore-genesis') ORDER BY 1`,
    256,
  ],
] as const;

async function* chunks(db: Database, ns: string, start: Bookmark = [0, 0, 0]) {
  const block = new Uint8Array(maxBodyBytes);
  let [index, offset, skip] = start,
    used = 0,
    bookmark = start;
  for (; index < sections.length; index++, offset = 0) {
    const [section, sql, limit] = sections[index];
    for (;;) {
      const rows = await db.read(sql + " LIMIT ? OFFSET ?", ns, limit, offset);
      for (const record of rows) {
        const line = encoder.encode(canonicalize({ section, record }) + "\n");
        while (skip < line.length) {
          if (!used) bookmark = [index, offset, skip];
          const size = Math.min(block.length - used, line.length - skip);
          block.set(line.subarray(skip, skip + size), used);
          used += size;
          skip += size;
          if (used === block.length) {
            yield { bookmark, bytes: block.slice() };
            used = 0;
          }
        }
        offset++;
        skip = 0;
      }
      if (rows.length < limit) break;
    }
  }
  if (used) yield { bookmark, bytes: block.slice(0, used) };
}
export function archives<P extends string>(
  app: Hono<Env, {}, P>,
  db: Database,
) {
  app.post("/namespaces/:ns/exports", async (c) => {
    const { row, actor } = c.get("access");
    if (!fullAdmin(actor)) throw new Conflict("full Admin required", 403);
    const request = requestId(c);
    const { epoch } = await input<{ epoch: string }>(c, "ExportRequest");
    if (row.epoch !== epoch) throw new Conflict("different Epoch", 409);
    const key = [row.id, actor.tokenId, request];
    const [previous] = await db.read<{ generation: number; digest: string }>(
      "SELECT generation,digest FROM exports WHERE ns=? AND actor=? AND request=?",
      ...key,
    );
    if (previous && previous.generation !== row.generation)
      throw new Conflict("snapshot expired", 410);
    const bookmarks: Bookmark[] = [],
      hashes: string[] = [];
    for await (const { bookmark, bytes } of chunks(db, row.id)) {
      bookmarks.push(bookmark);
      hashes.push(await sha256(bytes));
    }
    const manifest = {
      namespaceId: row.id,
      epoch,
      complete: true,
      chunks: hashes,
    };
    const hash = await digest(manifest);
    if (previous && previous.digest !== hash)
      throw new Conflict("archive changed", 410);
    if (!previous)
      await db.batch([
        {
          sql: "INSERT INTO exports(ns,actor,request,generation,digest,bookmarks) SELECT ?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM namespaces WHERE id=? AND generation=?)",
          args: [
            ...key,
            row.generation,
            hash,
            JSON.stringify(bookmarks),
            row.id,
            row.generation,
          ],
        },
        assertChanged(),
      ]);
    await verifySnapshot(db, row, actor);
    return c.json({ ...manifest, digest: hash }, 201);
  });
  app.get("/namespaces/:ns/exports/:digest/chunks/:index", async (c) => {
    const { row, actor } = c.get("access");
    if (!fullAdmin(actor)) throw new Conflict("full Admin required", 403);
    const index = c.req.param("index")!;
    if (!/^(0|[1-9][0-9]{0,9})$/.test(index))
      throw new Conflict("bad index", 400);
    const [saved] = await db.read<{ generation: number; bookmarks: string }>(
      "SELECT generation,bookmarks FROM exports WHERE ns=? AND actor=? AND digest=? ORDER BY generation DESC LIMIT 1",
      row.id,
      actor.tokenId,
      c.req.param("digest")!,
    );
    if (!saved) throw new Conflict("unknown export", 404);
    if (saved.generation !== row.generation)
      throw new Conflict("snapshot expired", 410);
    const bookmark: Bookmark = JSON.parse(saved.bookmarks)[Number(index)];
    if (!bookmark) throw new Conflict("unknown chunk", 404);
    for await (const { bytes } of chunks(db, row.id, bookmark)) {
      await verifySnapshot(db, row, actor);
      return c.body(bytes, 200, { "Content-Type": "application/octet-stream" });
    }
    throw new Conflict("snapshot expired", 410);
  });
}

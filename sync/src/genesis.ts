// Genesis has no trusted parent. A repair can only replace damaged bytes
// whose original identity is still provable. Trust decisions stay local.
import type { Hono } from "hono";
import validators from "../dist/validate.js";
import { fullAdmin } from "./grants.ts";
import { input, requestId } from "./http.ts";
import { canonicalize, parseStrict } from "./jcs.ts";
import { digest, sha256 } from "./merkle.ts";
import { sameScope, type Publication } from "./protocol.ts";
import { Conflict, type Head, type Receipt } from "./publication.ts";
import type { Access } from "./storage/access.ts";
import { assertChanged, type Database } from "./storage/db.ts";
import { reserve } from "./storage/evidence.ts";
import { audit, guard, type NamespaceRow } from "./storage/namespaces.ts";
import { verifySnapshot } from "./storage/publish.ts";

type Env = { Variables: { access: Access } };
const path = "/namespaces/:ns/genesis";
const encoder = new TextEncoder();

function administrator(a: Access) {
  if (!fullAdmin(a.actor)) throw new Conflict("full Admin required", 403);
  return a;
}

async function observe(db: Database, row: NamespaceRow) {
  const head: Head = JSON.parse(row.head);
  if (!head.checkpoint) throw new Conflict("missing Genesis", 404);
  // Read both original receipts independently of the candidate body. Even
  // malformed stored JSON must remain recoverable and available for audit.
  const records = await db.read<{
    epoch: string;
    result: string;
    fingerprint: string;
    body: string;
    revision: number;
    commit_id: string;
  }>(
    `SELECT r.epoch,r.result,r.fingerprint,p.revision,p.commit_id,p.body
     FROM receipts r JOIN publications p ON r.ns=p.ns AND r.epoch=p.epoch AND r.result=p.receipt
    WHERE r.ns=? AND r.operation='genesis' LIMIT 2`,
    row.id,
  );
  if (records.length !== 1) throw new Conflict("unproven Genesis", 409);
  const record = records[0];
  const receipt = parseStrict(record.result) as Receipt;
  if (
    !validators.PublicationReceipt(receipt) ||
    receipt.namespaceId !== row.id ||
    receipt.epoch !== record.epoch ||
    receipt.revision !== record.revision ||
    receipt.revision > head.revision ||
    receipt.digest !== record.fingerprint ||
    receipt.commitId !== record.commit_id ||
    (receipt.revision === head.revision && receipt.digest !== head.digest)
  )
    throw new Conflict("inconsistent Genesis", 409);
  const bytes = encoder.encode(record.body);
  const observedDigest = await sha256(bytes);
  const view = { receipt, observedDigest };
  const tag =
    '"' + (await digest({ view, head, generation: row.generation })) + '"';
  return { view, tag, bytes: bytes.length, record };
}

export function genesisRecovery<P extends string>(
  app: Hono<Env, {}, P>,
  db: Database,
) {
  app.get(path, async (c) => {
    const { row, actor } = administrator(c.get("access"));
    const { view, tag } = await observe(db, row);
    await verifySnapshot(db, row, actor);
    c.header("ETag", tag);
    return c.json(view);
  });
  app.put(path, async (c) => {
    const { row, actor } = administrator(c.get("access"));
    const match = c.req.header("if-match");
    if (!match) throw new Conflict("missing validator", 428);
    const request = requestId(c);
    const key = [row.id, row.epoch, actor.tokenId, "restore-genesis", request];
    const publication = await input<Publication>(c, "Publication");
    if (publication.operation !== "genesis")
      throw new Conflict("expected Genesis", 400);
    const hash = await digest(publication);
    const [previous] = await db.read<{ fingerprint: string }>(
      "SELECT fingerprint FROM receipts WHERE ns=? AND epoch=? AND actor=? AND operation=? AND request=?",
      ...key,
    );
    if (previous) {
      if (previous.fingerprint !== hash)
        throw new Conflict("request reused", 409);
      await verifySnapshot(db, row, actor);
      return c.body(null, 204);
    }
    const {
      view: { receipt, observedDigest },
      tag,
      bytes,
      record,
    } = await observe(db, row);
    if (match !== tag) throw new Conflict("observed evidence changed", 412);
    if (
      hash !== receipt.digest ||
      !sameScope(receipt, publication.candidate) ||
      receipt.revision !== publication.candidate.revision ||
      receipt.commitId !== publication.commit.commitId
    )
      throw new Conflict("different Genesis", 409);
    if (hash === observedDigest)
      throw new Conflict("original already present", 409);
    const location = [row.id, receipt.epoch, receipt.revision];
    const emergency = row.used + bytes > row.quota;
    try {
      await db.batch([
        ...guard(row, actor, emergency ? 0 : bytes),
        ...(emergency ? await reserve(db, row, bytes) : []),
        {
          sql: `INSERT INTO genesis_repairs(ns,epoch,revision,actor,request,observed,body)
          SELECT ns,epoch,revision,?,?,?,body FROM publications
           WHERE ns=? AND epoch=? AND revision=? AND body=? AND commit_id=? AND receipt=?
             AND EXISTS(SELECT 1 FROM receipts WHERE ns=? AND epoch=? AND operation='genesis' AND fingerprint=? AND result=?)`,
          args: [
            actor.tokenId,
            request,
            observedDigest,
            ...location,
            record.body,
            receipt.commitId,
            record.result,
            row.id,
            receipt.epoch,
            hash,
            record.result,
          ],
        },
        assertChanged(),
        {
          sql: "UPDATE publications SET body=? WHERE ns=? AND epoch=? AND revision=?",
          args: [canonicalize(publication), ...location],
        },
        assertChanged(),
        {
          sql: "INSERT INTO receipts VALUES(?,?,?,?,?,?,?)",
          args: [...key, hash, "null"],
        },
        audit(row.id, actor.tokenId, "restore-genesis", receipt.commitId),
      ]);
    } catch (error) {
      if (error instanceof Error && error.message.includes("sync_precondition"))
        throw new Conflict("stale Genesis", 412);
      if (!(error instanceof Conflict) || error.status === 507)
        console.error(
          "pathchord-sync: Genesis repair not acknowledged",
          row.id,
        );
      throw error;
    }
    return c.body(null, 204);
  });
}

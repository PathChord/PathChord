import { commitment, type Manifest } from "./segments.ts";
// The previous storage tip is a conditional write fence. The recovery plan
// and any required signer authority are independently verified on each device.
import type { Hono } from "hono";
import validators from "../dist/validate.js";
import { fullAdmin } from "./grants.ts";
import { input, requestId, uuid } from "./http.ts";
import { canonicalize, parseStrict } from "./jcs.ts";
import { checkpointStatement, digest, tree } from "./merkle.ts";
import {
  maxBodyBytes,
  sameScope,
  type Commit,
  type Checkpoint,
  type Version,
  type Change,
} from "./protocol.ts";
import { Conflict, type Head } from "./publication.ts";
import type { Access } from "./storage/access.ts";
import { assertChanged, type Database } from "./storage/db.ts";
import { directoryHead, reserve } from "./storage/evidence.ts";
import { guard, audit } from "./storage/namespaces.ts";
import { publicationTag, verifySnapshot } from "./storage/publish.ts";

type Transition = {
  incomplete: true;
  previousEpoch: string;
  previousRevision: number;
  previousDigest: string;
  previousCheckpoint: string | null;
  covered: { revision: number; digest: string }[];
  decisionDigest: string;
  revision: number;
};
export type EpochPublication = {
  operation: "epoch";
  candidate: Version;
  commit: Commit & { transition: Transition; manifest?: Manifest };
  checkpoint: Checkpoint | null;
};
const invalid = () => new Conflict("invalid recovery basis", 409);

export async function epochStatement({
  namespaceId,
  epoch,
  commitId,
  transition,
  changes,
  manifest,
}: EpochPublication["commit"]) {
  const root = manifest
    ? await commitment(manifest, transition)
    : changes.length
      ? (await tree(changes)).root
      : await digest({ transition });
  return {
    version: 1,
    hash: "sha256",
    namespaceId,
    epoch,
    commitId,
    count: manifest?.count ?? changes.length,
    ...(manifest ? { manifest } : {}),
    root,
    transition,
  };
}

// A carry-forward is intentionally lossless. Reconciliation edits are separate
// conditional publications. Never turn missing members into implicit deletes.
export async function planEpoch(
  head: Head,
  body: EpochPublication,
  prior: Map<string, { commitId: string; change: Change }>,
  directory: { position: number; digest: string },
) {
  const { candidate: v, commit, checkpoint } = body;
  const t = commit.transition;
  if (
    head.frozen ||
    !head.revision ||
    head.namespaceId !== v.namespaceId ||
    !sameScope(v, commit) ||
    v.epoch === head.epoch ||
    t.previousEpoch !== head.epoch ||
    t.previousRevision !== head.revision ||
    t.previousDigest !== head.digest ||
    t.previousCheckpoint !== head.checkpoint ||
    t.revision !== v.revision ||
    !t.covered.some(
      (h) =>
        h.revision === head.revision &&
        h.digest === (head.checkpoint ?? head.digest),
    ) ||
    new Set(t.covered.map((h) => canonicalize(h))).size !== t.covered.length ||
    Math.max(...t.covered.map((h) => h.revision)) + 1 !== v.revision ||
    Boolean(checkpoint) !== Boolean(head.checkpoint) ||
    prior.size !== commit.changes.length
  )
    throw invalid();
  validateCarry(commit.commitId, commit.changes, prior);
  const statement = await epochStatement(commit);
  if (checkpoint) {
    if (
      checkpoint.genesis ||
      !sameScope(checkpoint, v) ||
      checkpoint.revision !== v.revision ||
      checkpoint.commitId !== commit.commitId ||
      checkpoint.parentDigest !== head.checkpoint ||
      checkpoint.root !== statement.root ||
      checkpoint.revocationVersion !== directory.position ||
      checkpoint.revocationDigest !== directory.digest ||
      !commit.signatures.length ||
      !checkpoint.signatures.length
    )
      throw invalid();
  } else if (commit.signatures.length) throw invalid();
  const hash = await digest(body);
  return {
    head: {
      ...v,
      digest: hash,
      checkpoint: checkpoint
        ? await digest(checkpointStatement(checkpoint))
        : null,
      frozen: false,
    },
    receipt: { ...v, commitId: commit.commitId, digest: hash },
  };
}

type Env = { Variables: { access: Access } };
export function epochs<P extends string>(app: Hono<Env, {}, P>, db: Database) {
  const base = "/namespaces/:ns/epochs";
  app.get(base + "/:epoch", async (c) => {
    const { row, actor } = c.get("access");
    const epoch = c.req.param("epoch")!;
    if (!uuid.test(epoch)) throw invalid();
    const [stored] = await db.read<{ body: string; receipt: string }>(
      "SELECT body,receipt FROM publications WHERE ns=? AND epoch=? ORDER BY revision LIMIT 1",
      row.id,
      epoch,
    );
    if (!stored) throw new Conflict("missing transition", 404);
    const body = parseStrict(stored.body) as EpochPublication;
    if (
      !validators.EpochPublication(body) ||
      body.candidate.epoch !== epoch ||
      body.candidate.namespaceId !== row.id ||
      JSON.parse(stored.receipt).digest !== (await digest(body))
    )
      throw new Conflict("missing transition", 404);
    const statement = await epochStatement(body.commit);
    await verifySnapshot(db, row, actor);
    return c.json({
      candidate: body.candidate,
      statement,
      signatures: body.commit.signatures,
      checkpoint: body.checkpoint,
    });
  });
  app.post(base, async (c) => {
    const { row, actor } = c.get("access");
    if (!fullAdmin(actor)) throw new Conflict("full Admin required", 403);
    const match = c.req.header("if-match");
    if (!match) throw new Conflict("condition required", 428);
    const request = requestId(c);
    const body = await input<EpochPublication>(c, "EpochPublication");
    const { candidate: v, commit } = body;
    if (
      "manifest" in commit ||
      (
        await db.read(
          "SELECT 1 FROM epoch_stages WHERE ns=? AND epoch=?",
          row.id,
          v.epoch,
        )
      ).length
    )
      throw invalid();
    const key = [row.id, v.epoch, actor.tokenId, "epoch", request];
    const [prior] = await db.read<{ result: string; fingerprint: string }>(
      "SELECT result,fingerprint FROM receipts WHERE ns=? AND epoch=? AND actor=? AND operation=? AND request=?",
      ...key,
    );
    if (prior) {
      if (prior.fingerprint !== (await digest(body))) throw invalid();
      await verifySnapshot(db, row, actor);
      return c.json(JSON.parse(prior.result), 201);
    }
    if (match !== (await publicationTag(row)))
      throw new Conflict("stale recovery", 412);
    const head: Head = JSON.parse(row.head);
    if (
      (
        await db.read(
          "SELECT 1 FROM publications WHERE ns=? AND (epoch=? OR commit_id=?) LIMIT 1",
          row.id,
          v.epoch,
          commit.commitId,
        )
      ).length
    )
      throw invalid();
    await checkGenesis(db, row.id, head);
    const [size] = await db.read<{ total: number }>(
      "SELECT COALESCE(SUM(length(CAST(change AS BLOB))),0) total FROM resources WHERE ns=? AND epoch=?",
      row.id,
      row.epoch,
    );
    if (size.total > maxBodyBytes)
      throw new Conflict("recovery batch too large", 413);
    const rows = await db.read<{
      id: string;
      commit_id: string;
      change: string;
    }>(
      "SELECT id,commit_id,change FROM resources WHERE ns=? AND epoch=? LIMIT 1025",
      row.id,
      row.epoch,
    );
    if (rows.length > 1024) throw new Conflict("recovery batch too large", 413);
    const current = new Map(
      rows.map((r) => [
        r.id,
        { commitId: r.commit_id, change: JSON.parse(r.change) },
      ]),
    );
    const result = await planEpoch(
      head,
      body,
      current,
      await directoryHead(db, row.id),
    ).catch(() => {
      throw invalid();
    });
    const wire = canonicalize(body),
      receipt = canonicalize(result.receipt);
    const bytes = new TextEncoder().encode(wire).length;
    if (bytes > maxBodyBytes)
      throw new Conflict("recovery batch too large", 413);
    const emergency = row.used + bytes > row.quota;
    await db.batch([
      ...guard(row, actor, emergency ? 0 : bytes),
      ...(emergency ? await reserve(db, row, bytes) : []),
      {
        sql: "UPDATE namespaces SET epoch=?,head=? WHERE id=? AND epoch=? AND head=?",
        args: [v.epoch, canonicalize(result.head), row.id, row.epoch, row.head],
      },
      assertChanged(),
      {
        sql: "INSERT INTO publications VALUES(?,?,?,?,?,?)",
        args: [row.id, v.epoch, v.revision, commit.commitId, wire, receipt],
      },
      {
        sql: `INSERT INTO resources(ns,epoch,id,revision,commit_id,change)
      SELECT p.ns,p.epoch,json_extract(item.value,'$.resourceId'),p.revision,p.commit_id,item.value FROM publications p JOIN json_each(p.body,'$.commit.changes') item WHERE ns=? AND epoch=? AND revision=?`,
        args: [row.id, v.epoch, v.revision],
      },
      {
        sql: "INSERT INTO receipts VALUES(?,?,?,?,?,?,?)",
        args: [...key, result.receipt.digest, receipt],
      },
      audit(row.id, actor.tokenId, "epoch", commit.commitId),
    ]);
    return c.json(result.receipt, 201);
  });
}

export function validateCarry(
  commitId: string,
  changes: Change[],
  prior: Map<string, { commitId: string; change: Change }>,
) {
  const seen = new Set<string>();
  for (const c of changes) {
    const old = prior.get(c.resourceId);
    if (
      !old ||
      seen.has(c.resourceId) ||
      c.nonce === old.change.nonce ||
      old.commitId === commitId ||
      canonicalize(c.base) !== canonicalize({ commitId: old.commitId }) ||
      c.operation !==
        (old.change.operation === "delete" ? "delete" : "update") ||
      canonicalize({
        ...c,
        base: old.change.base,
        operation: old.change.operation,
        nonce: old.change.nonce,
      }) !== canonicalize(old.change)
    )
      throw invalid();
    seen.add(c.resourceId);
  }
}

export async function checkGenesis(db: Database, ns: string, head: Head) {
  if (head.checkpoint) {
    const genesis = await db.read<{ body: string; fingerprint: string }>(
      `SELECT p.body,r.fingerprint
         FROM receipts r JOIN publications p ON p.ns=r.ns AND p.epoch=r.epoch AND p.receipt=r.result
         WHERE r.ns=? AND r.operation='genesis' LIMIT 2`,
      ns,
    );
    if (genesis.length !== 1) throw invalid();
    const original = parseStrict(genesis[0].body) as { operation: string };
    if (
      !validators.Publication(original) ||
      original.operation !== "genesis" ||
      (await digest(original)) !== genesis[0].fingerprint
    )
      throw invalid();
  }
}

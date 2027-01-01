// Install after Namespace authentication. Reviews change only pending state.
// Formal publication always has its own conditional transaction and receipt.
import type { Context, Hono } from "hono";
import validators from "../dist/validate.js";
import { active, fullAdmin, matches, type Selector } from "./grants.ts";
import { input, requestId, uuid } from "./http.ts";
import { canonicalize, parseStrict } from "./jcs.ts";
import { digest, tree } from "./merkle.ts";
import {
  maxChangePageBytes,
  maxBodyBytes,
  type Commit,
  type Publication,
} from "./protocol.ts";
import { Conflict } from "./publication.ts";
import { propose, review, type Review } from "./review.ts";
import { groupView } from "./selection.ts";
import type { Access } from "./storage/access.ts";
import { assertChanged, type Database, type Statement } from "./storage/db.ts";
import { audit, guard } from "./storage/namespaces.ts";
import {
  requireEvidenceAccess,
  verifySnapshot,
  visibleChanges,
} from "./storage/publish.ts";

type Env = { Variables: { access: Access } };
type Stored = { body: string; decision: string | null };
type Decision = Awaited<ReturnType<typeof review>>;
type Result = Awaited<ReturnType<typeof propose>> | Decision;
const unavailable = () => new Conflict("not found", 404);

function access(c: Context<Env>, write = false) {
  const a = c.get("access");
  if (c.req.param("ns") !== a.row.id) throw unavailable();
  if (!active(a.actor, Date.now())) throw new Conflict("expired Token", 401);
  if (write && a.actor.grant.permission === "read")
    throw new Conflict("write required", 403);
  return a;
}

async function authorizeCommit(
  db: Database,
  a: Access,
  commit: Commit,
  published = false,
) {
  const { row, actor } = a;
  if (
    commit.namespaceId !== row.id ||
    commit.epoch !== row.epoch ||
    (commit.genesis && !fullAdmin(actor))
  )
    throw unavailable();
  try {
    requireEvidenceAccess(actor, commit);
  } catch {
    throw unavailable();
  }
  const visible = await visibleChanges(
    db,
    row,
    actor,
    commit.changes,
    published,
  );
  if (visible.size !== commit.changes.length) throw unavailable();
}

async function receipt(c: Context<Env>, db: Database) {
  const a = access(c);
  const { row, actor } = a;
  const { epoch = "", requestId: id = "", operation = "" } = c.req.query();
  const commitId = c.req.param("commitId")!;
  if (
    !uuid.test(commitId) ||
    !uuid.test(epoch) ||
    !uuid.test(id) ||
    !["proposal", "review", "publish", "genesis", "recover", "epoch"].includes(
      operation,
    )
  )
    throw new Conflict("invalid receipt lookup", 400);
  const [record] = await db.read<{ result: string }>(
    "SELECT result FROM receipts WHERE ns=? AND epoch=? AND actor=? AND operation=? AND request=?",
    row.id,
    epoch,
    actor.tokenId,
    operation,
    id,
  );
  if (!record) throw unavailable();
  const result = JSON.parse(record.result);
  if (
    result.commitId !== commitId ||
    result.namespaceId !== row.id ||
    result.epoch !== epoch
  )
    throw unavailable();
  const draft = operation === "proposal" || operation === "review";
  const [item] = await db.read<{ body: string }>(
    draft
      ? "SELECT body FROM proposals WHERE ns=? AND epoch=? AND id=?"
      : "SELECT body FROM publications WHERE ns=? AND epoch=? AND commit_id=?",
    row.id,
    epoch,
    commitId,
  );
  if (!item) throw unavailable();
  const commit: Commit = draft
    ? JSON.parse(item.body)
    : (JSON.parse(item.body) as Publication).commit;
  await authorizeCommit(db, { actor, row: { ...row, epoch } }, commit, !draft);
  await verifySnapshot(db, row, actor);
  // Receipt reconciliation exposes only the delivery identity and digest.
  return c.json({
    namespaceId: row.id,
    epoch,
    commitId,
    digest: result.digest,
    ...(draft ? {} : { revision: result.revision }),
  });
}

async function submit(
  c: Context<Env>,
  db: Database,
  operation: "proposal" | "review",
) {
  const a = access(c, true);
  const { row, actor } = a;
  const request = requestId(c);
  const candidate =
    operation === "proposal" ? await input<Commit>(c, "Proposal") : undefined;
  const decision =
    operation === "review" ? await input<Review>(c, "Review") : undefined;
  const id = candidate?.commitId ?? c.req.param("commitId")!;
  if (!uuid.test(id)) throw unavailable();
  if (candidate?.genesis)
    throw new Conflict("Genesis cannot be a proposal", 400);
  if (
    (candidate &&
      (candidate.namespaceId !== row.id || candidate.epoch !== row.epoch)) ||
    (decision && decision.epoch !== row.epoch)
  )
    throw new Conflict("wrong scope");
  const [stored] = await db.read<Stored>(
    "SELECT body,decision FROM proposals WHERE ns=? AND epoch=? AND id=?",
    row.id,
    row.epoch,
    id,
  );
  const original: Commit | undefined = stored && JSON.parse(stored.body);
  if (original) await authorizeCommit(db, a, original);
  const commit = candidate ?? original;
  if (!commit) throw unavailable();
  if (candidate) {
    if (
      new Set(commit.changes.map((ch) => ch.resourceId)).size !==
        commit.changes.length ||
      commit.changes.some(
        (ch) => ch.base && "commitId" in ch.base && ch.base.commitId === id,
      )
    )
      throw new Conflict("invalid ancestry", 409);
    await authorizeCommit(db, a, commit);
  }

  const key = [row.id, row.epoch, actor.tokenId, operation, request];
  const fingerprint = await digest(candidate ?? { commitId: id, decision });
  const [previous] = await db.read<{ fingerprint: string; result: string }>(
    "SELECT fingerprint,result FROM receipts WHERE ns=? AND epoch=? AND actor=? AND operation=? AND request=?",
    ...key,
  );
  if (previous) {
    await verifySnapshot(db, row, actor);
    if (previous.fingerprint !== fingerprint)
      throw new Conflict("request ID reused", 409);
    if (!stored) throw unavailable();
    return c.json(JSON.parse(previous.result) as Result, 201);
  }
  const [published] = await db.read(
    "SELECT 1 FROM publications WHERE ns=? AND epoch=? AND commit_id=? UNION ALL SELECT 1 FROM retired WHERE ns=? AND epoch=? AND id=?",
    row.id,
    row.epoch,
    id,
    row.id,
    row.epoch,
    id,
  );
  if (published || (stored && (candidate || stored.decision)))
    throw new Conflict("already submitted", 409);
  const scope = { namespaceId: row.id, epoch: row.epoch };
  let result: Result;
  try {
    result = decision
      ? await review(scope, commit, decision)
      : await propose(scope, commit);
  } catch (error) {
    if (error instanceof Conflict) throw error;
    throw new Conflict("invalid proposal", 400);
  }
  if (commit.signatures.length + (decision?.signatures?.length ?? 0) > 32)
    throw new Conflict("too many signatures", 400);
  const encoded = canonicalize(result);
  const storedBody = decision ? encoded : canonicalize(commit);
  const bytes = new TextEncoder().encode(storedBody).byteLength;
  if (bytes > maxBodyBytes) throw new Conflict("proposal too large", 413);
  const write: Statement = decision
    ? {
        sql: "UPDATE proposals SET decision=? WHERE ns=? AND epoch=? AND id=? AND digest=? AND decision IS NULL",
        args: [storedBody, row.id, row.epoch, id, result.digest],
      }
    : {
        sql: "INSERT INTO proposals(ns,epoch,id,body,digest) VALUES(?,?,?,?,?)",
        args: [row.id, row.epoch, id, storedBody, result.digest],
      };
  await db.batch([
    ...guard(row, actor, bytes),
    write,
    assertChanged(),
    {
      sql: "INSERT INTO receipts(ns,epoch,actor,operation,request,fingerprint,result) VALUES(?,?,?,?,?,?,?)",
      args: [...key, fingerprint, encoded],
    },
    audit(row.id, actor.tokenId, operation, id),
  ]);
  return c.json(result, 201);
}

function filterFromQuery(raw: string | undefined): Selector | undefined {
  if (raw === undefined) return;
  if (raw.length > 16384) throw new Conflict("invalid selector", 400);
  try {
    const parsed = parseStrict(raw);
    if (validators.Selector(parsed)) return parsed as Selector;
  } catch {
    /* mapped to a redacted error */
  }
  throw new Conflict("invalid selector", 400);
}

async function list(c: Context<Env>, db: Database) {
  const { row, actor } = access(c);
  const rawLimit = c.req.query("limit") ?? "50";
  if (!/^(?:[1-9]\d?|100)$/.test(rawLimit))
    throw new Conflict("bad limit", 400);
  const limit = Number(rawLimit);
  const filter = filterFromQuery(c.req.query("filter"));
  const cursor = c.req.query("cursor");
  // Only the last *visible* ID and offset occur in the cursor. Scope every
  // page to the same view; a cursor is not a substitute for authorization.
  const tag = await digest({
    operation: "proposal",
    ns: row.id,
    epoch: row.epoch,
    generation: row.generation,
    actor: actor.tokenId,
    grant: actor.grant,
    filter: filter ?? null,
  });
  const marker = async (commitId: string, index: number) =>
    (await digest({ tag, commitId, index })) + "." + commitId + "." + index;
  let from = "",
    skip = 0;
  if (cursor !== undefined) {
    const parts = cursor.split(".");
    if (
      parts.length !== 3 ||
      !uuid.test(parts[1]) ||
      !/^[1-9]\d{0,3}$/.test(parts[2]) ||
      cursor !== (await marker(parts[1], Number(parts[2])))
    )
      throw new Conflict("cursor expired", 410);
    from = parts[1];
    skip = Number(parts[2]);
  }
  const items = [];
  let nextCursor: string | null = null,
    lastCommit = "",
    lastOffset = 0,
    size = 0;
  // Stream proposals in primary-key order. One full body at a time bounds
  // memory even when each pending draft is near the host transfer limit.
  scan: while (true) {
    const [record] = await db.read<Stored & { id: string }>(
      `SELECT p.body,p.decision,p.id FROM proposals p
       WHERE p.ns=? AND p.epoch=? AND p.id ${skip ? ">=" : ">"} ?
       AND NOT EXISTS(SELECT 1 FROM publications s WHERE s.ns=p.ns AND s.epoch=p.epoch AND s.commit_id=p.id)
       ORDER BY p.id LIMIT 1`,
      row.id,
      row.epoch,
      from,
    );
    if (!record) break;
    const offset = skip;
    skip = 0;
    from = record.id;
    const decision: Decision | null =
      record.decision && JSON.parse(record.decision);
    if (decision?.decision === "reject") continue;
    const commit: Commit = JSON.parse(record.body);
    const allowed = await visibleChanges(db, row, actor, commit.changes);
    const groups = groupView(
      commit.changes,
      (ch) => allowed.has(ch.resourceId),
      (ch) => matches(filter, ch),
    );
    if (!groups.length) continue;
    const signatures = [...commit.signatures, ...(decision?.signatures ?? [])];
    const proofs = await tree(commit.changes);
    let i = 0;
    for (const group of groups) {
      for (const change of group.changes) {
        if (i++ < offset) continue;
        const item = {
          commitId: from,
          change,
          groupEnd: change === group.changes.at(-1),
          truncated: group.truncated,
          signatures,
          root: proofs.root,
          proof: proofs.proof(commit.changes.indexOf(change)),
        };
        size += new TextEncoder().encode(canonicalize(item)).byteLength + 1;
        if (items.length === limit || size > maxChangePageBytes - 512) {
          if (!items.length)
            throw new Conflict("visible change too large", 413);
          nextCursor = await marker(lastCommit, lastOffset);
          break scan;
        }
        items.push(item);
        lastCommit = from;
        lastOffset = i;
      }
    }
  }
  await verifySnapshot(db, row, actor);
  return c.json({ namespaceId: row.id, epoch: row.epoch, items, nextCursor });
}

export function proposals(app: Hono<Env>, db: Database) {
  app.post("/namespaces/:ns/commits", (c) => submit(c, db, "proposal"));
  app.get("/namespaces/:ns/commits", (c) => list(c, db));
  app.post("/namespaces/:ns/commits/:commitId/reviews", (c) =>
    submit(c, db, "review"),
  );
  app.get("/namespaces/:ns/receipts/:commitId", (c) => receipt(c, db));
}

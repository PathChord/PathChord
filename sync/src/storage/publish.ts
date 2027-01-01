// Both hosts use the same transaction. The caller validates the wire schema
// and authenticates the effective actor at the supplied Namespace generation.
import { active, fullAdmin, matches, type TokenInfo } from "../grants.ts";
import { canonicalize } from "../jcs.ts";
import { digest } from "../merkle.ts";
import {
  maxBodyBytes,
  sameScope,
  type Change,
  type Commit,
  type Publication,
} from "../protocol.ts";
import {
  Conflict,
  planPublication,
  type Head,
  type ResourceHead,
  type Receipt,
} from "../publication.ts";
import { propose } from "../review.ts";
import { assertChanged, type Database } from "./db.ts";
import { evidenceWrites, reserve } from "./evidence.ts";
import { audit, guard, type NamespaceRow } from "./namespaces.ts";

export async function publicationTag(row: NamespaceRow): Promise<string> {
  return '"' + (await digest(JSON.parse(row.head))) + '"';
}

function requireScope(actor: TokenInfo, change: Change) {
  if (!matches(actor.grant.scope, change))
    throw new Conflict("resource scope denied", 403);
}

// Resource names are lowercase DNS labels. Use the same 32 fingerprint
// bytes in lowercase, unpadded RFC 4648 base32 for name-based grants.
export function revocationName(fingerprint: string) {
  if (!/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(fingerprint))
    throw new Conflict("noncanonical fingerprint", 400);
  const raw = atob(fingerprint.replaceAll("-", "+").replaceAll("_", "/") + "=");
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let name = "",
    bits = 0,
    remaining = 0;
  for (const ch of raw) {
    bits = (bits << 8) | ch.charCodeAt(0);
    remaining += 8;
    while (remaining >= 5) {
      remaining -= 5;
      name += alphabet[(bits >>> remaining) & 31];
    }
  }
  return name + alphabet[(bits << (5 - remaining)) & 31];
}

export function requireEvidenceAccess(actor: TokenInfo, commit: Commit) {
  if (
    (commit.genesis ||
      commit.repair ||
      commit.authority ||
      "transition" in commit) &&
    !fullAdmin(actor)
  )
    throw new Conflict("full Admin required", 403);
  if (
    commit.revocation &&
    !matches(actor.grant.scope, {
      kind: "PermanentRevocation",
      metadata: {
        namespace: "default",
        name: revocationName(commit.revocation.fingerprint),
      },
    })
  )
    throw new Conflict("revocation scope denied", 403);
}

async function resourceHeads(
  db: Database,
  row: NamespaceRow,
  actor: TokenInfo,
  changes: Change[],
) {
  const heads = new Map<string, ResourceHead>();
  if (!changes.length) return heads;
  for (const change of changes) requireScope(actor, change);
  const records = await db.read<{
    id: string;
    revision: number;
    commit_id: string;
    change: string;
  }>(
    `SELECT id,revision,commit_id,change FROM resources
       WHERE ns=? AND epoch=? AND id IN (SELECT value FROM json_each(?))`,
    row.id,
    row.epoch,
    JSON.stringify(changes.map((c) => c.resourceId)),
  );
  for (const entry of records) {
    const current: Change = JSON.parse(entry.change);
    requireScope(actor, current);
    heads.set(entry.id, {
      revision: entry.revision,
      commitId: entry.commit_id,
      deleted: current.operation === "delete",
    });
  }
  return heads;
}

// The current resource may differ from both the original predecessor and
// the proposed value. Limit disclosure to entries authorized in each view.
// A historical base needs positive evidence. A draft-only parent is never a
// formal predecessor, even when the parent is itself visible.
export async function visibleChanges(
  db: Database,
  row: NamespaceRow,
  actor: TokenInfo,
  changes: Change[],
  published = false,
): Promise<Set<string>> {
  const visible = new Set(
    changes
      .filter((c) => matches(actor.grant.scope, c))
      .map((c) => c.resourceId),
  );
  if (
    !visible.size ||
    (!actor.grant.scope && (published || changes.every((c) => c.base === null)))
  )
    return visible;
  const inputs = changes
    .filter((c) => visible.has(c.resourceId))
    .map((c) => ({ id: c.resourceId, ...c.base }));
  const records = await db.read<{
    id: string;
    current_change: string | null;
    prior_change: string | null;
  }>(
    `WITH requested AS (
        SELECT json_extract(value,'$.id') id, json_extract(value,'$.revision') rev,
          json_extract(value,'$.commitId') cid FROM json_each(?)
      )
      SELECT r.id, current.change current_change,
        (SELECT value FROM json_each(COALESCE(json_extract(p.body,'$.commit.changes'),json_extract(d.body,'$.changes')))
           WHERE json_extract(value,'$.resourceId')=r.id LIMIT 1) prior_change
      FROM requested r
      LEFT JOIN resources current ON current.ns=? AND current.epoch=? AND current.id=r.id
      LEFT JOIN publications p ON p.ns=? AND p.epoch=? AND (p.revision=r.rev OR p.commit_id=r.cid)
      LEFT JOIN proposals d ON d.ns=? AND d.epoch=? AND d.id=r.cid AND ?=0`,
    JSON.stringify(inputs),
    row.id,
    row.epoch,
    row.id,
    row.epoch,
    row.id,
    row.epoch,
    Number(published),
  );
  const needsBase = new Set(
    changes.filter((c) => c.base !== null).map((c) => c.resourceId),
  );
  for (const { id, current_change, prior_change } of records) {
    if (
      (current_change
        ? !matches(actor.grant.scope, JSON.parse(current_change))
        : published) ||
      (needsBase.has(id) &&
        (!prior_change ||
          !matches(actor.grant.scope, JSON.parse(prior_change))))
    )
      visible.delete(id);
  }
  return visible;
}

// Read-only responses have no mutation guard. Recheck the authenticated
// generation and expiry after assembling results from multiple queries.
export async function verifySnapshot(
  db: Database,
  row: NamespaceRow,
  actor: TokenInfo,
) {
  const [current] = await db.read(
    "SELECT 1 FROM namespaces WHERE id=? AND epoch=? AND generation=?",
    row.id,
    row.epoch,
    row.generation,
  );
  if (!current || !active(actor, Date.now()))
    throw new Conflict("authorization snapshot changed");
}

export async function publish(
  db: Database,
  row: NamespaceRow,
  actor: TokenInfo,
  body: Publication,
  requestId: string,
  ifMatch: string,
): Promise<Receipt> {
  const head: Head = JSON.parse(row.head);
  const { commit, operation } = body;
  if (
    !active(actor, Date.now()) ||
    !["admin", "write"].includes(actor.grant.permission)
  )
    throw new Conflict("write access required", 403);
  requireEvidenceAccess(actor, commit);
  if (
    !sameScope(head, body.candidate) ||
    !sameScope(head, commit) ||
    row.id !== head.namespaceId ||
    row.epoch !== head.epoch
  )
    throw new Conflict("destination changed");
  const wire = canonicalize(body);
  const bytes = new TextEncoder().encode(wire).byteLength;
  if (bytes > maxBodyBytes) throw new Conflict("publication too large", 413);

  const resources = await resourceHeads(db, row, actor, commit.changes);
  const request = [row.id, row.epoch, actor.tokenId, operation, requestId];
  const [previous] = await db.read<{ fingerprint: string; result: string }>(
    "SELECT fingerprint,result FROM receipts WHERE ns=? AND epoch=? AND actor=? AND operation=? AND request=?",
    ...request,
  );
  if (previous) {
    if (previous.fingerprint !== (await digest(body)))
      throw new Conflict("request ID reused", 409);
    if (resources.size !== commit.changes.length)
      throw new Conflict("missing scope evidence", 403);
    const visible = await visibleChanges(db, row, actor, commit.changes, true);
    if (visible.size !== commit.changes.length)
      throw new Conflict("missing scope evidence", 403);
    await verifySnapshot(db, row, actor);
    return JSON.parse(previous.result) as Receipt;
  }

  if (!ifMatch) throw new Conflict("If-Match required", 428);
  if (ifMatch !== (await publicationTag(row)))
    throw new Conflict("head changed");
  const [existing] = await db.read(
    "SELECT 1 FROM publications WHERE ns=? AND epoch=? AND commit_id=? UNION ALL SELECT 1 FROM retired WHERE ns=? AND epoch=? AND id=?",
    row.id,
    row.epoch,
    commit.commitId,
    row.id,
    row.epoch,
    commit.commitId,
  );
  if (existing) throw new Conflict("publication ID reused", 409);
  const [proposal] = await db.read<{
    body: string;
    digest: string;
    decision: string | null;
  }>(
    "SELECT body,digest,decision FROM proposals WHERE ns=? AND epoch=? AND id=?",
    row.id,
    row.epoch,
    commit.commitId,
  );
  if (proposal) {
    const original: Commit = JSON.parse(proposal.body);
    for (const change of original.changes) requireScope(actor, change);
    const decision = proposal.decision;
    if (
      decision &&
      (decision === "reject" ||
        (decision !== "approve" && JSON.parse(decision).decision === "reject"))
    )
      throw new Conflict("proposal rejected", 409);
  }
  const result = await planPublication(
    { head, resources },
    body,
    fullAdmin(actor),
  ).catch((error: unknown) => {
    // A malformed leaf is invalid input, not a transient host outage.
    if (
      error instanceof Error &&
      [
        "invalid change commitment",
        "invalid batch size",
        "Genesis cannot contain edits",
      ].includes(error.message)
    )
      throw new Conflict("invalid publication", 400);
    throw error;
  });
  if (proposal && (await propose(head, commit)).digest !== proposal.digest)
    throw new Conflict("proposal changed", 409);
  if (result.replay) throw new Error("unexpected replay without a receipt");
  const receipt = canonicalize(result.receipt);
  const revision = result.receipt.revision;
  const emergency = !!(
    commit.revocation ||
    commit.repair ||
    commit.authority?.type === "recoverOwner"
  );
  const useReserve = emergency && row.used + bytes > row.quota;
  try {
    const writes = await evidenceWrites(db, body);
    await db.batch([
      ...guard(row, actor, useReserve ? 0 : bytes),
      ...(useReserve ? await reserve(db, row, bytes) : []),
      {
        sql: "UPDATE namespaces SET head=? WHERE id=? AND epoch=? AND head=?",
        args: [canonicalize(result.head), row.id, row.epoch, row.head],
      },
      assertChanged(),
      {
        sql: "INSERT INTO publications(ns,epoch,revision,commit_id,body,receipt) VALUES(?,?,?,?,?,?)",
        args: [row.id, row.epoch, revision, commit.commitId, wire, receipt],
      },
      ...writes,
      // Select from the just-stored canonical body to avoid one statement
      // per resource and avoid exceeding host parameter limits.
      {
        sql: `INSERT INTO resources(ns,epoch,id,revision,commit_id,change)
        SELECT p.ns,p.epoch,json_extract(item.value,'$.resourceId'),p.revision,p.commit_id,item.value
          FROM publications AS p JOIN json_each(p.body,'$.commit.changes') AS item
          WHERE p.ns=? AND p.epoch=? AND p.revision=?
          ON CONFLICT(ns,epoch,id) DO UPDATE SET revision=excluded.revision,
            commit_id=excluded.commit_id,change=excluded.change`,
        args: [row.id, row.epoch, revision],
      },
      {
        sql: "INSERT INTO receipts(ns,epoch,actor,operation,request,fingerprint,result) VALUES(?,?,?,?,?,?,?)",
        args: [...request, result.receipt.digest, receipt],
      },
      audit(row.id, actor.tokenId, operation, commit.commitId),
    ]);
  } catch (error) {
    if (error instanceof Error && error.message.includes("sync_precondition"))
      throw new Conflict("publication precondition failed");
    if (emergency && (!(error instanceof Conflict) || error.status === 507)) {
      // A storage fault may itself prevent durable audit writes. Emit a
      // redacted operator alert independently of the failed transaction.
      console.error(
        "pathchord-sync: emergency publication not acknowledged",
        row.id,
        operation,
      );
    }
    throw error;
  }
  return result.receipt;
}

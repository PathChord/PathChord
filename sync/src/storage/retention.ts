import { canonicalize } from "../jcs.ts";
import type { Commit, Publication } from "../protocol.ts";
import { assertChanged, type Database, type Statement } from "./db.ts";
import type { NamespaceRow } from "./namespaces.ts";

export type Policy = {
  keepLatest: number;
  keepDays: number;
  rejectedDays: number;
};
const defaults: Policy = { keepLatest: 20, keepDays: 30, rejectedDays: 7 };

// The empty scope holds the instance defaults. A Namespace generation protects
// overrides and pins, but not a concurrent change to those instance defaults.
export async function policy(db: Database, ns: string) {
  const [entry] = await db.read<{ ns: string; retention: string }>(
    "SELECT ns,retention FROM policies WHERE ns IN ('',?) ORDER BY ns DESC LIMIT 1",
    ns,
  );
  return {
    value: entry ? (JSON.parse(entry.retention) as Policy) : defaults,
    inherited: !!ns && entry?.ns !== ns,
    guard: {
      sql: "INSERT INTO sync_guard SELECT 0 WHERE COALESCE((SELECT retention FROM policies WHERE ns IN ('',?) ORDER BY ns DESC LIMIT 1),'')<>?",
      args: [ns, entry?.retention ?? ""],
    } satisfies Statement,
  };
}

const cutoff = (days: number) => Math.max(0, Date.now() - days * 86400000);
const batchSize = 4;

// Keep a whole Commit if any member needs its body. Traverse both Revision
// and Commit-ID edges for pins and outstanding proposals. The recursive set
// carries only numbers, never bodies. Checkpoints and tombstones are evidence,
// not age-based history. Missing publication timestamps fail closed.
const eligible = `
WITH RECURSIVE
scope(ns,epoch) AS (VALUES(?,?)),
history AS (
 SELECT revision,commit_id FROM publications JOIN scope USING(ns,epoch)
),
members AS (
 SELECT revision, json_extract(item.value,'$.base.revision') base,
 json_extract(item.value,'$.base.commitId') parent,
 json_extract(item.value,'$.operation') operation,
 row_number() OVER (PARTITION BY json_extract(item.value,'$.resourceId') ORDER BY revision DESC) recency
 FROM publications JOIN scope USING(ns,epoch) JOIN json_each(body,'$.commit.changes') item
),
edges AS (
 SELECT revision child,base,parent FROM members
 UNION ALL
 SELECT 0,json_extract(item.value,'$.base.revision'),json_extract(item.value,'$.base.commitId')
 FROM proposals JOIN scope USING(ns,epoch) JOIN json_each(body,'$.changes') item
 WHERE NOT EXISTS (SELECT 1 FROM history WHERE commit_id=proposals.id)
),
protected(rev) AS (
 SELECT 0
 UNION SELECT revision FROM pins JOIN scope USING(ns,epoch)
 UNION SELECT h.revision FROM protected
 JOIN edges e ON e.child=protected.rev
 JOIN history h ON h.revision=e.base OR h.commit_id=e.parent
)
SELECT p.revision,p.commit_id,p.body FROM publications p JOIN scope USING(ns,epoch)
 WHERE p.revision NOT IN (SELECT rev FROM protected)
 AND p.revision NOT IN (SELECT revision FROM members WHERE recency<=? OR operation='delete')
 AND p.revision NOT IN (SELECT revision FROM resources JOIN scope USING(ns,epoch))
 AND p.revision NOT IN (SELECT json_extract(body,'$.commit.genesis.previous.revision')
   FROM publications JOIN scope USING(ns,epoch) WHERE json_extract(body,'$.commit.genesis.previous.revision') IS NOT NULL)
 AND json_extract(p.body,'$.operation')='publish'
 AND json_extract(p.body,'$.pruned') IS NULL
 AND json_array_length(p.body,'$.commit.changes')>0
 AND json_array_length(p.body,'$.commit.signatures')=0
 AND json_extract(p.body,'$.checkpoint') IS NULL
 AND NOT EXISTS(
   SELECT 1 FROM proposals d WHERE d.ns=p.ns AND d.epoch=p.epoch AND d.id=p.commit_id
   AND (json_array_length(d.body,'$.signatures')>0 OR json_array_length(d.decision,'$.signatures')>0)
 )
 AND EXISTS(SELECT 1 FROM (SELECT ns,operation,target,recorded FROM audit UNION ALL SELECT ns,operation,target,recorded FROM imported_audit) a WHERE a.ns=p.ns AND a.operation='publish' AND a.target=p.commit_id AND a.recorded<=?)
 ORDER BY p.revision LIMIT ?`;

// Retain enough immutable metadata for scope checks on receipt lookup,
// replay and subsequent historical bases. The stub cannot be served as a
// Change, used for restore, or reused as a new publication ID.
function metadata(commit: Commit) {
  const changes = commit.changes.map(
    ({ resourceId, kind, metadata, base }) => ({
      resourceId,
      kind,
      metadata,
      base,
    }),
  );
  return { ...commit, changes };
}

// A submitted child still needs its rejected predecessor for reconciliation.
// Keep a retired ID even after releasing the proposal payload.
const rejected = `
SELECT p.id, length(CAST(p.body AS BLOB))+length(CAST(p.decision AS BLOB)) bytes
FROM proposals p WHERE p.ns=? AND p.epoch=?
 AND json_extract(p.decision,'$.decision')='reject'
 AND EXISTS(SELECT 1 FROM (SELECT ns,operation,target,recorded FROM audit UNION ALL SELECT ns,operation,target,recorded FROM imported_audit) a WHERE a.ns=p.ns AND a.operation='review' AND a.target=p.id AND a.recorded<=?)
 AND NOT EXISTS (
   SELECT 1 FROM proposals d JOIN json_each(d.body,'$.changes') item
   WHERE d.ns=p.ns AND d.epoch=p.epoch AND json_extract(item.value,'$.base.commitId')=p.id
 )
ORDER BY p.id LIMIT ?`;

export async function cleanup(db: Database, row: NamespaceRow) {
  const settings = await policy(db, row.id);
  const { keepLatest, keepDays, rejectedDays } = settings.value;
  const scope = [row.id, row.epoch];
  const history = await db.read<{
    revision: number;
    commit_id: string;
    body: string;
  }>(eligible, ...scope, keepLatest, cutoff(keepDays), batchSize);
  const drafts = await db.read<{ id: string; bytes: number }>(
    rejected,
    ...scope,
    cutoff(rejectedDays),
    batchSize,
  );
  const changes: Statement[] = [settings.guard];
  const encoder = new TextEncoder();
  let freedBytes = 0;
  for (const { revision, commit_id, body } of history) {
    const entry: Publication = JSON.parse(body);
    const compact = canonicalize({
      ...entry,
      pruned: true,
      commit: metadata(entry.commit),
    });
    // An earlier proposal can retain a second copy of the published payload.
    // Release both copies together, keeping the decision, digest and access
    // metadata needed to authorize all three kinds of receipt.
    const [proposal] = await db.read<{ body: string }>(
      "SELECT body FROM proposals WHERE ns=? AND epoch=? AND id=?",
      ...scope,
      commit_id,
    );
    if (proposal) {
      const draft = canonicalize({
        ...metadata(JSON.parse(proposal.body)),
        pruned: true,
      });
      freedBytes +=
        encoder.encode(proposal.body).byteLength -
        encoder.encode(draft).byteLength;
      changes.push(
        {
          sql: "UPDATE proposals SET body=? WHERE ns=? AND epoch=? AND id=?",
          args: [draft, ...scope, commit_id],
        },
        assertChanged(),
      );
    }
    freedBytes +=
      encoder.encode(body).byteLength - encoder.encode(compact).byteLength;
    changes.push(
      {
        sql: "UPDATE publications SET body=? WHERE ns=? AND epoch=? AND revision=?",
        args: [compact, ...scope, revision],
      },
      assertChanged(),
    );
  }
  for (const { id, bytes } of drafts) {
    freedBytes += bytes;
    changes.push(
      {
        sql: "INSERT INTO retired(ns,epoch,id) VALUES(?,?,?)",
        args: [...scope, id],
      },
      {
        sql: "DELETE FROM proposals WHERE ns=? AND epoch=? AND id=?",
        args: [...scope, id],
      },
      assertChanged(),
    );
  }
  if (history.length)
    changes.push({
      sql: "INSERT INTO pruning(ns,through) VALUES(?,?) ON CONFLICT(ns) DO UPDATE SET through=MAX(through,excluded.through)",
      args: [row.id, history[history.length - 1].revision],
    });
  if (freedBytes)
    changes.push(
      {
        sql: "UPDATE namespaces SET used=used-? WHERE id=? AND used>=?",
        args: [freedBytes, row.id, freedBytes],
      },
      assertChanged(),
    );
  return {
    changes,
    result: { removed: history.length + drafts.length, freedBytes },
  };
}

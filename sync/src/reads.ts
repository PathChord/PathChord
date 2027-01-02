import {
  manifest,
  describe as describeSegment,
  type Descriptor,
  commitment,
} from "./segments.ts";
import type { EpochPublication } from "./epochs.ts";
import type { Hono } from "hono";
import validators from "../dist/validate.js";
import { active, matches, type Selector, visibleRevision } from "./grants.ts";
import { uuid } from "./http.ts";
import { canonicalize, parseStrict } from "./jcs.ts";
import { digest, tree } from "./merkle.ts";
import {
  maxChangePageBytes,
  type Change,
  type Publication,
} from "./protocol.ts";
import { Conflict } from "./publication.ts";
import { groupView } from "./selection.ts";
import type { Access } from "./storage/access.ts";
import type { Database } from "./storage/db.ts";
import { verifySnapshot } from "./storage/publish.ts";
import { describe } from "./storage/namespaces.ts";

type Env = { Variables: { access: Access } };
type IndexEntry = {
  revision: number;
  commitId: string;
  index: number;
  groupEnd: boolean;
  truncated: boolean;
};

function selector(value?: string): Selector | undefined {
  if (value === undefined) return;
  try {
    if (value.length <= 16384) {
      const filter = parseStrict(value);
      if (validators.Selector(filter)) return filter as Selector;
    }
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
  }
  throw new Conflict("invalid selector", 400);
}

// Recalculate visibility on every page, including the metadata at the requested
// revision and the current owner of its UUID. Keep only visible coordinates,
// never the full publication history or all its payloads in memory.
async function* projection(
  db: Database,
  { row, actor }: Access,
  filter?: Selector,
  resource?: string,
) {
  const now = Date.now();
  let revision = 0,
    position = -1;
  const members = new Map<Change, number>();
  let commitId = "";
  function group(): IndexEntry[] {
    const view: IndexEntry[] = [];
    for (const { changes, truncated } of groupView(
      [...members.keys()],
      () => true, // members already passed both visibility checks below
      (change) =>
        (!resource || change.resourceId === resource) &&
        matches(filter, change),
    )) {
      changes.forEach((change, i) =>
        view.push({
          revision,
          commitId,
          index: members.get(change)!,
          truncated,
          groupEnd: i === changes.length - 1,
        }),
      );
    }
    return view;
  }
  for (;;) {
    const rows = await db.read<{
      revision: number;
      commit_id: string;
      position: number;
      prior: string;
      current: string | null;
    }>(
      `SELECT p.revision, p.commit_id, COALESCE(part.part,0)*1024+item.key AS position,
       json_remove(item.value,'$.content') AS prior,
       json_remove(r.change,'$.content') AS current
       FROM publications p LEFT JOIN epoch_parts part ON p.ns=part.ns AND p.epoch=part.epoch AND json_type(p.body,'$.commit.manifest')='object'
       JOIN json_each(COALESCE(part.body,json_extract(p.body,'$.commit.changes'))) item
       LEFT JOIN resources r ON r.ns=p.ns AND r.epoch=p.epoch
          AND r.id=json_extract(item.value,'$.resourceId')
       WHERE p.ns=? AND p.epoch=? AND json_extract(p.body,'$.pruned') IS NULL
       AND (p.revision,COALESCE(part.part,0)*1024+item.key)>(?,?)
       ORDER BY p.revision,position LIMIT 256`,
      row.id,
      row.epoch,
      revision,
      position,
    );
    for (const record of rows) {
      if (record.revision !== revision) {
        if (members.size) yield group();
        members.clear();
        revision = record.revision;
        commitId = record.commit_id;
      }
      position = record.position;
      const prior: Change = JSON.parse(record.prior);
      if (
        record.current &&
        visibleRevision(actor, prior, JSON.parse(record.current), now)
      )
        members.set(prior, position);
    }
    if (rows.length < 256) break;
  }
  if (members.size) yield group();
}

// The manifest cursor identifies the consumed prefix. It remains valid for
// later appends only if that entire authorized prefix still exists. Page cursors
// bind the complete snapshot and cannot advance across a change in visibility.
async function selectPage(
  groups: AsyncIterable<IndexEntry[]>,
  binding: string,
  cursor: string | undefined,
  limit: number,
  history: boolean,
) {
  const invalid = () => new Conflict("invalidated cursor", 410);
  if (
    cursor !== undefined &&
    !/^(delta|page)\.(0|[1-9][0-9]{0,15})\.[0-9a-f]{64}$/.test(cursor)
  )
    throw invalid();
  const [kind, raw] = cursor?.split(".") ?? ["", "0"];
  const offset = Number(raw);
  if ((kind === "delta" && history) || !Number.isSafeInteger(offset))
    throw invalid();
  // Chain per visible publication. Keep only the requested page, one digest
  // and the old prefix digest, regardless of the amount of retained history.
  let count = 0,
    snapshot = binding;
  let prefix = offset === 0 ? binding : undefined;
  const entries: IndexEntry[] = [];
  for await (const group of groups) {
    if (!group.length) continue;
    snapshot = await digest({ snapshot, group });
    if (entries.length < limit && count + group.length > offset) {
      const start = Math.max(offset - count, 0);
      entries.push(...group.slice(start, start + limit - entries.length));
    }
    count += group.length;
    if (count === offset) prefix = snapshot;
  }
  if (history && !count) throw new Conflict("not found", 404);
  const pageCursor = async (at: number) =>
    "page." + at + "." + (await digest({ snapshot, at }));
  if (
    kind === "delta" &&
    (!prefix || cursor !== "delta." + offset + "." + prefix)
  )
    throw invalid();
  if (
    kind === "page" &&
    (offset >= count || cursor !== (await pageCursor(offset)))
  )
    throw invalid();
  return {
    entries,
    anchor: "delta." + count + "." + snapshot,
    next: async (size: number) =>
      offset + size < count ? await pageCursor(offset + size) : null,
  };
}

async function pageItems(db: Database, access: Access, entries: IndexEntry[]) {
  const { row, actor } = access;
  const items = [];
  let bytes = 1024; // Namespace, Epoch, next cursor, JSON delimiters.
  let current: Publication | EpochPublication | undefined;
  let segment:
    | {
        index: number;
        changes: Change[];
        descriptor: Descriptor;
        siblings: string[];
      }
    | undefined;
  let indexTree: Awaited<ReturnType<typeof manifest>> | undefined;
  let merkle: Awaited<ReturnType<typeof tree>> | undefined;
  for (const ref of entries) {
    if (current?.commit.commitId !== ref.commitId) {
      const [record] = await db.read<{ body: string }>(
        "SELECT body FROM publications WHERE ns=? AND epoch=? AND revision=? AND commit_id=?",
        row.id,
        row.epoch,
        ref.revision,
        ref.commitId,
      );
      if (!record) throw new Conflict("invalidated cursor", 410);
      current = parseStrict(record.body) as Publication;
      const { commit } = current;
      if (
        commit.namespaceId !== row.id ||
        commit.epoch !== row.epoch ||
        commit.commitId !== ref.commitId ||
        current.candidate.revision !== ref.revision
      )
        throw new Error("publication mismatch");
      segment = undefined;
      indexTree = undefined;
      merkle = undefined;
      if ("manifest" in commit && commit.manifest) {
        const ds = await db.read<{ descriptor: string }>(
          "SELECT descriptor FROM epoch_parts WHERE ns=? AND epoch=? ORDER BY part LIMIT 1024",
          row.id,
          row.epoch,
        );
        indexTree = await manifest(ds.map((d) => JSON.parse(d.descriptor)));
        if (
          canonicalize(indexTree.value) !== canonicalize(commit.manifest) ||
          (current.checkpoint &&
            current.checkpoint.root !==
              (await commitment(
                indexTree.value,
                (commit as EpochPublication["commit"]).transition,
              )))
        )
          throw new Error("manifest mismatch");
      } else {
        merkle = commit.signatures.length
          ? await tree(commit.changes)
          : undefined;
        if (current.checkpoint && current.checkpoint.root !== merkle?.root)
          throw new Error("invalid checkpoint root");
      }
    }
    const part = Math.floor(ref.index / 1024);
    if (indexTree && segment?.index !== part) {
      const [stored] = await db.read<{ descriptor: string; body: string }>(
        "SELECT descriptor,body FROM epoch_parts WHERE ns=? AND epoch=? AND part=?",
        row.id,
        row.epoch,
        part,
      );
      const changes = JSON.parse(stored.body);
      const descriptor = await describeSegment(part, changes);
      if (canonicalize(descriptor) !== stored.descriptor)
        throw new Error("segment mismatch");
      segment = {
        index: part,
        changes,
        descriptor,
        siblings: indexTree.proof(part),
      };
      merkle = await tree(changes);
    }
    const change = (segment?.changes ?? current.commit.changes)[
      ref.index % 1024
    ];
    if (!change || !matches(actor.grant.scope, change))
      throw new Error("invalid scope");
    const item = {
      revision: ref.revision,
      commitId: ref.commitId,
      groupEnd: ref.groupEnd,
      truncated: ref.truncated,
      change,
      signatures: current.commit.signatures,
      ...("transition" in current.commit
        ? { transition: current.commit.transition }
        : {}),
      ...(segment && indexTree
        ? {
            segment: {
              descriptor: segment.descriptor,
              siblings: segment.siblings,
              manifest: indexTree.value,
            },
          }
        : {}),
      ...(merkle
        ? { root: merkle.root, proof: merkle.proof(ref.index % 1024) }
        : {}),
    };
    bytes += new TextEncoder().encode(JSON.stringify(item)).length + 1;
    if (bytes > maxChangePageBytes) {
      if (!items.length) throw new Conflict("change too large", 413);
      break;
    }
    items.push(item);
  }
  return items;
}

export function reads<P extends string>(app: Hono<Env, {}, P>, db: Database) {
  app.get("/namespaces/:ns/resources/:resourceId/diff", async (c) => {
    const access = c.get("access");
    const { row, actor } = access;
    const resource = c.req.param("resourceId")!;
    if (!active(actor, Date.now())) throw new Conflict("unauthorized", 401);
    if (row.id !== c.req.param("ns") || !uuid.test(resource))
      throw new Conflict("not found", 404);
    const query = c.req.queries();
    const revisions = ["from", "to"].map((key) => {
      const values = query[key];
      if (
        values?.length !== 1 ||
        !/^[1-9][0-9]{0,15}$/.test(values[0]) ||
        !Number.isSafeInteger(Number(values[0]))
      )
        throw new Conflict("invalid revision", 400);
      return Number(values[0]);
    });
    if (Object.keys(query).length !== 2 || revisions[0] >= revisions[1])
      throw new Conflict("invalid range", 400);
    const entries: IndexEntry[] = [];
    for await (const group of projection(db, access, undefined, resource)) {
      for (const entry of group)
        if (revisions.includes(entry.revision)) entries.push(entry);
    }
    if (entries.length !== 2) throw new Conflict("not found", 404);
    const [before, after] = await pageItems(db, access, entries);
    if (!after) throw new Conflict("diff too large", 413);
    await verifySnapshot(db, row, actor);
    return c.json({ before, after });
  });
  for (const [kind, path] of [
    ["manifest", "/namespaces/:ns/manifest"],
    ["export", "/namespaces/:ns/export"],
    ["changes", "/namespaces/:ns/changes"],
    ["history", "/namespaces/:ns/resources/:resourceId/revisions"],
  ] as const) {
    app.get(path, async (c) => {
      const access = c.get("access");
      const { row, actor } = access;
      const resource = c.req.param("resourceId");
      if (
        row.id !== c.req.param("ns") ||
        (kind === "history" && (!resource || !uuid.test(resource)))
      )
        throw new Conflict("not found", 404);
      if (!active(actor, Date.now())) throw new Conflict("unauthorized", 401);
      const allowed =
        kind === "manifest"
          ? ["filter"]
          : kind === "history"
            ? ["cursor", "limit"]
            : ["cursor", "limit", "filter"];
      const query = c.req.queries();
      if (
        Object.keys(query).some(
          (k) => !allowed.includes(k) || query[k]?.length !== 1,
        )
      )
        throw new Conflict("invalid query", 400);
      const rawLimit = c.req.query("limit") ?? "50";
      if (!/^(?:[1-9][0-9]?|100)$/.test(rawLimit))
        throw new Conflict("bad limit", 400);
      const filter = selector(c.req.query("filter"));
      const { namespaceId, epoch, mode, frozen } = describe(row);
      const binding = await digest({
        namespaceId,
        epoch,
        mode,
        frozen,
        actor,
        partialExport: kind === "export",
        filter: filter ?? null,
        resource: resource ?? null,
      });
      const page = await selectPage(
        projection(db, access, filter, resource),
        binding,
        c.req.query("cursor"),
        kind === "manifest" ? 0 : Number(rawLimit),
        kind === "history",
      );
      let result: Response;
      if (kind === "manifest") {
        const cursor = page.anchor;
        const tag = '"' + (await digest({ cursor })) + '"';
        c.header("ETag", tag);
        result =
          c.req.header("if-none-match") === tag
            ? c.body(null, 304)
            : c.json({ namespaceId, epoch, mode, frozen, cursor });
      } else {
        const items = await pageItems(db, access, page.entries);
        const nextCursor = await page.next(items.length);
        result = c.json({
          namespaceId,
          epoch,
          items,
          nextCursor,
          ...(kind === "export" ? { complete: false } : {}),
        });
      }
      // The Namespace generation covers credential, metadata and history
      // mutations. Never release data assembled from different generations.
      const [stable] = await db.read(
        "SELECT 1 FROM namespaces WHERE id=? AND epoch=? AND generation=?",
        row.id,
        row.epoch,
        row.generation,
      );
      if (!stable || !active(actor, Date.now()))
        throw new Conflict("authorization changed", 410);
      return result;
    });
  }
}

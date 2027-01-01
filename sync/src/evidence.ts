// These views have a different authorization boundary from ordinary resources.
// Keep each response to the minimum public material needed to verify a chain.
import { epochStatement, type EpochPublication } from "./epochs.ts";
import type { Hono } from "hono";
import validators from "../dist/validate.js";
import { commitStatement, digest } from "./merkle.ts";
import { maxChangePageBytes, type Publication } from "./protocol.ts";
import { Conflict } from "./publication.ts";
import type { Access } from "./storage/access.ts";
import type { Database } from "./storage/db.ts";
import { directoryHead } from "./storage/evidence.ts";
import { verifySnapshot } from "./storage/publish.ts";

type Env = { Variables: { access: Access } };
type View = "revocations" | "checkpoints" | "trust-evidence";

async function project(view: View, body: Publication) {
  // Older or damaged storage can carry fields that must never be disclosed
  // through the public projections, even if the full Admin can inspect them.
  if (validators.EpochPublication(body)) {
    const recovered = body as unknown as EpochPublication;
    if (view === "checkpoints" && recovered.checkpoint)
      return recovered.checkpoint;
    if (view !== "trust-evidence") throw new Error("invalid transition");
    return {
      type: "epoch",
      version: recovered.candidate,
      commitId: recovered.commit.commitId,
      signatures: recovered.commit.signatures,
      digest: await digest(await epochStatement(recovered.commit)),
      transition: recovered.commit.transition,
    };
  }
  if (!validators.Publication(body)) throw new Error("invalid evidence");
  const { commit, candidate: version, checkpoint } = body;
  if (view === "checkpoints") {
    if (!checkpoint) throw new Error("missing checkpoint");
    return checkpoint;
  }
  const { commitId, signatures, genesis, revocation, repair, authority } =
    commit;
  const common = { commitId, version, signatures };
  if (view === "revocations") {
    if (!revocation) throw new Error("missing revocation");
    const { type, fingerprint, scope } = revocation;
    return { ...common, type, fingerprint, scope };
  }
  if (!genesis && !repair && !authority)
    throw new Error("missing trust evidence");
  return {
    ...common,
    digest: await digest(await commitStatement(commit)),
    ...(genesis
      ? { type: "genesis", genesis }
      : authority
        ? { type: authority.type, authority }
        : { type: "recovery", repair }),
  };
}

export function evidence<P extends string>(
  app: Hono<Env, {}, P>,
  db: Database,
) {
  for (const view of [
    "revocations",
    "checkpoints",
    "trust-evidence",
  ] as const) {
    app.get("/namespaces/:ns/" + view, async (c) => {
      const { row, actor } = c.get("access");
      const namespaceId = row.id,
        epoch = row.epoch;
      const query = c.req.queries();
      const limit = c.req.query("limit") ?? "50";
      if (
        !/^(?:[1-9][0-9]?|100)$/.test(limit) ||
        Object.keys(query).some(
          (key) =>
            !["cursor", "limit"].includes(key) || query[key]?.length !== 1,
        )
      )
        throw new Conflict("invalid query", 400);
      const directory =
        view === "revocations" ? await directoryHead(db, namespaceId) : null;
      // Restoring the original signed bytes deliberately keeps the same head.
      // Expire old verification pages without coupling the separate directory
      // to unrelated administration, policy or ordinary resource changes.
      const revision = directory
        ? null
        : (
            await db.read<{ repairs: number }>(
              "SELECT count(*) AS repairs FROM genesis_repairs WHERE ns=?",
              namespaceId,
            )
          )[0].repairs;
      const cursorFor = async (position: number) =>
        position +
        "." +
        (await digest({
          view,
          namespaceId,
          epoch,
          actor,
          position,
          snapshot: directory ?? { head: row.head, repairs: revision },
        }));
      const cursor = c.req.query("cursor");
      const after = cursor === undefined ? 0 : Number(cursor.split(".")[0]);
      if (
        cursor !== undefined &&
        (!Number.isSafeInteger(after) ||
          after < 1 ||
          cursor !== (await cursorFor(after)))
      )
        throw new Conflict("invalidated cursor", 410);
      // Restrict source bytes before materializing any publication bodies.
      // Even maximal envelopes fit individually on both hosts.
      const from = directory
        ? `SELECT d.position,p.rowid AS id,length(CAST(p.body AS BLOB)) AS size FROM denials d JOIN publications p
          ON d.ns=p.ns AND d.epoch=p.epoch AND d.revision=p.revision
          WHERE d.ns=? AND d.position>?`
        : `SELECT revision AS position,rowid AS id,length(CAST(body AS BLOB)) AS size FROM publications
          WHERE ns=? AND revision>? AND ${
            view === "checkpoints"
              ? "json_type(body,'$.checkpoint')='object'"
              : "(json_type(body,'$.commit.genesis')='object' OR json_type(body,'$.commit.repair')='object' OR json_type(body,'$.commit.authority')='object' OR json_type(body,'$.commit.transition')='object')"
          }`;
      const entries = await db.read<{
        position: number;
        body: string;
        total: number;
      }>(
        `WITH page AS (${from} ORDER BY position LIMIT ?),
          bounded AS (SELECT position,id,count(*) OVER () AS total,
            sum(size) OVER (ORDER BY position) AS bytes FROM page)
          SELECT b.position,p.body,b.total FROM bounded b JOIN publications p ON p.rowid=b.id
          WHERE b.bytes<=? ORDER BY b.position LIMIT ?`,
        namespaceId,

        after,
        Number(limit) + 1,
        maxChangePageBytes - 4096,
        Number(limit),
      );
      if (
        directory &&
        directory.position > after &&
        (!entries.length ||
          entries.some((entry, i) => entry.position !== after + i + 1))
      )
        throw new Error("revocation gap");
      const items = await Promise.all(
        entries.map(({ body }) => project(view, JSON.parse(body))),
      );
      const nextCursor =
        entries[0]?.total > entries.length
          ? await cursorFor(entries.at(-1)!.position)
          : null;
      await verifySnapshot(db, row, actor);
      return c.json({
        namespaceId,
        epoch,
        items,
        nextCursor,
        ...(directory
          ? {
              directoryVersion: directory.position,
              directoryDigest: directory.digest,
            }
          : {}),
      });
    });
  }
}

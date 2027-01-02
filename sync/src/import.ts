import {
  describe as segmentDescriptor,
  manifest,
  type Descriptor,
} from "./segments.ts";
import { validateCarry } from "./epochs.ts";
import type { Change } from "./protocol.ts";
import { state as handoff, type Plan } from "./handoff.ts";
// A Root-provisioned empty UUID stays isolated until a full Namespace Admin
// has staged every chunk and the complete inventory commits in one batch.
import { planEpoch, type EpochPublication } from "./epochs.ts";
import type { Hono } from "hono";
import validators from "../dist/validate.js";
import { fullAdmin } from "./grants.ts";
import { bearer, input, requestId, uuid } from "./http.ts";
import { canonicalize, parseStrict } from "./jcs.ts";
import { digest, sha256 } from "./merkle.ts";
import { maxBodyBytes, type Publication, type Commit } from "./protocol.ts";
import {
  Conflict,
  checkBases,
  candidate,
  type Receipt,
  planPublication,
  type Head,
  type ResourceHead,
} from "./publication.ts";
import { propose } from "./review.ts";
import { authenticate, type Access } from "./storage/access.ts";
import {
  assertChanged,
  type Database,
  type Statement,
  type Bind,
} from "./storage/db.ts";
import { audit, guard, describe } from "./storage/namespaces.ts";
import { publicationTag, verifySnapshot } from "./storage/publish.ts";

type Manifest = {
  namespaceId: string;
  epoch: string;
  complete: true;
  digest: string;
  chunks: string[];
};
type Target = {
  actor: string;
  request: string | null;
  manifest: string | null;
  digest: string | null;
  generation: number | null;
  bytes: number;
  activated: string | null;
};
type Env = { Variables: { access: Access } };
const invalid = () => new Conflict("incomplete or inconsistent migration", 409);

const columns = {
  namespace: "id,name,epoch,head",
  epoch_parts: "epoch,part,descriptor,body",
  publications: "epoch,revision,commit_id,body,receipt",
  resources: "epoch,id,revision,commit_id,change",
  proposals: "epoch,id,body,digest,decision",
  receipts: "epoch,actor,operation,request,fingerprint,result",
  genesis_repairs: "epoch,revision,actor,request,observed,body",
  pins: "epoch,revision",
  policies: "retention",
  retired: "epoch,id",
  denials: "epoch,revision,position,digest",
  audit: "seq,actor,operation,target,recorded",
};
type Section = keyof typeof columns;
const sections = Object.keys(columns);
const hex = /^[a-f0-9]{64}$/;
function parse(text: Bind) {
  if (typeof text !== "string") throw invalid();
  try {
    return parseStrict(text);
  } catch {
    throw invalid();
  }
}
function text(v: Bind) {
  if (typeof v !== "string") throw invalid();
  return v;
}
async function target(db: Database, a: Access) {
  if (!fullAdmin(a.actor)) throw new Conflict("full Admin required", 403);
  const [t] = await db.read<Target>(
    "SELECT * FROM import_targets WHERE ns=?",
    a.row.id,
  );
  if (!t || t.actor !== a.actor.tokenId) throw invalid();
  return t;
}
const encode = (bytes: Uint8Array) => {
  let s = "";
  for (let i = 0; i < bytes.length; i += 8192)
    s += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(s);
};

async function* records(db: Database, m: Manifest) {
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let partial = "";
  for (const [index, hash] of m.chunks.entries()) {
    const [chunk] = await db.read<{ data: string }>(
      "SELECT data FROM import_chunks WHERE ns=? AND part=?",
      m.namespaceId,
      index,
    );
    if (!chunk) throw invalid();
    const bytes = Uint8Array.from(atob(chunk.data), (c) => c.charCodeAt(0));
    if ((await sha256(bytes)) !== hash) throw invalid();
    const lines = (partial + decoder.decode(bytes, { stream: true })).split(
      "\n",
    );
    partial = lines.pop()!;
    if (partial.length > 14 * maxBodyBytes) throw invalid();
    for (const line of lines) {
      const row = parse(line) as {
        section: Section;
        record: Record<string, Bind>;
      };
      if (
        !row ||
        canonicalize(row) !== line ||
        Object.keys(row).length !== 2 ||
        typeof row.section !== "string" ||
        !Object.hasOwn(columns, row.section)
      )
        throw invalid();
      const keys = columns[row.section].split(",");
      if (
        !row.record ||
        Object.keys(row.record).length !== keys.length ||
        keys.some((k) => !Object.hasOwn(row.record, k))
      )
        throw invalid();
      yield row;
    }
  }
  if (partial || decoder.decode()) throw invalid();
}

// Reconstruct every current resource from its ordered publications. The
// storage host checks structural evidence. Signer trust remains device-local.
async function inventory(db: Database, m: Manifest) {
  const ns = m.namespaceId;
  const writes: Statement[] = [];
  const resources = new Map<string, ResourceHead>();
  const current = new Map<string, string>();
  const segments = new Map<
    string,
    { changes: Change[]; descriptors: Descriptor[] }
  >();
  const epochs = new Set<string>();
  const historical = new Map<string, string>();
  const publications = new Set<string>();
  const coordinate = (epoch: Bind, id: Bind) => canonicalize([epoch, id]);
  const receipts = new Map<string, string>();
  const drafts = new Map<string, string>();
  const retired = new Map<string, string>();
  const rejected = new Map<string, string>();
  const repairs = new Set<string>();
  const audits = new Map<string, number>();
  const pruned = new Map<string, string>();
  const denials = new Map<number, string>();
  const checkpoints = new Map<number, string>();
  let directory = await digest([]),
    position = 0,
    prior = -1;
  let head: Head = {
    namespaceId: ns,
    epoch: m.epoch,
    revision: 0,
    digest: null,
    checkpoint: null,
    frozen: false,
  };
  let through = 0;
  let genesis: Receipt | undefined;
  let expected: Head | undefined;
  let storedHead = "";
  let name = "";
  for await (const { section, record: r } of records(db, m)) {
    const order = sections.indexOf(section);
    if (order < prior) throw invalid();
    if (
      "epoch" in r &&
      section !== "publications" &&
      section !== "epoch_parts" &&
      r.epoch !== m.epoch &&
      !epochs.has(text(r.epoch))
    )
      throw invalid();
    prior = order;
    if (section === "namespace") {
      if (
        expected ||
        r.epoch !== m.epoch ||
        r.id !== ns ||
        !text(r.name) ||
        text(r.name).length > 128
      )
        throw invalid();
      storedHead = text(r.head);
      expected = parse(r.head) as Head;
      name = text(r.name);
      continue;
    }
    if (!expected) throw invalid();
    if (section === "epoch_parts") {
      const epoch = text(r.epoch);
      const part = segments.get(epoch) ?? { changes: [], descriptors: [] };
      if (r.part !== part.descriptors.length || r.part >= 1024) throw invalid();
      const changes = parse(r.body) as Change[];
      const descriptor = await segmentDescriptor(r.part, changes);
      if (canonicalize(descriptor) !== r.descriptor) throw invalid();
      part.changes.push(...changes);
      part.descriptors.push(descriptor);
      segments.set(epoch, part);
    } else if (section === "publications") {
      const body = parse(r.body) as Publication | EpochPublication;
      if (!head.revision) {
        head.epoch = text(r.epoch);
        epochs.add(head.epoch);
      }
      if (
        body.candidate.epoch !== r.epoch ||
        (body.operation !== "epoch" && r.epoch !== head.epoch)
      )
        throw invalid();
      publications.add(coordinate(r.epoch, r.revision));
      const receipt = parse(r.receipt) as Receipt;
      if ((body as Publication & { pruned?: boolean }).pruned === true) {
        const { commit } = body;
        const version = candidate(head);
        if (
          !validators.RetainedCommit(commit) ||
          !validators.PublicationReceipt(receipt) ||
          head.checkpoint ||
          commit.namespaceId !== ns ||
          commit.epoch !== head.epoch ||
          commit.commitId !== r.commit_id ||
          version.revision !== r.revision ||
          canonicalize(body) !==
            canonicalize({
              operation: "publish",
              candidate: version,
              commit,
              checkpoint: null,
              pruned: true,
            }) ||
          canonicalize(receipt) !==
            canonicalize({
              ...version,
              commitId: commit.commitId,
              digest: receipt.digest,
            })
        )
          throw invalid();
        // Tombstones are never pruned. Only predecessor links survive cleanup.
        const changes = commit.changes.map((c) => ({
          ...c,
          operation: !c.base
            ? ("create" as const)
            : resources.get(c.resourceId)?.deleted
              ? ("restore" as const)
              : ("update" as const),
        }));
        checkBases({ ...commit, changes }, resources);
        for (const { resourceId } of changes) {
          resources.set(resourceId, {
            revision: version.revision,
            commitId: commit.commitId,
            deleted: false,
          });
          current.set(resourceId, ""); // Must be superseded before activation.
        }
        head = { ...head, ...version, digest: receipt.digest };
        receipts.set(canonicalize(receipt), "publish");
        through = version.revision;
        pruned.set(
          coordinate(r.epoch, commit.commitId),
          canonicalize({ ...commit, pruned: true }),
        );
        writes.push({
          sql: "INSERT INTO publications(ns,epoch,revision,commit_id,body,receipt) VALUES(?,?,?,?,?,?)",
          args: [ns, r.epoch, r.revision, r.commit_id, r.body, r.receipt],
        });
        continue;
      }
      if (
        !(body.operation === "epoch"
          ? validators.EpochPublication(body)
          : validators.Publication(body)) ||
        !validators.PublicationReceipt(receipt) ||
        body.commit.commitId !== r.commit_id ||
        body.candidate.revision !== r.revision
      )
        throw invalid();
      let plan;
      let members = body.commit.changes;
      if (body.operation === "epoch") {
        if (epochs.has(text(r.epoch))) throw invalid();
        const previous = new Map<
          string,
          { commitId: string; change: import("./protocol.ts").Change }
        >();
        for (const [id, resource] of resources) {
          const change = current.get(id);
          if (!change) throw invalid();
          previous.set(id, {
            commitId: resource.commitId,
            change: JSON.parse(change),
          });
          historical.set(
            coordinate(head.epoch, id),
            canonicalize([resource.revision, resource.commitId, change]),
          );
        }
        if (body.commit.manifest) {
          const parts = segments.get(body.candidate.epoch);
          if (
            !parts ||
            members.length ||
            canonicalize((await manifest(parts.descriptors)).value) !==
              canonicalize(body.commit.manifest) ||
            previous.size !== parts.changes.length
          )
            throw invalid();
          validateCarry(body.commit.commitId, parts.changes, previous);
          members = parts.changes;
          segments.delete(body.candidate.epoch);
        }
        plan = await planEpoch(
          head,
          body,
          body.commit.manifest ? new Map() : previous,
          {
            position,
            digest: directory,
          },
        );
        epochs.add(text(r.epoch));
        checkpoints.clear();
        current.clear();
        resources.clear();
        through = 0;
      } else {
        plan = await planPublication({ head, resources }, body, true);
        if (plan.replay) throw invalid();
      }
      if (canonicalize(plan.receipt) !== canonicalize(receipt)) throw invalid();
      if (
        body.commit.repair &&
        checkpoints.get(body.commit.repair.parentRevision) !==
          body.commit.repair.parentDigest
      )
        throw invalid();
      const { revocation, commitId } = body.commit;
      if (revocation) {
        directory = await digest({
          previous: directory,
          version: body.candidate,
          commitId,
          revocation,
        });
        denials.set(++position, canonicalize([r.epoch, r.revision, directory]));
      }
      if (body.checkpoint) {
        if (
          body.checkpoint.revocationDigest !== directory ||
          body.checkpoint.revocationVersion !== position
        )
          throw invalid();
        checkpoints.set(plan.head.revision, plan.head.checkpoint!);
      }
      if (body.operation === "genesis") genesis = receipt;
      head = plan.head;
      receipts.set(canonicalize(receipt), body.operation);
      for (const c of members)
        resources.set(c.resourceId, {
          revision: head.revision,
          commitId,
          deleted: c.operation === "delete",
        });
      for (const change of members)
        current.set(change.resourceId, canonicalize(change));
    } else if (section === "resources") {
      const id = text(r.id);
      if (r.epoch !== head.epoch) {
        const key = coordinate(r.epoch, id);
        if (
          historical.get(key) !==
          canonicalize([r.revision, r.commit_id, canonicalize(parse(r.change))])
        )
          throw invalid();
        historical.delete(key);
      } else {
        const owner = resources.get(id);
        if (
          !owner ||
          owner.revision !== r.revision ||
          owner.commitId !== r.commit_id ||
          current.get(id) !== canonicalize(parse(r.change))
        )
          throw invalid();
        current.delete(id);
      }
    } else if (section === "proposals") {
      const proposal = parse(r.body) as Commit;
      if (
        !hex.test(text(r.digest)) ||
        (pruned.get(coordinate(r.epoch, text(r.id))) !==
          canonicalize(proposal) &&
          (!validators.Proposal(proposal) ||
            proposal.commitId !== r.id ||
            (await propose({ ...head, epoch: text(r.epoch) }, proposal))
              .digest !== r.digest))
      )
        throw invalid();
      drafts.set(
        canonicalize({
          namespaceId: ns,
          epoch: r.epoch,
          commitId: r.id,
          digest: r.digest,
        }),
        "proposal",
      );
      if (r.decision !== null) {
        const decision = parse(r.decision) as Record<string, unknown>;
        if (
          !validators.ReviewReceipt(decision) ||
          decision.namespaceId !== ns ||
          decision.epoch !== r.epoch ||
          decision.commitId !== r.id ||
          decision.digest !== r.digest
        )
          throw invalid();
        drafts.set(canonicalize(decision), "review");
      }
    } else if (section === "receipts") {
      const outcome = parse(r.result) as Record<string, unknown>;
      if (
        !uuid.test(text(r.actor)) ||
        !uuid.test(text(r.request)) ||
        !hex.test(text(r.fingerprint))
      )
        throw invalid();
      if (
        ["publish", "genesis", "recover", "epoch"].includes(text(r.operation))
      ) {
        if (
          outcome.epoch !== r.epoch ||
          r.fingerprint !== outcome.digest ||
          receipts.get(canonicalize(outcome)) !== r.operation ||
          !receipts.delete(canonicalize(outcome))
        )
          throw invalid();
      } else if (r.operation === "restore-genesis") {
        if (!genesis || outcome !== null || r.fingerprint !== genesis.digest)
          throw invalid();
        repairs.add(canonicalize([r.actor, r.request]));
      } else if (r.operation === "proposal" || r.operation === "review") {
        if (outcome.namespaceId !== ns || outcome.epoch !== r.epoch)
          throw invalid();
        const key = canonicalize(outcome);
        if (drafts.get(key) === r.operation) drafts.delete(key);
        else {
          // Rejected drafts lose their payload under retention. Both receipts survive.
          const map = r.operation === "proposal" ? retired : rejected;
          if (
            r.operation === "proposal"
              ? !validators.ProposalReceipt(outcome)
              : !validators.ReviewReceipt(outcome) ||
                outcome.decision !== "reject"
          )
            throw invalid();
          const id = coordinate(r.epoch, text(outcome.commitId as Bind));
          if (map.has(id)) throw invalid();
          map.set(id, text(outcome.digest as Bind));
        }
      } else throw invalid();
      const auditKey = canonicalize([
        r.actor,
        r.operation,
        outcome?.commitId ?? genesis?.commitId,
      ]);
      audits.set(auditKey, (audits.get(auditKey) ?? 0) + 1);
    } else if (section === "denials") {
      if (
        denials.get(Number(r.position)) !==
        canonicalize([r.epoch, r.revision, r.digest])
      )
        throw invalid();
      denials.delete(Number(r.position));
    } else if (section === "policies") {
      if (!validators.Retention(parse(r.retention))) throw invalid();
    } else if (section === "pins" || section === "genesis_repairs") {
      if (
        section === "genesis_repairs" &&
        (!repairs.delete(canonicalize([r.actor, r.request])) ||
          genesis?.revision !== r.revision ||
          !uuid.test(text(r.actor)) ||
          !uuid.test(text(r.request)) ||
          (await sha256(new TextEncoder().encode(text(r.body)))) !== r.observed)
      )
        throw invalid();
      if (
        !publications.has(coordinate(r.epoch, r.revision)) ||
        !Number.isSafeInteger(r.revision) ||
        Number(r.revision) < 1 ||
        Number(r.revision) > head.revision
      )
        throw invalid();
    } else if (section === "retired") {
      const id = coordinate(r.epoch, text(r.id));
      if (!retired.has(id) || retired.get(id) !== rejected.get(id))
        throw invalid();
      retired.delete(id);
      rejected.delete(id);
    } else if (section === "audit") {
      if (
        !Number.isSafeInteger(r.seq) ||
        Number(r.seq) < 1 ||
        !Number.isSafeInteger(r.recorded) ||
        Number(r.recorded) < 0
      )
        throw invalid();
      const key = canonicalize([r.actor, r.operation, r.target]);
      const count = audits.get(key);
      if (!count) throw invalid();
      if (count === 1) audits.delete(key);
      else audits.set(key, count - 1);
    }
    const fields = columns[section];
    const args = [ns, ...fields.split(",").map((k) => r[k])];
    if (
      args.some((v) => v !== null && !["number", "string"].includes(typeof v))
    )
      throw invalid();
    writes.push({
      sql:
        "INSERT INTO " +
        (section === "audit" ? "imported_audit" : section) +
        "(ns," +
        fields +
        ") VALUES(" +
        args.map(() => "?").join(",") +
        ")",
      args,
    });
  }
  if (
    !expected ||
    canonicalize(expected) !== canonicalize(head) ||
    head.epoch !== m.epoch ||
    segments.size ||
    historical.size ||
    current.size ||
    receipts.size ||
    drafts.size ||
    retired.size ||
    rejected.size ||
    repairs.size ||
    audits.size ||
    denials.size
  )
    throw invalid();
  if (through)
    writes.push({
      sql: "INSERT INTO pruning(ns,through) VALUES(?,?)",
      args: [ns, through],
    });
  return { head, storedHead, name, writes };
}

export function imports<P extends string>(app: Hono<Env, {}, P>, db: Database) {
  app.post("/imports", async (c) => {
    const request = requestId(c);
    const { archive: m } = await input<{ archive: Manifest }>(
      c,
      "ImportRequest",
    );
    const a = await authenticate(db, m.namespaceId, bearer(c));
    const t = await target(db, a);
    const reservation = await handoff(db, m.namespaceId);
    if (reservation) {
      const plan: Plan = JSON.parse(reservation.plan);
      if (
        reservation.side !== "target" ||
        reservation.phase !== "prepared" ||
        plan.epoch !== m.epoch ||
        plan.archive !== m.digest
      )
        throw invalid();
    }
    const { digest: hash, ...unsigned } = m;
    if (hash !== (await digest(unsigned)) || t.activated) throw invalid();
    if (t.request) {
      if (t.request !== request || t.digest !== hash) throw invalid();
      await verifySnapshot(db, a.row, a.actor);
    } else {
      await db.batch([
        ...guard(a.row, a.actor),
        {
          sql: "UPDATE import_targets SET request=?,manifest=?,digest=?,generation=? WHERE ns=? AND request IS NULL",
          args: [
            request,
            canonicalize(m),
            hash,
            a.row.generation + 1,
            m.namespaceId,
          ],
        },
        assertChanged(),
      ]);
    }
    c.header("ETag", await publicationTag(a.row));
    return c.json(describe(a.row), 201);
  });
  const base = "/namespaces/:ns/imports/:digest";
  app.put(base + "/chunks/:index", async (c) => {
    const a = c.get("access"),
      t = await target(db, a);
    const request = requestId(c);
    if (t.generation !== a.row.generation)
      throw new Conflict("stale target", 412);
    const index = Number(c.req.param("index"));
    if (
      t.activated ||
      !t.manifest ||
      t.digest !== c.req.param("digest") ||
      String(index) !== c.req.param("index") ||
      !Number.isSafeInteger(index) ||
      index < 0
    )
      throw invalid();
    const m: Manifest = JSON.parse(t.manifest);
    const hash = m.chunks[index];
    if (!hash || c.req.header("content-type") !== "application/octet-stream")
      throw invalid();
    const reader = c.req.raw.body?.getReader();
    if (!reader) throw invalid();
    const buffer = new Uint8Array(maxBodyBytes);
    let length = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (length + value.length > buffer.length) {
        await reader.cancel();
        throw new Conflict("chunk too large", 413);
      }
      buffer.set(value, length);
      length += value.length;
    }
    const bytes = buffer.slice(0, length);
    if (!length || (await sha256(bytes)) !== hash) throw invalid();
    const [previous] = await db.read<{ request: string }>(
      "SELECT request FROM import_chunks WHERE ns=? AND part=?",
      a.row.id,
      index,
    );
    if (previous) {
      if (previous.request !== request) throw invalid();
      await verifySnapshot(db, a.row, a.actor);
    } else {
      if (t.bytes + length > a.row.quota)
        throw new Conflict("quota exhausted", 507);
      await db.batch([
        {
          sql: "UPDATE import_targets SET bytes=bytes+? WHERE ns=? AND digest=? AND activated IS NULL AND bytes+?<=? AND generation=(SELECT generation FROM namespaces WHERE id=?)",
          args: [length, a.row.id, t.digest, length, a.row.quota, a.row.id],
        },
        assertChanged(),
        {
          sql: "INSERT INTO import_chunks VALUES(?,?,?,?)",
          args: [a.row.id, index, request, encode(bytes)],
        },
      ]);
    }
    return c.body(null, 204);
  });
  app.post(base + "/activate", async (c) => {
    const a = c.get("access"),
      t = await target(db, a);
    const request = requestId(c);
    if (!t.manifest || t.digest !== c.req.param("digest")) throw invalid();
    if (!c.req.header("if-match"))
      throw new Conflict("condition required", 428);
    if (t.activated) {
      if (t.activated !== request) throw invalid();
      await verifySnapshot(db, a.row, a.actor);
      return c.body(null, 204);
    }
    if (
      t.generation !== a.row.generation ||
      c.req.header("if-match") !== (await publicationTag(a.row))
    )
      throw new Conflict("stale target", 412);
    const reservation = await handoff(db, a.row.id);
    const proof = c.req.header("X-Handoff-Seal");
    if (reservation) {
      if (
        !proof ||
        reservation.phase !== "prepared" ||
        reservation.side !== "target" ||
        reservation.peer !== (await digest([reservation.plan, proof]))
      )
        throw invalid();
    } else if (proof) throw invalid();
    const m: Manifest = JSON.parse(t.manifest);
    const { head, storedHead, name, writes } = await inventory(db, m).catch(
      () => {
        throw invalid();
      },
    );
    await db.batch([
      ...guard(a.row, a.actor, t.bytes),
      ...(reservation
        ? [
            {
              sql: "UPDATE handoffs SET phase='activated' WHERE ns=? AND phase='prepared' AND plan=? AND json_extract(plan,'$.head')=?",
              args: [
                a.row.id,
                reservation.plan,
                '"' + (await digest(head)) + '"',
              ],
            },
            assertChanged(),
          ]
        : []),
      {
        sql: "UPDATE import_targets SET activated=? WHERE ns=? AND digest=? AND activated IS NULL AND bytes=?",
        args: [request, a.row.id, t.digest, t.bytes],
      },
      assertChanged(),
      {
        sql: "UPDATE namespaces SET name=?,epoch=?,head=? WHERE id=?",
        args: [name, m.epoch, storedHead, a.row.id],
      },
      assertChanged(),
      ...writes,
      { sql: "DELETE FROM import_chunks WHERE ns=?", args: [a.row.id] },
      audit(a.row.id, a.actor.tokenId, "import", m.digest),
    ]);
    return c.body(null, 204);
  });
}

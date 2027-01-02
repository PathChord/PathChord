import type { Hono } from "hono";
import { fullAdmin } from "./grants.ts";
import { input, requestId } from "./http.ts";
import { canonicalize } from "./jcs.ts";
import { digest, nonce } from "./merkle.ts";
import { guard, audit } from "./storage/namespaces.ts";
import { assertChanged, type Statement } from "./storage/db.ts";
import { Conflict } from "./publication.ts";
import type { Access } from "./storage/access.ts";
import type { Database } from "./storage/db.ts";
import { publicationTag, verifySnapshot } from "./storage/publish.ts";
type Env = { Variables: { access: Access } };
export type Plan = {
  id: string;
  namespaceId: string;
  epoch: string;
  source: string;
  target: string;
  archive: string;
  head: string;
  generation: number;
};
type Request = {
  action: "prepare" | "seal" | "cancel" | "release";
  plan: Plan;
  proof?: string;
};
const path = "/namespaces/:ns/handoff";
function admin(a: Access) {
  if (!fullAdmin(a.actor)) throw new Conflict("full Admin required", 403);
  return a;
}
function origin(s: string) {
  try {
    return new URL(s).origin === s && s.startsWith("https://");
  } catch {
    return false;
  }
}
type State = {
  phase: string;
  plan: string;
  side: string;
  proof: string;
  peer: string | null;
};
export async function state(db: Database, ns: string) {
  const [row] = await db.read<State>("SELECT * FROM handoffs WHERE ns=?", ns);
  return row as State | undefined;
}
async function view(db: Database, a: Access) {
  const current = await state(db, a.row.id);
  const response = {
    version: 1,
    generation: a.row.generation,
    phase: current?.phase ?? "idle",
    ...(current
      ? {
          plan: JSON.parse(current.plan),
          side: current.side,
          commitment: await digest([current.plan, current.proof]),
          ...(current.phase === "sealed" ||
          (current.phase === "cancelled" && current.side === "target")
            ? { proof: current.proof }
            : {}),
        }
      : {}),
  };
  await verifySnapshot(db, a.row, a.actor);
  return response;
}
const conflict = () => new Conflict("invalid handoff transition", 409);
export function handoffs<P extends string>(
  app: Hono<Env, {}, P>,
  db: Database,
) {
  app.get(path, async (c) => {
    const { row, actor } = admin(c.get("access"));
    const tag = await publicationTag(row);
    await verifySnapshot(db, row, actor);
    c.header("ETag", tag);
    return c.json(await view(db, { row, actor }));
  });
  app.post(path, async (c) => {
    const a = admin(c.get("access"));
    const key = requestId(c);
    const body = await input<Request>(c, "HandoffRequest");
    const { plan } = body;
    if (
      !origin(plan.source) ||
      !origin(plan.target) ||
      plan.source === plan.target ||
      plan.namespaceId !== a.row.id
    )
      throw new Conflict("invalid origins", 400);
    const match = c.req.header("if-match");
    if (!match) throw new Conflict("condition required", 428);
    if (match !== (await publicationTag(a.row)))
      throw new Conflict("stale handoff", 412);
    const ns = a.row.id,
      wire = canonicalize(plan),
      current = await state(db, ns);
    const fingerprint = await digest({ match, body });
    const replay = [ns, a.row.epoch, a.actor.tokenId, "handoff", key];
    const [old] = await db.read<{ fingerprint: string }>(
      "SELECT fingerprint FROM receipts WHERE ns=? AND epoch=? AND actor=? AND operation=? AND request=?",
      ...replay,
    );
    if (old) {
      if (old.fingerprint !== fingerprint || current?.plan !== wire)
        throw conflict();
      return c.json(await view(db, a));
    }
    const writes: Statement[] = [];
    const [target] = await db.read<{ actor: string; request: string | null }>(
      "SELECT actor,request FROM import_targets WHERE ns=? AND activated IS NULL",
      ns,
    );
    if (target) {
      if (target.actor !== a.actor.tokenId) throw conflict();
      writes.push(...guard(a.row, a.actor));
      if (
        body.action === "prepare" &&
        body.proof &&
        !target.request &&
        (!current ||
          (current.phase === "cancelled" &&
            JSON.parse(current.plan).id !== plan.id))
      ) {
        writes.push({
          sql: "INSERT OR REPLACE INTO handoffs VALUES(?,?,'target','prepared',?,?)",
          args: [ns, wire, nonce() + nonce(), body.proof],
        });
      } else if (
        body.action === "cancel" &&
        current?.plan === wire &&
        current.phase === "prepared"
      ) {
        writes.push(
          {
            sql: "UPDATE handoffs SET phase='cancelled' WHERE ns=? AND phase='prepared'",
            args: [ns],
          },
          assertChanged(),
          { sql: "DELETE FROM import_chunks WHERE ns=?", args: [ns] },
          {
            sql: "UPDATE import_targets SET request=NULL,manifest=NULL,digest=NULL,generation=NULL,bytes=0 WHERE ns=? AND activated IS NULL",
            args: [ns],
          },
          assertChanged(),
        );
      } else throw conflict();
    } else if (body.action === "prepare") {
      if (
        current &&
        current.phase !== "cancelled" &&
        current.phase !== "activated"
      )
        throw conflict();
      if (current && JSON.parse(current.plan).id === plan.id) throw conflict();
      if (
        plan.epoch !== a.row.epoch ||
        plan.head !== match ||
        plan.generation !== a.row.generation ||
        body.proof
      )
        throw conflict();
      if (
        !(
          await db.read(
            "SELECT 1 FROM exports WHERE ns=? AND actor=? AND generation=? AND digest=?",
            ns,
            a.actor.tokenId,
            plan.generation,
            plan.archive,
          )
        ).length
      )
        throw conflict();
      writes.push(...guard(a.row, a.actor), {
        sql: "INSERT OR REPLACE INTO handoffs VALUES(?,?,'source','prepared',?,NULL)",
        args: [ns, wire, nonce() + nonce()],
      });
    } else {
      if (current?.plan !== wire || current.side !== "source") throw conflict();
      if (body.action === "seal") {
        if (
          current.phase !== "prepared" ||
          !body.proof ||
          a.row.generation !== plan.generation + 1
        )
          throw conflict();
        writes.push(
          ...guard(a.row, a.actor),
          {
            sql: "UPDATE handoffs SET phase='sealed',peer=? WHERE ns=? AND phase='prepared'",
            args: [body.proof, ns],
          },
          assertChanged(),
        );
      } else if (body.action === "release") {
        if (
          current.phase !== "sealed" ||
          !body.proof ||
          current.peer !== (await digest([wire, body.proof]))
        )
          throw conflict();
        writes.push(
          {
            sql: "UPDATE handoffs SET phase='cancelled' WHERE ns=? AND phase='sealed'",
            args: [ns],
          },
          assertChanged(),
          ...guard(a.row, a.actor),
        );
      } else if (body.action === "cancel" && current.phase === "prepared") {
        writes.push(...guard(a.row, a.actor), {
          sql: "UPDATE handoffs SET phase='cancelled' WHERE ns=?",
          args: [ns],
        });
      } else throw conflict();
    }
    writes.push(
      {
        sql: "INSERT INTO receipts VALUES(?,?,?,?,?,?,?)",
        args: [...replay, fingerprint, plan.id],
      },
      audit(ns, a.actor.tokenId, "handoff-" + body.action, plan.id),
    );
    await db.batch(writes);
    return c.json(
      await view(db, {
        ...a,
        row: { ...a.row, generation: a.row.generation + 1 },
      }),
    );
  });
}

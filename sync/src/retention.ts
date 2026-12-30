import type { Context, Hono } from "hono";
import { fullAdmin } from "./grants.ts";
import { bearer, input, requestId, uuid } from "./http.ts";
import { canonicalize } from "./jcs.ts";
import { digest, nonce } from "./merkle.ts";
import {
  maxBodyBytes,
  type Commit,
  type Publication,
  type Version,
} from "./protocol.ts";
import { Conflict } from "./publication.ts";
import type { Access } from "./storage/access.ts";
import type { Database, Statement } from "./storage/db.ts";
import {
  audit,
  guard,
  verifier,
  type NamespaceRow,
} from "./storage/namespaces.ts";
import { verifySnapshot } from "./storage/publish.ts";
import { cleanup, policy, type Policy } from "./storage/retention.ts";

type Env = { Variables: { access: Access } };
function admin(c: Context<Env>) {
  const a = c.get("access");
  if (!fullAdmin(a.actor)) throw new Conflict("full Admin required", 403);
  return a;
}

type Plan<T> = { changes: Statement[]; result: T };
// Make retries return the originally committed count or acknowledgement.
// Even the pruning cursor and quota credit belong to this transaction.
async function mutate<T>(
  db: Database,
  c: Context<Env>,
  a: Access | undefined,
  operation: string,
  target: string,
  body: unknown,
  plan: () => Promise<Plan<T>>,
) {
  const ns = a?.row.id ?? "",
    actor = a?.actor.tokenId ?? "root";
  const key = [ns, a?.row.epoch ?? "", actor, operation, requestId(c)];
  const fingerprint = await digest({ target, body });
  const [receipt] = await db.read<{ fingerprint: string; result: string }>(
    "SELECT fingerprint,result FROM receipts WHERE ns=? AND epoch=? AND actor=? AND operation=? AND request=?",
    ...key,
  );
  if (receipt) {
    if (a) await verifySnapshot(db, a.row, a.actor);
    if (fingerprint !== receipt.fingerprint)
      throw new Conflict("request ID reused", 409);
    return JSON.parse(receipt.result) as T;
  }
  const { changes, result } = await plan();
  await db.batch([
    ...(a ? guard(a.row, a.actor) : []),
    ...changes,
    {
      sql: "INSERT INTO receipts VALUES(?,?,?,?,?,?,?)",
      args: [...key, fingerprint, canonicalize(result)],
    },
    audit(ns, actor, operation, target),
  ]);
  return result;
}

const tag = async (ns: string, settings: Awaited<ReturnType<typeof policy>>) =>
  '"' +
  (await digest({
    ns,
    policy: settings.value,
    inherited: settings.inherited,
  })) +
  '"';

async function publication(
  db: Database,
  row: NamespaceRow,
  id: string,
  revision: number,
) {
  if (!uuid.test(id) || !Number.isSafeInteger(revision) || revision < 1)
    throw new Conflict("invalid version", 400);
  const [record] = await db.read<{ body: string }>(
    "SELECT body FROM publications WHERE ns=? AND epoch=? AND revision=?",
    row.id,
    row.epoch,
    revision,
  );
  if (!record) throw new Conflict("unknown revision", 404);
  const body: Publication & { pruned?: boolean } = JSON.parse(record.body);
  const selected = body.commit.changes.find((ch) => ch.resourceId === id);
  if (!selected) throw new Conflict("unknown resource", 404);
  if (body.pruned) throw new Conflict("history unavailable", 410);
  return body.commit.changes.filter((ch) => ch.groupId === selected.groupId);
}

// The response is an unsigned draft, never a publication. Rebase the entire
// atomic group onto current heads, including explicit tombstones. A later
// writer still has to pass all normal conditional publication checks.
async function restore(
  db: Database,
  a: Access,
  id: string,
  revision: number,
): Promise<Commit> {
  const { row, actor } = a;
  const group = await publication(db, row, id, revision);
  const current = await db.read<{
    id: string;
    revision: number;
    operation: string;
  }>(
    `
 SELECT id,revision,json_extract(change,'$.operation') operation FROM resources
 WHERE ns=? AND epoch=? AND id IN (SELECT value FROM json_each(?))`,
    row.id,
    row.epoch,
    JSON.stringify(group.map((ch) => ch.resourceId)),
  );
  const heads = new Map(current.map((h) => [h.id, h]));
  const groupId = crypto.randomUUID();
  const draft: Commit = {
    namespaceId: row.id,
    epoch: row.epoch,
    commitId: crypto.randomUUID(),
    signatures: [],
    changes: group.map((ch) => {
      const head = heads.get(ch.resourceId);
      if (!head || ch.operation === "delete")
        throw new Conflict("ineligible group", 409);
      return {
        ...ch,
        groupId,
        nonce: nonce(),
        base: { revision: head.revision },
        operation: head.operation === "delete" ? "restore" : "update",
      };
    }),
  };
  if (new TextEncoder().encode(canonicalize(draft)).length > maxBodyBytes)
    throw new Conflict("draft too large", 413);
  await verifySnapshot(db, row, actor);
  return draft;
}

export function retention<P extends string>(
  app: Hono<Env, {}, P>,
  db: Database,
  rootDigest: Promise<string>,
) {
  const authority = async (c: Context<Env>, root: boolean) => {
    if (!root) return admin(c);
    if ((await verifier(bearer(c))) !== (await rootDigest))
      throw new Conflict("Root required", 401);
  };
  for (const path of ["/retention", "/namespaces/:ns/retention"] as const) {
    const root = path === "/retention";
    app.get(path, async (c) => {
      const a = await authority(c, root);
      const ns = a?.row.id ?? "";
      const settings = await policy(db, ns);
      c.header("ETag", await tag(ns, settings));
      if (!a) return c.json(settings.value);
      const pins = await db.read<{ revision: number }>(
        "SELECT revision FROM pins WHERE ns=? AND epoch=? ORDER BY revision",
        ns,
        a.row.epoch,
      );
      await verifySnapshot(db, a.row, a.actor);
      return c.json({
        ...settings.value,
        inherited: settings.inherited,
        pins: pins.map((p) => p.revision),
      });
    });
    app.put(path, async (c) => {
      const a = await authority(c, root);
      const ns = a?.row.id ?? "";
      const body = await input<Policy>(c, "Retention");
      await mutate(db, c, a, "retention", ns, body, async () => {
        const settings = await policy(db, ns);
        const match = c.req.header("if-match");
        if (!match) throw new Conflict("If-Match required", 428);
        if (match !== (await tag(ns, settings)))
          throw new Conflict("policy changed");
        return {
          changes: [
            settings.guard,
            {
              sql: "INSERT INTO policies(ns,retention) VALUES(?,?) ON CONFLICT(ns) DO UPDATE SET retention=excluded.retention",
              args: [ns, canonicalize(body)],
            },
          ],
          result: null,
        };
      });
      return c.body(null, 204);
    });
  }
  app.put("/namespaces/:ns/resources/:resourceId/pins", async (c) => {
    const a = admin(c);
    const id = c.req.param("resourceId")!;
    const body = await input<{ version: Version; pinned: boolean }>(
      c,
      "RevisionPin",
    );
    const { namespaceId, epoch, revision } = body.version;
    if (namespaceId !== a.row.id || epoch !== a.row.epoch)
      throw new Conflict("wrong scope", 409);
    await mutate(db, c, a, "pin", id, body, async () => {
      await publication(db, a.row, id, revision);
      return {
        changes: [
          {
            sql: body.pinned
              ? "INSERT INTO pins(ns,epoch,revision) VALUES(?,?,?) ON CONFLICT DO NOTHING"
              : "DELETE FROM pins WHERE ns=? AND epoch=? AND revision=?",
            args: [namespaceId, epoch, revision],
          },
        ],
        result: null,
      };
    });
    return c.body(null, 204);
  });
  app.post("/namespaces/:ns/retention/cleanup", async (c) => {
    const a = admin(c);
    return c.json(
      await mutate(db, c, a, "cleanup", a.row.epoch, null, () =>
        cleanup(db, a.row),
      ),
    );
  });
  app.get(
    "/namespaces/:ns/resources/:resourceId/revisions/:revision/restore",
    async (c) => {
      const a = admin(c);
      const revision = c.req.param("revision")!;
      if (!/^[1-9][0-9]{0,15}$/.test(revision))
        throw new Conflict("invalid revision", 400);
      return c.json(
        await restore(db, a, c.req.param("resourceId")!, Number(revision)),
      );
    },
  );
}

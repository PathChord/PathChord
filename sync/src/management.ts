// Caller installs this module after Namespace authentication. All returned
// inventories and mutation previews are scoped to that authorization snapshot.
import type { Context, Hono } from "hono";
import {
  active,
  canManage,
  fullAdmin,
  narrow,
  revocationPlan,
  type Grant,
  type InvitationInfo,
  type TokenInfo,
  type Selector,
} from "./grants.ts";
import { input, requestId, uuid } from "./http.ts";
import { digest } from "./merkle.ts";
import { Conflict, type Head } from "./publication.ts";
import { publicationTag } from "./storage/publish.ts";
import { maxBodyBytes } from "./protocol.ts";
import type { Access } from "./storage/access.ts";
import type { Database, Statement } from "./storage/db.ts";
import { audit, guard } from "./storage/namespaces.ts";

type Env = { Variables: { access: Access } };
type Invitation = InvitationInfo & {
  originalClass: "dependent" | "independent";
};
// Persist an effective empty intersection as null. The inventory returns the
// last declared selector in this case; an omitted selector would imply full scope.
type StoredToken = TokenInfo & { declaredScope?: Selector };
type Action = "freeze" | "revoke-token" | "change-grant" | "cancel-invitation";

function admin(c: Context<Env>) {
  const a = c.get("access");
  if (a.row.id !== c.req.param("ns")) throw new Conflict("not found", 404);
  if (!active(a.actor, Date.now()) || a.actor.grant.permission !== "admin")
    throw new Conflict("denied", 403);
  return a;
}

function idOf(id: string | undefined) {
  if (!id || !uuid.test(id)) throw new Conflict("not found", 404);
  return id;
}

async function snapshot(db: Database, a: Access) {
  const { row, actor } = a;
  const [current] = await db.read(
    "SELECT 1 FROM namespaces WHERE id=? AND epoch=? AND generation=?",
    row.id,
    row.epoch,
    row.generation,
  );
  if (!current || !active(actor, Date.now()))
    throw new Conflict("authorization changed", 412);
}

async function inventory<T>(
  db: Database,
  ns: string,
  table: "tokens" | "invitations",
) {
  const rows = await db.read<{ info: string }>(
    `SELECT info FROM ${table} WHERE ns=? ORDER BY id`,
    ns,
  );
  return rows.map(({ info }) => JSON.parse(info) as T);
}

function canManageInvite(actor: TokenInfo, item: Invitation, now: number) {
  return canManage(
    actor,
    {
      issuerId: item.issuerId,
      tokenId: item.invitationId,
      grant: item.request.grant,
      dependency: item.originalClass,
      state: "active",
    },
    now,
  );
}

function tokenView(
  token: StoredToken,
  now: number,
): TokenInfo & { emptyScope?: true } {
  const { declaredScope, ...info } = token;
  if (info.state === "active" && !active(info, now)) info.state = "expired";
  if (info.grant.scope === null) {
    if (!declaredScope) throw new Error("invalid stored scope");
    return {
      ...info,
      grant: { ...info.grant, scope: declaredScope },
      emptyScope: true,
    };
  }
  return info;
}

function invitationView(item: Invitation, now: number): InvitationInfo {
  const { request, issuerId, invitationId, state } = item;
  return {
    request,
    issuerId,
    invitationId,
    state:
      state === "pending" && Date.parse(request.expiresAt) <= now
        ? "expired"
        : state,
  };
}

async function viewTag(a: Access, view: unknown) {
  const { id, epoch, generation } = a.row;
  return digest({
    namespaceId: id,
    epoch,
    generation,
    actor: a.actor.tokenId,
    view,
  });
}

async function list(
  c: Context<Env>,
  db: Database,
  table: "tokens" | "invitations",
) {
  const a = admin(c);
  const size = c.req.query("limit") ?? "50";
  if (!/^(?:[1-9]\d?|100)$/.test(size)) throw new Conflict("bad limit", 400);
  const limit = Number(size);
  const cursor = c.req.query("cursor");
  const tag = await viewTag(a, table);
  let after = "";
  if (cursor !== undefined) {
    const parts = cursor.split(".");
    if (
      parts.length !== 2 ||
      !uuid.test(parts[1]) ||
      parts[0] !== (await digest([tag, parts[1]]))
    ) {
      throw new Conflict("cursor expired", 410);
    }
    after = parts[1];
  }
  const items: (TokenInfo | InvitationInfo)[] = [];
  let bytes = 512;
  let last = "";
  let nextCursor: string | null = null;
  const encoder = new TextEncoder();
  // Limit each read even when a small number of grants contain large
  // selectors. A cursor references only the last disclosed item.
  const args = fullAdmin(a.actor) ? [] : [a.actor.tokenId];
  const source = args.length ? "AND json_extract(info,'$.issuerId')=?" : "";
  scan: for (;;) {
    const rows = await db.read<{ id: string; info: string }>(
      `SELECT id,info FROM ${table} WHERE ns=? AND id>? ${source} ORDER BY id LIMIT 8`,
      a.row.id,
      after,
      ...args,
    );
    for (const row of rows) {
      after = row.id;
      const now = Date.now();
      let item: TokenInfo | InvitationInfo;
      if (table === "tokens") {
        const token: StoredToken = JSON.parse(row.info);
        if (!canManage(a.actor, token, now)) continue;
        item = tokenView(token, now);
      } else {
        const invitation: Invitation = JSON.parse(row.info);
        if (!canManageInvite(a.actor, invitation, now)) continue;
        item = invitationView(invitation, now);
      }
      bytes += encoder.encode(JSON.stringify(item)).length + 1;
      if (items.length === limit || bytes > maxBodyBytes) {
        if (!items.length) throw new Conflict("entry too large", 413);
        nextCursor = (await digest([tag, last])) + "." + last;
        break scan;
      }
      items.push(item);
      last = row.id;
    }
    if (rows.length < 8) break;
  }
  await snapshot(db, a);
  return c.json({
    namespaceId: a.row.id,
    epoch: a.row.epoch,
    items,
    nextCursor,
  });
}

async function preview(c: Context<Env>, db: Database, a: Access, id: string) {
  const cascade = c.req.query("cascade") ?? "dependent";
  if (cascade !== "dependent" && cascade !== "historical")
    throw new Conflict("bad cascade", 400);
  const tokens = await inventory<StoredToken>(db, a.row.id, "tokens");
  const invitations = await inventory<Invitation>(db, a.row.id, "invitations");
  const now = Date.now();
  const target = tokens.find((t) => t.tokenId === id);
  if (!target || !canManage(a.actor, target, now))
    throw new Conflict("not found", 404);
  const plan = revocationPlan(a.actor, id, tokens, invitations, cascade, now);
  const etag =
    '"' +
    (await viewTag(a, {
      id,
      cascade,
      tokens: plan.tokenIds,
      invitations: plan.invitationIds,
    })) +
    '"';
  await snapshot(db, a);
  return { tokens, plan, etag };
}

// Check prior delivery only after reauthorizing the current actor and target.
// If-Match applies to fresh writes, never to a previously committed request.
async function mutation(
  c: Context<Env>,
  db: Database,
  a: Access,
  action: Action,
  id: string,
  body: unknown,
) {
  const request = requestId(c);
  const { row, actor } = a;
  const key = [row.id, row.epoch, actor.tokenId, action, request];
  const fingerprint = await digest({ id, body });
  const [receipt] = await db.read<{ fingerprint: string }>(
    "SELECT fingerprint FROM receipts WHERE ns=? AND epoch=? AND actor=? AND operation=? AND request=?",
    ...key,
  );
  if (receipt) {
    await snapshot(db, a);
    if (receipt.fingerprint !== fingerprint)
      throw new Conflict("request ID reused", 409);
    return null;
  }
  return async (etag: string | undefined, changes: Statement[]) => {
    if (etag) {
      if (!c.req.header("if-match"))
        throw new Conflict("preview required", 428);
      if (c.req.header("if-match") !== etag)
        throw new Conflict("stale preview", 412);
    }
    await db.batch([
      ...guard(row, actor),
      ...changes,
      {
        sql: "INSERT INTO receipts VALUES (?,?,?,?,?,?,?)",
        args: [...key, fingerprint, id],
      },
      audit(row.id, actor.tokenId, action, id),
    ]);
  };
}

export function management<P extends string>(
  app: Hono<Env, {}, P>,
  db: Database,
) {
  const base = "/namespaces/:ns";
  app.post(base + "/freeze", async (c) => {
    const a = admin(c);
    if (!fullAdmin(a.actor)) throw new Conflict("full Admin required", 403);
    const body = await input<{ epoch: string }>(c, "Freeze");
    const { row } = a;
    const head: Head = JSON.parse(row.head);
    if (body.epoch !== row.epoch || !head.checkpoint)
      throw new Conflict("signed Epoch required", 409);
    if (!c.req.header("if-match")) throw new Conflict("preview required", 428);
    const commit = await mutation(c, db, a, "freeze", row.id, body);
    if (commit) {
      if (head.frozen) throw new Conflict("frozen", 409);
      await commit(await publicationTag(row), [
        {
          sql: "UPDATE namespaces SET head=? WHERE id=?",
          args: [JSON.stringify({ ...head, frozen: true }), row.id],
        },
      ]);
    }
    return c.body(null, 204);
  });
  app.get(base + "/tokens", (c) => list(c, db, "tokens"));
  app.get(base + "/invitations", (c) => list(c, db, "invitations"));
  const token = "/namespaces/:ns/tokens/:tokenId";
  app.get("/namespaces/:ns/tokens/:tokenId/impact", async (c) => {
    const a = admin(c);
    const { plan, etag } = await preview(
      c,
      db,
      a,
      idOf(c.req.param("tokenId")),
    );
    c.header("ETag", etag);
    return c.json(plan.impact);
  });

  app.delete(token, async (c) => {
    const a = admin(c);
    const id = idOf(c.req.param("tokenId"));
    const { plan, etag } = await preview(c, db, a, id);
    const commit = await mutation(c, db, a, "revoke-token", id, {
      cascade: plan.impact.cascade,
    });
    if (commit) {
      const changes: Statement[] = [];
      for (const [table, state, ids] of [
        ["tokens", "revoked", plan.tokenIds],
        ["invitations", "cancelled", plan.invitationIds],
      ] as const) {
        if (!ids.length) continue;
        changes.push({
          sql: `UPDATE ${table} SET info=json_set(info,'$.state',?) WHERE ns=? AND id IN (SELECT value FROM json_each(?))`,
          args: [state, a.row.id, JSON.stringify(ids)],
        });
        for (const affected of ids)
          changes.push(
            audit(
              a.row.id,
              a.actor.tokenId,
              `${state}-${plan.impact.cascade}`,
              affected,
            ),
          );
      }
      await commit(etag, changes);
    }
    return c.body(null, 204);
  });

  app.patch(token, async (c) => {
    const a = admin(c);
    if (!fullAdmin(a.actor)) throw new Conflict("denied", 403);
    const id = idOf(c.req.param("tokenId"));
    const grant = await input<Grant>(c, "Grant");
    const { tokens, etag } = await preview(c, db, a, id);
    const commit = await mutation(c, db, a, "change-grant", id, grant);
    if (commit) {
      const updates = narrow(a.actor, id, grant, tokens, new Map(), Date.now());
      const changes: Statement[] = [];
      for (const item of tokens) {
        const next = updates.get(item.tokenId);
        if (!next) continue;
        const declaredScope =
          next.scope === null
            ? (item.declaredScope ?? item.grant.scope)
            : undefined;
        changes.push(
          {
            sql: "UPDATE tokens SET info=? WHERE ns=? AND id=?",
            args: [
              JSON.stringify({ ...item, grant: next, declaredScope }),
              a.row.id,
              item.tokenId,
            ],
          },
          audit(a.row.id, a.actor.tokenId, "narrow", item.tokenId),
        );
      }
      await commit(etag, changes);
    }
    return c.body(null, 204);
  });

  app.delete("/namespaces/:ns/invitations/:invitationId", async (c) => {
    const a = admin(c);
    const id = idOf(c.req.param("invitationId"));
    const [item] = await db.read<{ info: string }>(
      "SELECT info FROM invitations WHERE ns=? AND id=?",
      a.row.id,
      id,
    );
    const invitation: Invitation | undefined = item && JSON.parse(item.info);
    if (!invitation || !canManageInvite(a.actor, invitation, Date.now()))
      throw new Conflict("not found", 404);
    const commit = await mutation(c, db, a, "cancel-invitation", id, {});
    if (commit) {
      if (invitationView(invitation, Date.now()).state !== "pending")
        throw new Conflict("not pending", 409);
      await commit(undefined, [
        {
          sql: "UPDATE invitations SET info=json_set(info,'$.state','cancelled') WHERE ns=? AND id=?",
          args: [a.row.id, id],
        },
      ]);
    }
    return c.body(null, 204);
  });
}

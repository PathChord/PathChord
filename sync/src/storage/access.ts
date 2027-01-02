import {
  active,
  delegate,
  fullAdmin,
  invite,
  redeem,
  type Grant,
  type NewInvitation,
  type TokenInfo,
  type InvitationInfo,
} from "../grants.ts";
import { digest } from "../merkle.ts";
import { Conflict } from "../publication.ts";
import {
  audit,
  guard,
  issue,
  secret,
  verifier,
  type NamespaceRow,
} from "./namespaces.ts";
import { assertChanged, type Database, type Statement } from "./db.ts";

export type Access = { row: NamespaceRow; actor: TokenInfo };
export async function authenticate(
  db: Database,
  ns: string,
  bearer: string,
): Promise<Access> {
  const [result] = await db.read<NamespaceRow & { info: string }>(
    "SELECT n.*,t.info FROM namespaces n JOIN tokens t ON n.id=t.ns WHERE n.id=? AND t.verifier=? AND NOT EXISTS(SELECT 1 FROM retirements WHERE ns=n.id)",
    ns,
    await verifier(bearer),
  );
  if (!result) throw new Conflict("invalid token", 401);
  const { info, ...row } = result;
  const actor: TokenInfo = JSON.parse(info);
  if (!active(actor, Date.now())) throw new Conflict("invalid token", 401);
  return { actor, row };
}

function allowed<T>(fn: () => T) {
  try {
    return fn();
  } catch {
    throw new Conflict("denied", 403);
  }
}
async function issuance(
  db: Database,
  a: Access,
  request: string,
  operation: string,
  content: unknown,
  id: string,
  changes: Statement[],
) {
  const { row, actor } = a;
  await db.batch([
    ...guard(row, actor),
    ...changes,
    {
      sql: "INSERT INTO receipts VALUES(?,?,?,?,?,?,?)",
      args: [
        row.id,
        row.epoch,
        actor.tokenId,
        operation,
        request,
        await digest(content),
        id,
      ],
    },
    audit(row.id, actor.tokenId, operation, id),
  ]);
}
export async function issueDevice(
  db: Database,
  a: Access,
  request: string,
  grant: Grant,
) {
  const info = allowed(() => delegate(a.actor, grant, Date.now()));
  const { insert, response } = await issue(a.row.id, info);
  await issuance(db, a, request, "issue", grant, info.tokenId, [insert]);
  return response;
}

export async function issueInvite(
  db: Database,
  a: Access,
  request: string,
  payload: NewInvitation,
) {
  const info = allowed(() => invite(a.actor, payload, Date.now()));
  const value = secret();
  const record = {
    ...info,
    originalClass: fullAdmin(a.actor) ? "independent" : "dependent",
  };
  const insert = {
    sql: "INSERT INTO invitations VALUES(?,?,?,?)",
    args: [
      a.row.id,
      info.invitationId,
      await verifier(value),
      JSON.stringify(record),
    ],
  };
  await issuance(db, a, request, "invite", payload, info.invitationId, [
    insert,
  ]);
  return { info, secret: value, baseline: "unverified" as const };
}

type Redemption = { namespaceId: string; invitationId: string; secret: string };
export async function exchange(
  db: Database,
  request: string,
  payload: Redemption,
) {
  const { namespaceId: ns, invitationId: id } = payload;
  const [record] = await db.read<
    NamespaceRow & { invitation: string; issuer: string }
  >(
    `SELECT n.*,i.info invitation,t.info issuer FROM namespaces n
   JOIN invitations i ON n.id=i.ns JOIN tokens t ON t.ns=n.id AND t.id=json_extract(i.info,'$.issuerId')
   WHERE n.id=? AND NOT EXISTS(SELECT 1 FROM retirements WHERE ns=n.id) AND i.id=? AND i.verifier=?`,
    ns,
    id,
    await verifier(payload.secret),
  );
  if (!record) throw new Conflict("denied", 403);
  const { issuer, invitation, ...row } = record;
  const actor: TokenInfo = JSON.parse(issuer);
  const info: InvitationInfo & { originalClass: "dependent" | "independent" } =
    JSON.parse(invitation);
  const child = allowed(() =>
    redeem(actor, info, Date.now(), info.originalClass),
  );
  const { insert, response } = await issue(ns, child);
  const expires = Math.min(
    Date.parse(info.request.expiresAt),
    child.grant.expiresAt === null
      ? Infinity
      : Date.parse(child.grant.expiresAt),
  );
  const consume = {
    sql: `UPDATE invitations SET info=json_set(info,'$.state','redeemed') WHERE ns=? AND id=? AND json_extract(info,'$.state')='pending' AND (julianday('now')-2440587.5)*86400000 < ?`,
    args: [ns, id, expires],
  };
  await issuance(db, { row, actor }, request, "redeem", { id }, child.tokenId, [
    consume,
    assertChanged(),
    insert,
  ]);
  return response;
}

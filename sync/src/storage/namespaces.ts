import { digest } from "../merkle.ts";
import { Conflict, type Head } from "../publication.ts";
import { assertChanged, type Database, type Statement } from "./db.ts";
import type { TokenInfo } from "../grants.ts";

export type NamespaceRow = {
  id: string;
  epoch: string;
  name: string;
  head: string;
  generation: number;
  quota: number;
  used: number;
};
export function describe(row: NamespaceRow) {
  const head: Head = JSON.parse(row.head);
  return {
    namespaceId: row.id,
    name: row.name,
    epoch: row.epoch,
    mode: head.checkpoint ? "signed" : "unsigned",
    frozen: head.frozen,
  };
}
export const secret = () =>
  btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
export const verifier = (token: string) =>
  digest({ purpose: "pathchord-sync-token-v1", token });

export function audit(
  ns: string,
  actor: string,
  operation: string,
  target: string,
): Statement {
  return {
    sql: "INSERT INTO audit(ns,actor,operation,target,recorded) VALUES(?,?,?,?,?)",
    args: [ns, actor, operation, target, Date.now()],
  };
}

export async function issue(ns: string, info: TokenInfo) {
  const token = secret();
  const insert = {
    sql: "INSERT INTO tokens(ns,id,verifier,info) VALUES(?,?,?,?)",
    args: [ns, info.tokenId, await verifier(token), JSON.stringify(info)],
  };
  return { insert, response: { info, token } };
}

export async function createNamespace(
  db: Database,
  input: { name: string; namespaceId?: string; quotaBytes?: number },
  request: string,
  reserveForImport = false,
) {
  const id = input.namespaceId ?? crypto.randomUUID();
  const epoch = crypto.randomUUID();
  const head: Head = {
    namespaceId: id,
    epoch,
    revision: 0,
    checkpoint: null,
    digest: null,
    frozen: false,
  };
  const quota = input.quotaBytes ?? 100 * 1024 * 1024;
  const row = {
    id,
    name: input.name,
    epoch,
    head: JSON.stringify(head),
    quota,
    generation: 0,
    used: 0,
  };
  const { insert, response } = await issue(id, {
    tokenId: crypto.randomUUID(),
    state: "active",
    grant: { name: "initial admin", permission: "admin", expiresAt: null },
  });
  // Credential-bearing replies are never replayed. Only the non-secret IDs are
  // retained so the operator can revoke a lost grant.
  await db.batch([
    {
      sql: "INSERT INTO receipts VALUES ('','','root','create',?,?,?)",
      args: [request, await digest(input), id],
    },
    {
      sql: "INSERT INTO namespaces(id,epoch,name,head,quota) VALUES (?,?,?,?,?)",
      args: [id, epoch, row.name, row.head, quota],
    },
    insert,
    audit(id, "root", "create", response.info.tokenId),
    ...(reserveForImport
      ? [
          {
            sql: "INSERT INTO import_targets(ns,actor) VALUES(?,?)",
            args: [id, response.info.tokenId],
          },
        ]
      : []),
  ]);
  return { namespace: describe(row), admin: response };
}

// All grant, publication and invitation mutations use the same generation.
// Check the actor deadline again in SQL, even if nothing else has changed.
export function guard(
  row: NamespaceRow,
  actor: TokenInfo,
  bytes = 0,
): Statement[] {
  if (bytes > 0 && row.used + bytes > row.quota)
    throw new Conflict("quota exhausted", 507);
  if ((JSON.parse(row.head) as Head).frozen) throw new Conflict("frozen", 409);
  const deadline =
    actor.grant.expiresAt === null
      ? Number.MAX_SAFE_INTEGER
      : Date.parse(actor.grant.expiresAt);
  return [
    {
      sql: `UPDATE namespaces SET generation=generation+1, used=used+?
   WHERE id=? AND epoch=? AND generation=? AND NOT EXISTS(SELECT 1 FROM retirements WHERE ns=namespaces.id) AND (?<=0 OR used+?<=quota) AND used+?>=0
   AND (julianday('now')-2440587.5)*86400000 < ?`,
      args: [
        bytes,
        row.id,
        row.epoch,
        row.generation,
        bytes,
        bytes,
        bytes,
        deadline,
      ],
    },
    assertChanged(),
  ];
}

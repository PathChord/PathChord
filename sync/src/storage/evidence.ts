import { checkpointStatement, digest } from "../merkle.ts";
import { Conflict } from "../publication.ts";
import type { Publication } from "../protocol.ts";
import { assertChanged, type Database, type Statement } from "./db.ts";
import type { NamespaceRow } from "./namespaces.ts";

export const reserveBytes = 256 * 1024;
const maxReservedPublication = 64 * 1024;

export async function directoryHead(db: Database, ns: string) {
  const [last] = await db.read<{ position: number; digest: string }>(
    "SELECT position,digest FROM denials WHERE ns=? ORDER BY position DESC LIMIT 1",
    ns,
  );
  return last ?? { position: 0, digest: await digest([]) };
}

// A repair may skip a structurally sound but untrusted tip. Require the
// referenced predecessor to exist, never decide which signature is trusted.
export async function evidenceWrites(db: Database, body: Publication) {
  const { commit, candidate: version, checkpoint } = body;
  const { namespaceId, epoch, revision } = version;
  const { repair, revocation, commitId } = commit;
  const writes: Statement[] = [];
  if (repair) {
    const [prior] = await db.read<{ body: string }>(
      "SELECT body FROM publications WHERE ns=? AND epoch=? AND revision=?",
      namespaceId,
      epoch,
      repair.parentRevision,
    );
    const parent = prior && (JSON.parse(prior.body) as Publication).checkpoint;
    if (
      !parent ||
      parent.namespaceId !== namespaceId ||
      parent.epoch !== epoch ||
      parent.revision !== repair.parentRevision ||
      (await digest(checkpointStatement(parent))) !== repair.parentDigest
    )
      throw new Conflict("missing recovery parent");
  }
  if (!revocation && !checkpoint) return writes;
  const directory = await directoryHead(db, namespaceId);
  if (revocation) {
    directory.position++;
    directory.digest = await digest({
      previous: directory.digest,
      version,
      commitId,
      revocation,
    });
    writes.push({
      sql: "INSERT INTO denials(ns,epoch,revision,position,digest) VALUES(?,?,?,?,?)",
      args: [
        namespaceId,
        epoch,
        revision,
        directory.position,
        directory.digest,
      ],
    });
  }
  if (
    checkpoint &&
    (checkpoint.revocationVersion !== directory.position ||
      checkpoint.revocationDigest !== directory.digest)
  )
    throw new Conflict("revocation directory changed");
  return writes;
}

// The Namespace generation CAS guards the capacity snapshot too. SQL checks
// the live balance before charging the entire publication to the reserve.
export async function reserve(
  db: Database,
  row: NamespaceRow,
  bytes: number,
): Promise<Statement[]> {
  const [balance] = await db.read<{ capacity: number; used: number }>(
    "SELECT capacity,used FROM emergency WHERE ns=?",
    row.id,
  );
  const charge = bytes + 1024; // receipt, directory index and audit allowance
  if (
    bytes > maxReservedPublication ||
    charge > (balance?.capacity ?? reserveBytes) - (balance?.used ?? 0)
  )
    throw new Conflict("emergency quota exhausted", 507);
  return [
    {
      sql: "INSERT INTO emergency(ns,capacity,used) VALUES(?,?,0) ON CONFLICT(ns) DO NOTHING",
      args: [row.id, reserveBytes],
    },
    {
      sql: "UPDATE emergency SET used=used+? WHERE ns=? AND used+?<=capacity",
      args: [charge, row.id, charge],
    },
    assertChanged(),
  ];
}

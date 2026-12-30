// Pure preconditions. Storage must compare its snapshot again inside the
// transaction that stores the publication and its receipt.
import { canonicalize } from "./jcs.ts";
import { checkpointStatement, commitStatement, digest } from "./merkle.ts";
import {
  sameScope,
  type Commit,
  type Genesis,
  type Publication,
  type Version,
} from "./protocol.ts";

export class Conflict extends Error {
  readonly status: number;
  constructor(message: string, status = 412) {
    super(message);
    this.status = status;
  }
}

export type Head = Version & {
  digest: string | null;
  checkpoint: string | null;
  frozen: boolean;
};
export type ResourceHead = {
  revision: number;
  commitId: string;
  deleted: boolean;
};
export type Receipt = Version & { commitId: string; digest: string };
export type Snapshot = {
  head: Head;
  resources: ReadonlyMap<string, ResourceHead>;
  receipt?: Receipt;
};

export function candidate(head: Head): Version {
  if (head.frozen) throw new Conflict("frozen Namespace", 409);
  if (
    !Number.isSafeInteger(head.revision) ||
    head.revision < 0 ||
    head.revision === Number.MAX_SAFE_INTEGER
  )
    throw new Conflict("invalid or exhausted revision", 409);
  return {
    namespaceId: head.namespaceId,
    epoch: head.epoch,
    revision: head.revision + 1,
  };
}
export function checkBases(commit: Commit, resources: Snapshot["resources"]) {
  const seen = new Set<string>();
  for (const change of commit.changes) {
    const { resourceId, operation, base, content } = change;
    if (seen.has(resourceId)) throw new Conflict("duplicate resource", 409);
    seen.add(resourceId);
    const current = resources.get(resourceId);
    if ((operation === "delete") !== (content === null))
      throw new Conflict("invalid change payload", 400);
    if (operation === "create") {
      if (current || base !== null)
        throw new Conflict("resource has a predecessor");
    } else {
      if (!current || !base || current.deleted !== (operation === "restore"))
        throw new Conflict("missing or ineligible predecessor");
      if (
        "commitId" in base
          ? base.commitId === commit.commitId ||
            current.commitId !== base.commitId
          : current.revision !== base.revision
      )
        throw new Conflict("stale resource base");
    }
  }
}

export function genesisBaseline(head: Head): Genesis["previous"] {
  if (head.revision === 0 && head.digest === null) return null;
  if (head.revision <= 0 || !head.digest)
    throw new Conflict("invalid prior head");
  return { revision: head.revision, digest: head.digest };
}

// Only match the declared SSH public blob to its claimed SSHSIG key ID.
// The server cannot verify a signer's identity or approve its signatures.
async function keyId(key: string) {
  const [algorithm, blob, comment] = key.split(" ");
  try {
    const raw = atob(blob);
    if (
      comment !== undefined ||
      btoa(raw) !== blob ||
      !raw.startsWith(
        String.fromCharCode(0, 0, 0, algorithm.length) + algorithm,
      )
    )
      throw new Error();
    const hash = await crypto.subtle.digest(
      "SHA-256",
      Uint8Array.from(raw, (ch) => ch.charCodeAt(0)),
    );
    return (
      "SHA256:" +
      btoa(String.fromCharCode(...new Uint8Array(hash))).replace(/=+$/, "")
    );
  } catch {
    throw new Conflict("invalid public key", 400);
  }
}

// Call after validating schema, grant scope and request size. The storage host
// does not attest to signer trust. Recovery has different preconditions.
export async function planPublication(
  snapshot: Snapshot,
  body: Publication,
  fullAdmin: boolean,
) {
  const { head, resources, receipt } = snapshot;
  const { operation, commit, checkpoint } = body;
  if (!sameScope(head, body.candidate) || !sameScope(head, commit))
    throw new Conflict("destination changed");
  if ((operation === "recover") !== !!commit.repair)
    throw new Conflict("recovery requires explicit evidence", 409);
  if (
    (operation === "genesis" || operation === "recover" || commit.authority) &&
    !fullAdmin
  )
    throw new Conflict("full Admin required", 403);
  const fingerprint = await digest(body);
  if (receipt) {
    if (
      !sameScope(head, receipt) ||
      receipt.commitId !== commit.commitId ||
      receipt.digest !== fingerprint
    )
      throw new Conflict("publication ID reused", 409);
    return { replay: true as const, receipt };
  }
  const version = candidate(head);
  if (body.candidate.revision !== version.revision)
    throw new Conflict("stale revision");
  if (operation === "genesis") {
    if (
      head.checkpoint !== null ||
      !commit.genesis ||
      !checkpoint?.genesis ||
      canonicalize(commit.genesis) !== canonicalize(checkpoint.genesis) ||
      canonicalize(commit.genesis.previous) !==
        canonicalize(genesisBaseline(head))
    )
      throw new Conflict("invalid initialization baseline");
    const owner = await keyId(commit.genesis.owner);
    const algorithm = commit.genesis.owner.split(" ")[0];
    const claimsOwner = (s: Commit["signatures"][number]) =>
      s.keyId === owner &&
      (algorithm === "ssh-rsa"
        ? ["rsa-sha2-256", "rsa-sha2-512"].includes(s.algorithm)
        : s.algorithm === algorithm);
    if (
      commit.genesis.recoveryKey !== null &&
      (await keyId(commit.genesis.recoveryKey)) === owner
    )
      throw new Conflict("duplicate root", 400);
    if (
      !commit.signatures.some(
        (s) => s.purpose === "commit" && claimsOwner(s),
      ) ||
      !checkpoint.signatures.some(
        (s) => s.purpose === "checkpoint" && claimsOwner(s),
      )
    )
      throw new Conflict("missing first Owner claim", 400);
  } else if (
    commit.genesis !== undefined ||
    checkpoint?.genesis !== undefined ||
    (!commit.changes.length &&
      !commit.revocation &&
      !commit.repair &&
      !commit.authority)
  ) {
    throw new Conflict("unexpected initialization", 400);
  }
  if (
    commit.repair &&
    (!head.checkpoint ||
      !checkpoint ||
      commit.repair.observedDigest !== head.digest ||
      commit.repair.parentRevision >= head.revision ||
      commit.repair.parentDigest === head.checkpoint)
  )
    throw new Conflict("invalid recovery basis");
  const signed = operation === "genesis" || head.checkpoint !== null;
  if (commit.authority?.key) await keyId(commit.authority.key);
  if (commit.authority && !signed) throw new Conflict("Genesis required", 409);
  if (signed !== Boolean(checkpoint)) throw new Conflict("mode mismatch");
  checkBases(commit, resources);
  const statement = await commitStatement(commit);
  if (checkpoint) {
    if (
      !sameScope(head, checkpoint) ||
      checkpoint.revision !== version.revision ||
      checkpoint.commitId !== commit.commitId ||
      checkpoint.root !== statement.root ||
      checkpoint.parentDigest !==
        (commit.repair?.parentDigest ?? head.checkpoint)
    )
      throw new Conflict("checkpoint mismatch");
    if (
      !commit.signatures.some((s) => s.purpose === "commit") ||
      !checkpoint.signatures.some((s) => s.purpose === "checkpoint")
    )
      throw new Conflict("missing signature evidence", 400);
  }
  return {
    replay: false as const,
    head: {
      ...version,
      frozen: false,
      digest: fingerprint,
      checkpoint: checkpoint
        ? await digest(checkpointStatement(checkpoint))
        : null,
    },
    receipt: { ...version, commitId: commit.commitId, digest: fingerprint },
    updates: commit.changes.map(
      ({ resourceId, operation }) =>
        [
          resourceId,
          {
            revision: version.revision,
            commitId: commit.commitId,
            deleted: operation === "delete",
          },
        ] as const,
    ),
  };
}

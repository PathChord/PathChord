import {
  type Commit,
  type Scope,
  type Signature,
  sameScope,
} from "./protocol.ts";
import { commitStatement, digest } from "./merkle.ts";
import { Conflict } from "./publication.ts";

// A proposal is immutable. Review metadata is stored separately and never
// changes either the formal head or the device's accepted checkpoint.
export type Review = {
  epoch: string;
  digest: string;
  decision: "approve" | "reject";
  signatures?: Signature[];
};
export async function propose(scope: Scope, commit: Commit) {
  if (!sameScope(scope, commit)) throw new Conflict("destination changed");
  if (commit.genesis || commit.revocation || commit.repair || commit.authority)
    throw new Conflict("evidence requires atomic publication", 400);
  const statement = await commitStatement(commit);
  return {
    namespaceId: scope.namespaceId,
    epoch: scope.epoch,
    commitId: commit.commitId,
    digest: await digest(statement),
  };
}
export async function review(scope: Scope, commit: Commit, decision: Review) {
  const receipt = await propose(scope, commit);
  if (decision.epoch !== scope.epoch || decision.digest !== receipt.digest)
    throw new Conflict("proposal changed");
  if (decision.decision === "reject" && decision.signatures !== undefined)
    throw new Conflict("unexpected rejection signature", 400);
  return {
    ...receipt,
    decision: decision.decision,
    signatures: decision.signatures ?? [],
  };
}

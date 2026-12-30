import type { InvitationInfo } from "./grants.ts";
import type { Version } from "./protocol.ts";
import { sameScope } from "./protocol.ts";

export type IssuedInvitation = {
  info: InvitationInfo;
  secret: string;
  baseline: "unverified";
};

export type LocalBaseline = {
  version: Version;
  checkpointDigest: string;
  ownerFingerprint: string;
  recoveryFingerprint: string | null;
};

// Only an inviting client may attach independently verified local history.
// Import must still confirm the origin and fingerprints locally. This object
// contains the single-use secret and must never be serialized into a URL.
export function invitationFile(
  origin: string,
  namespaceId: string,
  epoch: string,
  issued: IssuedInvitation,
  known: LocalBaseline | null,
) {
  const endpoint = new URL(origin);
  if (endpoint.protocol !== "https:" || origin !== endpoint.origin)
    throw new Error("invalid invitation origin");
  if (known && !sameScope(known.version, { namespaceId, epoch }))
    throw new Error("unrelated baseline");
  return {
    kind: "pathchord-sync-invitation",
    version: 1,
    origin,
    namespaceId,
    epoch,
    invitationId: issued.info.invitationId,
    expiresAt: issued.info.request.expiresAt,
    grant: issued.info.request.grant,
    secret: issued.secret,
    baseline: known ? structuredClone(known) : null,
    verification: known ? "confirm-locally" : "unverified",
  };
}

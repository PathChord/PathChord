// Namespace-local grants. Callers authenticate a current, effective TokenInfo
// and recheck the same snapshot when committing the returned records.
import type { Change } from "./protocol.ts";
import { Conflict } from "./publication.ts";
import validators from "../dist/validate.js";

export type Selector = {
  kinds?: string[];
  names?: string[];
  namespaces?: string[];
  labels?: Record<string, string>;
};
export type Grant = {
  name: string;
  permission: "read" | "write" | "admin";
  expiresAt: string | null;
  scope?: Selector;
};
type Dependency = "independent" | "dependent";
export type TokenInfo = {
  tokenId: string;
  issuerId?: string;
  grant: Grant;
  state: "active" | "revoked" | "expired";
  dependency?: Dependency;
};
export type NewInvitation = { grant: Grant; expiresAt: string };
export type InvitationInfo = {
  invitationId: string;
  issuerId: string;
  request: NewInvitation;
  state: "pending" | "redeemed" | "cancelled" | "expired";
};

const dimensions = ["kinds", "names", "namespaces"] as const;
const permissions = ["read", "write", "admin"] as const;
export const maxInvitationLifetimeMs = 10 * 60_000;

function requireGrant(condition: unknown): asserts condition {
  if (!condition) throw new Conflict("grant denied", 403);
}

function deadline(value: string | null) {
  return value === null ? Infinity : Date.parse(value);
}

function validateGrant(grant: Grant, now: number) {
  requireGrant(validators.Grant(grant) && deadline(grant.expiresAt) > now);
}

export function fullAdmin(token: TokenInfo): boolean {
  return (
    token.grant.permission === "admin" &&
    token.grant.scope === undefined &&
    token.dependency !== "dependent"
  );
}

export function active(token: TokenInfo, now: number): boolean {
  return token.state === "active" && deadline(token.grant.expiresAt) > now;
}

function labelsMatch(required: Selector["labels"], actual: Selector["labels"]) {
  return Object.entries(required ?? {}).every(
    ([key, value]) =>
      actual && Object.hasOwn(actual, key) && actual[key] === value,
  );
}

// null is an internal empty intersection. Never serialize it as an omitted
// selector, which grants access to the whole Namespace.
export function matches(
  scope: Selector | null | undefined,
  change: Pick<Change, "kind" | "metadata">,
): boolean {
  return (
    scope !== null &&
    (!scope?.kinds || scope.kinds.includes(change.kind)) &&
    (!scope?.names || scope.names.includes(change.metadata.name)) &&
    (!scope?.namespaces ||
      scope.namespaces.includes(change.metadata.namespace)) &&
    labelsMatch(scope?.labels, change.metadata.labels)
  );
}

function contained(scope: Selector | undefined, parent: Selector) {
  return (
    !!scope &&
    dimensions.every(
      (key) =>
        !parent[key] || scope[key]?.every((v) => parent[key]!.includes(v)),
    ) &&
    labelsMatch(parent.labels, scope.labels)
  );
}

function authorize(parent: TokenInfo, grant: Grant, now: number): Grant {
  requireGrant(active(parent, now) && parent.grant.permission === "admin");
  validateGrant(grant, now);
  const result = structuredClone(grant);
  if (!fullAdmin(parent)) {
    const ceiling = parent.grant.scope;
    requireGrant(
      ceiling && deadline(grant.expiresAt) <= deadline(parent.grant.expiresAt),
    );
    if (result.scope === undefined) result.scope = structuredClone(ceiling);
    else requireGrant(contained(result.scope, ceiling));
  }
  return result;
}

export function delegate(
  parent: TokenInfo,
  grant: Grant,
  now: number,
): TokenInfo {
  return {
    tokenId: crypto.randomUUID(),
    issuerId: parent.tokenId,
    grant: authorize(parent, grant, now),
    state: "active",
    dependency: fullAdmin(parent) ? "independent" : "dependent",
  };
}

export function invite(
  parent: TokenInfo,
  request: NewInvitation,
  now: number,
): InvitationInfo {
  requireGrant(validators.NewInvitation(request));
  const end = deadline(request.expiresAt);
  requireGrant(end > now && end <= now + maxInvitationLifetimeMs);
  return {
    invitationId: crypto.randomUUID(),
    issuerId: parent.tokenId,
    request: {
      grant: authorize(parent, request.grant, now),
      expiresAt: request.expiresAt,
    },
    state: "pending",
  };
}

// The store consumes the invitation and creates this Token in one conditional
// transaction. When reclassification is allowed, persist the original issuer
// class alongside the invitation and supply it here, outside the public DTO.
export function redeem(
  parent: TokenInfo,
  invitation: InvitationInfo,
  now: number,
  originalClass: Dependency = fullAdmin(parent) ? "independent" : "dependent",
): TokenInfo {
  requireGrant(
    invitation.state === "pending" &&
      invitation.issuerId === parent.tokenId &&
      deadline(invitation.request.expiresAt) > now,
  );
  const grant = invitation.request.grant;
  if (!fullAdmin(parent)) {
    requireGrant(
      parent.grant.scope && contained(grant.scope, parent.grant.scope),
    );
  }
  const result = delegate(parent, grant, now);
  if (originalClass === "dependent") {
    requireGrant(result.grant.scope);
    result.dependency = "dependent";
  }
  return result;
}

// A historical read requires both the requested and current metadata.
// For a deleted resource pass retained tombstone scope evidence as current.
export function visibleRevision(
  token: TokenInfo,
  revision: Change,
  current: Change | undefined,
  now: number,
): boolean {
  return (
    active(token, now) &&
    !!current &&
    current.resourceId === revision.resourceId &&
    matches(token.grant.scope, current) &&
    matches(token.grant.scope, revision)
  );
}

// For write authorization compare the stored predecessor, even for a delete.
export function allowedChange(
  token: TokenInfo,
  change: Change,
  previous: Change | undefined,
  now: number,
): boolean {
  if (token.grant.permission === "read") return false;
  if (change.operation === "create")
    return (
      !previous && active(token, now) && matches(token.grant.scope, change)
    );
  return visibleRevision(token, change, previous, now);
}

type Cascade = "dependent" | "historical";

// Walk recorded issuance edges, never the issuer's possibly changed class.
// The caller must pass the whole Namespace including inactive issuers.
function subtree(
  tokens: readonly TokenInfo[],
  targetId: string,
  cascade: Cascade,
) {
  const children = new Map<string, TokenInfo[]>();
  const byId = new Map<string, TokenInfo>();
  for (const token of tokens) {
    requireGrant(!byId.has(token.tokenId));
    byId.set(token.tokenId, token);
    if (!token.issuerId) continue;
    requireGrant(
      token.dependency === "independent" || token.dependency === "dependent",
    );
    if (cascade === "dependent" && token.dependency === "independent") continue;
    const list = children.get(token.issuerId) ?? [];
    list.push(token);
    children.set(token.issuerId, list);
  }
  const target = byId.get(targetId);
  requireGrant(target);
  const ordered = [target];
  const visited = new Set([targetId]);
  for (const token of ordered) {
    for (const child of children.get(token.tokenId) ?? []) {
      requireGrant(!visited.has(child.tokenId));
      visited.add(child.tokenId);
      ordered.push(child);
    }
  }
  return ordered;
}

export function canManage(actor: TokenInfo, target: TokenInfo, now: number) {
  return (
    active(actor, now) &&
    actor.grant.permission === "admin" &&
    (fullAdmin(actor) ||
      (target.issuerId === actor.tokenId &&
        target.dependency === "dependent" &&
        !!actor.grant.scope &&
        contained(target.grant.scope, actor.grant.scope)))
  );
}

// Recompute this plan inside the same conditional mutation as revocation.
// Only the count summary is a public API response. Keep the IDs for audit.
export function revocationPlan(
  actor: TokenInfo,
  targetId: string,
  tokens: readonly TokenInfo[],
  invitations: readonly InvitationInfo[],
  cascade: Cascade,
  now: number,
) {
  requireGrant(
    cascade === "dependent" || (cascade === "historical" && fullAdmin(actor)),
  );
  const branch = subtree(tokens, targetId, cascade);
  requireGrant(canManage(actor, branch[0], now));
  const issuers = new Set(branch.map((item) => item.tokenId));
  const tokenIds = branch
    .filter((item) => active(item, now))
    .map((item) => item.tokenId);
  const invitationIds = invitations
    .filter(
      (item) =>
        issuers.has(item.issuerId) &&
        item.state === "pending" &&
        deadline(item.request.expiresAt) > now,
    )
    .map((item) => item.invitationId);
  return {
    tokenIds,
    invitationIds,
    impact: {
      tokenId: targetId,
      cascade,
      affectedTokens: tokenIds.length,
      affectedInvitations: invitationIds.length,
    },
  };
}

// An effective scope can represent an empty set, unlike a wire selector.
// Persist this separately from the original grant. A null scope still
// permits the reader's public trust evidence but no ordinary resource.
export type EffectiveGrant = Omit<Grant, "scope"> & { scope?: Selector | null };

function intersection(
  a: EffectiveGrant["scope"],
  b: EffectiveGrant["scope"],
): EffectiveGrant["scope"] {
  if (a === null || b === null) return null;
  if (a === undefined) return structuredClone(b);
  if (b === undefined) return structuredClone(a);
  const result: Selector = {};
  for (const key of dimensions) {
    const left = a[key],
      right = b[key];
    if (!left && !right) continue;
    const values =
      left && right
        ? left.filter((value) => right.includes(value))
        : [...(left ?? right!)];
    if (!values.length) return null;
    result[key] = values;
  }
  if (a.labels || b.labels) {
    const labels = { ...a.labels, ...b.labels };
    if (Object.keys(labels).length > 128 || !labelsMatch(a.labels, labels))
      return null;
    result.labels = labels;
  }
  return result;
}

// Return the cumulative effective grants for the affected branch only.
// Supply previously reduced grants so restoring an ancestor cannot undo a
// reduction on any descendant. An explicit new grant is a separate action.
export function narrow(
  actor: TokenInfo,
  targetId: string,
  grant: Grant,
  tokens: readonly TokenInfo[],
  effective: ReadonlyMap<string, EffectiveGrant>,
  now: number,
): Map<string, EffectiveGrant> {
  requireGrant(fullAdmin(actor) && active(actor, now));
  validateGrant(grant, now);
  const result = new Map<string, EffectiveGrant>();
  for (const token of subtree(tokens, targetId, "dependent")) {
    const current = effective.get(token.tokenId) ?? token.grant;
    const parent =
      token.tokenId === targetId ? grant : result.get(token.issuerId!)!;
    const permission =
      permissions.indexOf(current.permission) <=
      permissions.indexOf(parent.permission)
        ? current.permission
        : parent.permission;
    const expiresAt =
      deadline(current.expiresAt) <= deadline(parent.expiresAt)
        ? current.expiresAt
        : parent.expiresAt;
    const scope = intersection(current.scope, parent.scope);
    result.set(token.tokenId, {
      name: token.tokenId === targetId ? grant.name : current.name,
      permission,
      expiresAt,
      ...(scope === undefined ? {} : { scope }),
    });
  }
  return result;
}

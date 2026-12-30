import assert from "node:assert/strict";
import { test } from "node:test";
import {
  active,
  allowedChange,
  canManage,
  delegate,
  fullAdmin,
  invite,
  matches,
  maxInvitationLifetimeMs,
  narrow,
  redeem,
  visibleRevision,
  revocationPlan,
  type Grant,
  type Selector,
  type TokenInfo,
} from "../src/grants.ts";
import type { Change } from "../src/protocol.ts";

const now = Date.parse("2026-12-01T00:00:00Z");
const at = (delay: number) => new Date(now + delay).toISOString();
const admin: TokenInfo = {
  tokenId: crypto.randomUUID(),
  grant: { name: "master", permission: "admin", expiresAt: null },
  state: "active",
};
const scoped: Grant = {
  name: "house",
  permission: "admin",
  expiresAt: at(3600000),
  scope: { kinds: ["Egress", "ProxyRule"], labels: { team: "family" } },
};
const device: Grant = {
  name: "phone",
  permission: "read",
  expiresAt: at(60000),
};
const change: Change = {
  resourceId: crypto.randomUUID(),
  groupId: crypto.randomUUID(),
  metadata: {
    namespace: "default",
    name: "hongkong",
    labels: { team: "family", zone: "west" },
  },
  kind: "Egress",
  operation: "create",
  base: null,
  content: {},
  digest: "unused",
  nonce: "unused",
};

test("selectors intersect dimensions, honor all label pairs and check both write states", () => {
  const scope: Selector = {
    kinds: ["Egress", "ProxyRule"],
    namespaces: ["default"],
    names: ["hongkong", "tokyo"],
    labels: { team: "family", zone: "west" },
  };
  assert(matches(scope, change));
  assert(!matches(null, change));
  assert(!matches({ ...scope, namespaces: ["production"] }, change));
  assert(!matches({ ...scope, names: ["berlin"] }, change));
  assert(!matches({ ...scope, kinds: ["Listener"] }, change));
  assert(
    !matches({ ...scope, labels: { team: "family", zone: "north" } }, change),
  );
  const inherited = Object.create({ team: "family" });
  assert(
    !matches(
      { labels: { team: "family" } },
      { ...change, metadata: { ...change.metadata, labels: inherited } },
    ),
  );
  const writer = delegate(
    admin,
    { ...device, permission: "write", scope },
    now,
  );
  const hidden = {
    ...change,
    metadata: { ...change.metadata, labels: { team: "private" } },
  };
  assert(allowedChange(writer, change, undefined, now));
  assert(
    !allowedChange(writer, { ...change, operation: "update" }, hidden, now),
  );
  assert(
    !allowedChange(writer, { ...hidden, operation: "update" }, change, now),
  );
  assert(
    !allowedChange(writer, { ...change, operation: "delete" }, undefined, now),
  );
  assert(
    !allowedChange(writer, { ...change, operation: "delete" }, hidden, now),
  );
  assert(!allowedChange(delegate(admin, device, now), change, undefined, now));
});

test("scope containment is independent of currently stored objects", () => {
  const issuer = delegate(admin, scoped, now);
  assert(fullAdmin(admin));
  assert(!fullAdmin(issuer));
  assert(!fullAdmin(delegate(admin, device, now)));
  assert(!fullAdmin({ ...admin, dependency: "dependent" }));
  const copy = delegate(issuer, device, now);
  assert.deepEqual(copy.grant.scope, issuer.grant.scope);
  assert.notEqual(copy.grant.scope, issuer.grant.scope);
  assert.equal(copy.dependency, "dependent");
  const requested = {
    ...scoped,
    scope: { kinds: ["Egress"], labels: { team: "family", site: "east" } },
  };
  const child = delegate(issuer, requested, now);
  requested.scope.kinds.push("Listener");
  assert.deepEqual(child.grant.scope?.kinds, ["Egress"]);
  assert(!fullAdmin(child));
  assert.throws(() => delegate(copy, device, now), /grant denied/);
  for (const scope of [
    {},
    { kinds: ["Egress"] },
    { kinds: ["Egress", "Listener"], labels: { team: "family" } },
    { kinds: ["Egress"], labels: { team: "other" } },
  ]) {
    assert.throws(
      () => delegate(issuer, { ...device, scope }, now),
      /grant denied/,
    );
    assert.throws(
      () =>
        invite(issuer, { grant: { ...device, scope }, expiresAt: at(5) }, now),
      /grant denied/,
    );
  }
});

test("bounded grants, inclusive expiration and private rejection messages", () => {
  const expiring = { ...admin, grant: { ...admin.grant, expiresAt: at(10) } };
  const independent = delegate(expiring, { ...device, expiresAt: null }, now);
  assert(active(independent, now + 10));
  assert(!active(expiring, now + 10));
  assert(!active({ ...independent, state: "revoked" }, now));
  const parent = delegate(admin, scoped, now);
  assert.throws(
    () => delegate(parent, { ...device, expiresAt: null }, now),
    /grant denied/,
  );
  assert.throws(
    () => delegate(parent, { ...device, expiresAt: at(3600001) }, now),
    /grant denied/,
  );
  assert(!active(delegate(parent, scoped, now), now + 3600000));
  const permanent = delegate(admin, { ...scoped, expiresAt: null }, now);
  assert.equal(
    delegate(permanent, { ...device, expiresAt: null }, now).dependency,
    "dependent",
  );
  for (const expiresAt of [at(0), "private", "2026-02-30T12:00:00Z"]) {
    assert.throws(() => delegate(admin, { ...device, expiresAt }, now), {
      message: "grant denied",
    });
  }
});

test("redemption rechecks issuer, grant, expiry and durable single-use state", () => {
  const issuer = delegate(admin, scoped, now);
  const request = { grant: device, expiresAt: at(10000) };
  const invitation = invite(issuer, request, now);
  const token = redeem(issuer, invitation, now + 1);
  assert.equal(token.dependency, "dependent");
  assert.equal(token.issuerId, issuer.tokenId);
  assert.deepEqual(token.grant.scope, scoped.scope);
  assert.equal(token.grant.expiresAt, device.expiresAt);
  assert(active(token, now + 10000));
  assert.throws(() =>
    invite(
      admin,
      { ...request, expiresAt: at(maxInvitationLifetimeMs + 1) },
      now,
    ),
  );
  assert.throws(() => invite(admin, { ...request, expiresAt: at(0) }, now));
  assert.throws(() => redeem(issuer, invitation, now + 10000));
  assert.throws(() => redeem(admin, invitation, now));
  assert.throws(() => redeem({ ...issuer, state: "revoked" }, invitation, now));
  assert.throws(() =>
    redeem(
      { ...issuer, grant: { ...scoped, expiresAt: at(1000) } },
      invitation,
      now,
    ),
  );
  assert.throws(() =>
    redeem(
      { ...issuer, grant: { ...scoped, scope: { kinds: ["Egress"] } } },
      invitation,
      now,
    ),
  );
  assert.throws(() =>
    redeem(
      { ...issuer, grant: { ...scoped, permission: "write" } },
      invitation,
      now,
    ),
  );
  for (const state of ["cancelled", "expired", "redeemed"] as const) {
    assert.throws(() => redeem(issuer, { ...invitation, state }, now));
  }
  // An expanded Token cannot widen a pending invitation relationship.
  const expanded = { ...issuer, grant: admin.grant };
  assert.equal(
    redeem(expanded, invitation, now, "dependent").dependency,
    "dependent",
  );
  const original = invite(admin, request, now);
  assert.equal(redeem(admin, original, now).dependency, "independent");
  assert.throws(() => redeem({ ...admin, grant: scoped }, original, now));
});

test("ordinary cascade stops at an independent edge, historical cascade crosses it", () => {
  const a = delegate(admin, admin.grant, now);
  const b = delegate(a, scoped, now);
  const c = delegate(b, scoped, now);
  const d = delegate(c, device, now);
  const other = delegate(admin, device, now);
  const tokens = [admin, a, b, c, d, other];
  const invitation = invite(c, { grant: device, expiresAt: at(1000) }, now);
  const invitations = [
    invitation,
    { ...invitation, state: "redeemed" as const },
    invite(admin, { grant: device, expiresAt: at(1000) }, now),
  ];
  const reset = revocationPlan(
    admin,
    a.tokenId,
    tokens,
    invitations,
    "dependent",
    now,
  );
  assert.deepEqual(reset.tokenIds, [a.tokenId]);
  assert.deepEqual(reset.invitationIds, []);
  const full = revocationPlan(
    admin,
    a.tokenId,
    tokens,
    invitations,
    "historical",
    now,
  );
  assert.deepEqual(full.tokenIds, [a.tokenId, b.tokenId, c.tokenId, d.tokenId]);
  assert.deepEqual(full.invitationIds, [invitation.invitationId]);
  assert.deepEqual(full.impact, {
    tokenId: a.tokenId,
    cascade: "historical",
    affectedTokens: 4,
    affectedInvitations: 1,
  });
  assert.deepEqual(
    revocationPlan(b, c.tokenId, tokens, invitations, "dependent", now)
      .tokenIds,
    [c.tokenId, d.tokenId],
  );
  assert.throws(() =>
    revocationPlan(b, c.tokenId, tokens, invitations, "historical", now),
  );
  assert.throws(() =>
    revocationPlan(b, other.tokenId, tokens, invitations, "dependent", now),
  );
  assert(!canManage({ ...a, grant: scoped }, b, now));
  const afterReset = tokens.map((t) =>
    t === a ? { ...a, state: "revoked" as const } : t,
  );
  assert.deepEqual(
    revocationPlan(admin, a.tokenId, afterReset, invitations, "historical", now)
      .tokenIds,
    [b.tokenId, c.tokenId, d.tokenId],
  );
});

test("reductions are cumulative, including empty intersections and inherited time limits", () => {
  const a = delegate(admin, admin.grant, now);
  const oldChild = delegate(a, device, now);
  const restricted = { ...a, grant: scoped };
  const b = delegate(restricted, scoped, now);
  const c = delegate(
    b,
    { ...device, scope: { kinds: ["ProxyRule"], labels: { team: "family" } } },
    now,
  );
  const tokens = [admin, restricted, oldChild, b, c];
  const reduced = {
    ...scoped,
    permission: "write" as const,
    expiresAt: at(5000),
    scope: { kinds: ["Egress"], labels: { zone: "west" } },
  };
  const first = narrow(admin, a.tokenId, reduced, tokens, new Map(), now);
  assert(!first.has(oldChild.tokenId));
  assert.equal(first.get(b.tokenId)?.permission, "write");
  assert.equal(first.get(b.tokenId)?.expiresAt, at(5000));
  assert.deepEqual(first.get(b.tokenId)?.scope, {
    kinds: ["Egress"],
    labels: { team: "family", zone: "west" },
  });
  assert.equal(first.get(c.tokenId)?.scope, null);
  assert(!matches(first.get(c.tokenId)!.scope, change));
  const again = narrow(admin, a.tokenId, scoped, tokens, first, now);
  assert.deepEqual(again, first);
  const conflict = narrow(
    admin,
    a.tokenId,
    { ...scoped, scope: { labels: { team: "other" } } },
    tokens,
    new Map(),
    now,
  );
  assert.equal(conflict.get(b.tokenId)?.scope, null);
  assert.throws(() => narrow(b, c.tokenId, device, tokens, new Map(), now));
  assert.deepEqual(
    revocationPlan(admin, a.tokenId, tokens, [], "dependent", now).tokenIds,
    [a.tokenId, b.tokenId, c.tokenId],
  );
});

test("scoped history checks both versions, including missing tombstone evidence", () => {
  const token = delegate(
    admin,
    { ...device, scope: { labels: { team: "family" } } },
    now,
  );
  const hidden = {
    ...change,
    metadata: { ...change.metadata, labels: { team: "company" } },
  };
  assert(visibleRevision(token, change, change, now));
  assert(!visibleRevision(token, change, hidden, now));
  assert(!visibleRevision(token, hidden, change, now));
  assert(!visibleRevision(token, change, undefined, now));
  assert(!visibleRevision(token, change, change, now + 60000));
  assert(
    !visibleRevision(
      token,
      change,
      { ...change, resourceId: crypto.randomUUID() },
      now,
    ),
  );
});

test("reclassification does not grant administration over independent or wider children", () => {
  const parent = delegate(admin, admin.grant, now);
  const independent = delegate(parent, admin.grant, now);
  const restricted = { ...parent, grant: scoped };
  const child = delegate(restricted, device, now);
  assert(canManage(restricted, child, now));
  assert(!canManage(restricted, independent, now));
  const narrower = {
    ...restricted,
    grant: { ...scoped, scope: { kinds: ["Egress"] } },
  };
  assert(!canManage(narrower, child, now));
  assert(!canManage({ ...parent, state: "revoked" }, independent, now));
});

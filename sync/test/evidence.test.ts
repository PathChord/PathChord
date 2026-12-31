import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openSQLite } from "../src/storage/sqlite.ts";
import { initialize } from "../src/storage/db.ts";
import { test } from "node:test";
import { createApp } from "../src/app.ts";
import { commitStatement, digest, nonce } from "../src/merkle.ts";
import type {
  Change,
  Commit,
  Publication,
  Repair,
  Revocation,
} from "../src/protocol.ts";
import { candidate, Conflict, type Head } from "../src/publication.ts";
import { authenticate, issueDevice } from "../src/storage/access.ts";
import type { Database } from "../src/storage/db.ts";
import { createNamespace, secret } from "../src/storage/namespaces.ts";
import { directoryHead } from "../src/storage/evidence.ts";
import {
  publish,
  publicationTag,
  revocationName,
} from "../src/storage/publish.ts";
import { hosts } from "./hosts.ts";

const initial: Publication = JSON.parse(
  readFileSync(
    new URL("../fixtures/publications.json", import.meta.url),
    "utf8",
  ),
).empty.body;
const denied = (code: number) => (e: unknown) =>
  e instanceof Conflict && e.status === code;
const compromise = (): Revocation => ({
  fingerprint: secret(),
  type: "compromise",
  scope: "namespace",
});
const id = () => crypto.randomUUID();
async function setup(db: Database) {
  const {
    namespace: { namespaceId, epoch },
    admin,
  } = await createNamespace(db, { name: "evidence" }, id());
  const app = createApp(db, secret());
  const load = () => authenticate(db, namespaceId, admin.token);
  const reader = await issueDevice(db, await load(), id(), {
    permission: "read",
    scope: { names: ["no-matches"] },
    expiresAt: null,
    name: "reader",
  });
  const url = "/api/v1/namespaces/" + namespaceId;
  const get = (path: string, headers: Record<string, string> = {}) =>
    app.request(url + path, {
      headers: { Authorization: "Bearer " + reader.token, ...headers },
    });
  const write = async (body: Publication, request = id()) => {
    const { row, actor } = await load();
    return publish(db, row, actor, body, request, await publicationTag(row));
  };
  const send = async (body: Publication, token = admin.token) => {
    const { row } = await load();
    return app.request(url + "/publications", {
      method: "POST",
      headers: {
        Authorization: "Bearer " + token,
        "If-Match": await publicationTag(row),
        "Idempotency-Key": id(),
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
    });
  };
  const head = async () => JSON.parse((await load()).row.head) as Head;
  async function record(fields: {
    revocation?: Revocation;
    repair?: Repair;
    changes?: Change[];
    genesis?: Commit["genesis"];
    authority?: Commit["authority"];
  }) {
    const current = await head();
    const version = candidate(current);
    const signed = !!(current.checkpoint || fields.genesis);
    // Reusing unrelated fixture signatures is intentional. The host checks
    // purpose and commitment structure, never their authorization or trust.
    const commit: Commit = {
      namespaceId,
      epoch,
      commitId: id(),
      changes: [],
      signatures: signed ? initial.commit.signatures : [],
      ...fields,
    };
    const body: Publication = {
      operation: fields.genesis
        ? "genesis"
        : fields.repair
          ? "recover"
          : "publish",
      candidate: version,
      commit,
      checkpoint: null,
    };
    if (signed) {
      const directory = await directoryHead(db, namespaceId);
      const { genesis: _, ...base } = initial.checkpoint!;
      const { revocation, genesis } = fields;
      body.checkpoint = {
        ...base,
        ...version,
        commitId: commit.commitId,
        parentDigest: fields.repair?.parentDigest ?? current.checkpoint,
        root: (await commitStatement(commit)).root,
        revocationVersion: directory.position + Number(!!revocation),
        revocationDigest: revocation
          ? await digest({
              previous: directory.digest,
              version,
              commitId: commit.commitId,
              revocation,
            })
          : directory.digest,
        ...(genesis ? { genesis } : {}),
      };
    }
    return body;
  }
  return {
    namespaceId,
    reader,
    load,
    get,
    write,
    send,
    record,
    head,
    admin,
    app,
    url,
  };
}

async function ordinary(): Promise<Change> {
  const content = { device: "hidden-identity" };
  return {
    resourceId: id(),
    kind: "DeviceGrant",
    metadata: {
      namespace: "default",
      name: "private-device",
      labels: { zone: "secret-zone" },
    },
    operation: "create",
    base: null,
    groupId: id(),
    content,
    digest: await digest(content),
    nonce: nonce(),
  };
}

test("revocation selectors preserve the entire fingerprint and reject noncanonical pad bits", () => {
  const fingerprint = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
  assert.equal(
    revocationName(fingerprint),
    "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq",
  );
  assert.throws(
    () => revocationName(fingerprint.slice(0, -1) + "B"),
    denied(400),
  );
});

test("the permanent directory survives relabeling and grant removal independently of scoped manifests", async (t) => {
  for (const db of await hosts(t)) {
    const { get, write, record, send, reader, namespaceId, load } =
      await setup(db);
    const change = await ordinary();
    await write(await record({ changes: [change] }));
    const tag = (await get("/manifest")).headers.get("ETag")!;
    const revocation = compromise();
    const first = await record({ revocation });
    const limited = await issueDevice(db, await load(), id(), {
      permission: "write",
      expiresAt: null,
      name: "writer",
      scope: { kinds: ["DeviceGrant"] },
    });
    assert.equal((await send(first, limited.token)).status, 403);
    assert.equal((await send(first, reader.token)).status, 403);
    const extra = structuredClone(first);
    Object.assign(extra.commit.revocation!, { name: "private-device" });
    assert.equal((await send(extra)).status, 400);
    const writer = await issueDevice(db, await load(), id(), {
      permission: "write",
      expiresAt: null,
      name: "revocation writer",
      scope: {
        kinds: ["PermanentRevocation"],
        names: [revocationName(revocation.fingerprint)],
        namespaces: ["default"],
      },
    });
    assert.equal((await send(first, writer.token)).status, 201);
    change.operation = "update";
    change.base = { revision: 1 };
    change.metadata.name = "renamed";
    await write(await record({ changes: [change] }));
    change.operation = "delete";
    change.base = { revision: 3 };
    change.content = null;
    change.digest = await digest(null);
    await write(await record({ changes: [change] }));
    assert.equal(
      (await get("/manifest", { "If-None-Match": tag })).status,
      304,
    );
    const directory = await (await get("/revocations")).json();
    assert.equal(directory.directoryVersion, 1);
    assert.deepEqual(directory.items, [
      {
        ...revocation,
        commitId: first.commit.commitId,
        version: first.candidate,
        signatures: [],
      },
    ]);
    assert.doesNotMatch(
      JSON.stringify(directory),
      /private-device|secret-zone|renamed|hidden-identity/,
    );
    assert.equal((await get("/revocations?filter=x")).status, 400);
    await write(await record({ revocation: compromise() }));
    const page = await (await get("/revocations?limit=1")).json();
    assert.equal(page.items.length, 1);
    const next = "/revocations?cursor=" + page.nextCursor;
    assert.equal((await (await get(next)).json()).items[0].version.revision, 5);
    assert.equal(
      (await get("/checkpoints?cursor=" + page.nextCursor)).status,
      410,
    );
    await db.batch([
      {
        sql: "UPDATE tokens SET info=json_set(info,'$.grant.expiresAt','2000-01-01T00:00:00Z') WHERE ns=? AND id=?",
        args: [namespaceId, reader.info.tokenId],
      },
    ]);
    for (const path of [next, "/checkpoints", "/trust-evidence"])
      assert.equal((await get(path)).status, 401);
  }
});

test("ordinary writes cannot spend the reserve and emergency writes fail closed and alert operators", async (t) => {
  const alerts = t.mock.method(console, "error", () => {});
  for (const db of await hosts(t)) {
    const { write, load, record, namespaceId, send, head } = await setup(db);
    await write(await record({ genesis: initial.commit.genesis }));
    const parent = await head();
    await db.batch([
      {
        sql: "UPDATE namespaces SET quota=used WHERE id=?",
        args: [namespaceId],
      },
    ]);
    const regular = await record({ changes: [await ordinary()] });
    assert.equal((await send(regular)).status, 507);
    const mixed = structuredClone(regular);
    mixed.commit.revocation = compromise();
    assert.equal((await send(mixed)).status, 400);
    const first = await record({ revocation: compromise() });
    const stale = structuredClone(first);
    stale.checkpoint!.revocationVersion = 0;
    assert.equal((await send(stale)).status, 412);
    const oversized = structuredClone(first);
    const signature =
      "-----BEGIN SSH SIGNATURE-----\n" +
      "a".repeat(24000) +
      "\n-----END SSH SIGNATURE-----\n";
    oversized.commit.signatures = Array(3).fill({
      ...first.commit.signatures[0],
      signature,
    });
    assert.equal((await send(oversized)).status, 507);
    const { row, actor } = await load();
    const request = id();
    const before = alerts.mock.callCount();
    // Inject a late transaction error, after the emergency charge and audit.
    const broken: Database = {
      read: db.read.bind(db),
      batch: (batch) =>
        db.batch([...batch, { sql: "INSERT INTO sync_schema VALUES(0),(0)" }]),
    };
    await assert.rejects(
      publish(broken, row, actor, first, request, await publicationTag(row)),
    );
    assert.deepEqual(await head(), parent);
    assert.deepEqual(await db.read("SELECT * FROM emergency"), []);
    assert.deepEqual(await db.read("SELECT * FROM denials"), []);
    assert.deepEqual(
      await db.read("SELECT * FROM receipts WHERE request=?", request),
      [],
    );
    assert.equal(alerts.mock.callCount(), before + 1);
    const receipt = await write(first, request);
    assert.deepEqual(await write(first, request), receipt);
    const tip = await head();
    const repair = await record({
      repair: {
        observedDigest: tip.digest!,
        parentDigest: parent.checkpoint!,
        parentRevision: parent.revision,
      },
    });
    const balance = async () =>
      (
        await db.read<{ used: number }>(
          "SELECT used FROM emergency WHERE ns=?",
          namespaceId,
        )
      )[0].used;
    const used = await balance();
    assert.ok(used > 0);
    assert.equal((await send(repair)).status, 201);
    assert.ok((await balance()) > used);
    assert.equal((await load()).row.used, row.used);
    const owner = initial.commit.genesis!.owner;
    assert.equal(
      (
        await send(
          await record({
            authority: { type: "grant", key: owner, scope: "both" },
          }),
        )
      ).status,
      507,
    );
    const beforeRecovery = await balance();
    assert.equal(
      (
        await send(
          await record({
            authority: { type: "recoverOwner", key: owner, clearAdmins: true },
          }),
        )
      ).status,
      201,
    );
    assert.ok((await balance()) > beforeRecovery);
    await db.batch([
      {
        sql: "UPDATE emergency SET capacity=used WHERE ns=?",
        args: [namespaceId],
      },
    ]);
    const last = await head();
    const second = await record({ revocation: compromise() });
    const failed = await send(second);
    assert.equal(failed.status, 507);
    assert.equal((await failed.json()).code, "quota_exceeded");
    assert.deepEqual(await head(), last);
    assert.equal((await directoryHead(db, namespaceId)).position, 1);
    assert.deepEqual(
      await db.read(
        "SELECT * FROM publications WHERE commit_id=?",
        second.commit.commitId,
      ),
      [],
    );
    assert.deepEqual(
      await db.read(
        "SELECT * FROM audit WHERE target=?",
        second.commit.commitId,
      ),
      [],
    );
    assert.equal(alerts.mock.callCount(), before + 2);
    assert.doesNotMatch(
      JSON.stringify(alerts.mock.calls.map((c) => c.arguments)),
      new RegExp(second.commit.revocation!.fingerprint),
    );
  }
});

test("competing signed repairs append one atomic decision with separate storage and parent evidence", async (t) => {
  for (const db of await hosts(t)) {
    const { load, write, record, send, head, get } = await setup(db);
    const genesis = await record({ genesis: initial.commit.genesis });
    await write(genesis);
    const trusted = await head();
    const anomaly = await record({ changes: [await ordinary()] });
    await write(anomaly);
    const observed = await head();
    const repair = {
      observedDigest: observed.digest!,
      parentDigest: trusted.checkpoint!,
      parentRevision: trusted.revision,
    };
    const a = await record({ repair }),
      b = await record({ repair });
    const invalid = structuredClone(a);
    invalid.checkpoint!.parentDigest = observed.checkpoint;
    assert.equal((await send(invalid)).status, 412);
    assert.equal(
      (
        await send(
          await record({
            repair: { ...repair, observedDigest: trusted.digest! },
          }),
        )
      ).status,
      412,
    );
    assert.equal(
      (
        await send(
          await record({
            repair: { ...repair, parentDigest: await digest("unknown") },
          }),
        )
      ).status,
      412,
    );
    const unsigned = structuredClone(a);
    unsigned.checkpoint = null;
    await assert.rejects(write(unsigned), denied(412));
    const scoped = await issueDevice(db, await load(), id(), {
      permission: "admin",
      scope: { names: ["private-device"] },
      name: "restricted",
      expiresAt: null,
    });
    assert.equal((await send(a, scoped.token)).status, 403);
    const { row, actor } = await load();
    const tag = await publicationTag(row);
    const attempts = [
      { body: a, key: id() },
      { body: b, key: id() },
    ];
    const results = await Promise.allSettled(
      attempts.map(({ body, key }) => publish(db, row, actor, body, key, tag)),
    );
    const winners = results.flatMap((r, i) =>
      r.status === "fulfilled" ? [i] : [],
    );
    assert.equal(winners.length, 1);
    const { body, key } = attempts[winners[0]];
    const replay = await write(body, key);
    assert.equal(replay.revision, 3);
    assert.equal(replay.digest, await digest(body));
    assert.deepEqual(
      await db.read("SELECT target FROM audit WHERE operation='recover'"),
      [{ target: body.commit.commitId }],
    );
    assert.deepEqual(
      (
        await db.read<{ body: string }>(
          "SELECT body FROM publications ORDER BY revision",
        )
      ).map((r) => JSON.parse(r.body)),
      [genesis, anomaly, body],
    );
    const checkpoints = await (await get("/checkpoints")).json();
    assert.deepEqual(checkpoints.items, [
      genesis.checkpoint,
      anomaly.checkpoint,
      body.checkpoint,
    ]);
    const evidence = await (await get("/trust-evidence")).json();
    assert.deepEqual(
      evidence.items.map((item: { type: string }) => item.type),
      ["genesis", "recovery"],
    );
    assert.deepEqual(evidence.items[1].repair, repair);
    assert.equal(
      evidence.items[1].digest,
      await digest(await commitStatement(body.commit)),
    );
    assert.doesNotMatch(
      JSON.stringify([checkpoints, evidence]),
      /private-device|secret-zone|hidden-identity/,
    );
  }
});

test("Genesis needs both first Owner claims and leaves pending, hidden and revoked records untouched", async (t) => {
  for (const db of await hosts(t)) {
    const { record, write, send, app, admin, url, head, load } =
      await setup(db);
    const draft = (await record({ changes: [await ordinary()] })).commit;
    const proposal = await app.request(url + "/commits", {
      method: "POST",
      headers: {
        Authorization: "Bearer " + admin.token,
        "Idempotency-Key": id(),
        "Content-Type": "application/json",
      },
      body: JSON.stringify(draft),
    });
    assert.equal(proposal.status, 201);
    await write(await record({ changes: [await ordinary()] }));
    await write(await record({ revocation: compromise() }));
    const before = await head();
    const genesis = await record({
      genesis: {
        ...initial.commit.genesis!,
        previous: { revision: before.revision, digest: before.digest! },
      },
    });
    const scoped = await issueDevice(db, await load(), id(), {
      name: "restricted",
      permission: "admin",
      scope: { kinds: ["DeviceGrant"] },
      expiresAt: null,
    });
    assert.equal((await send(genesis, scoped.token)).status, 403);
    for (const field of ["commit", "checkpoint"] as const) {
      const bad = structuredClone(genesis);
      bad[field]!.signatures[0].keyId = "SHA256:" + "A".repeat(43);
      assert.equal((await send(bad)).status, 400);
      genesis[field]!.signatures = [
        bad[field]!.signatures[0],
        ...genesis[field]!.signatures,
      ];
    }
    for (const field of ["commit", "checkpoint"] as const) {
      const list = genesis[field]!.signatures;
      list.unshift(
        { ...list[1], algorithm: "future-key@sync.invalid" },
        { ...list[1], purpose: field === "commit" ? "checkpoint" : "commit" },
      );
      const unapproved = structuredClone(genesis);
      unapproved[field]!.signatures = list.slice(0, 2);
      assert.equal((await send(unapproved)).status, 400);
    }
    const duplicate = structuredClone(genesis);
    duplicate.commit.genesis!.recoveryKey = duplicate.commit.genesis!.owner;
    duplicate.checkpoint!.genesis = duplicate.commit.genesis;
    duplicate.checkpoint!.root = (await commitStatement(duplicate.commit)).root;
    assert.equal((await send(duplicate)).status, 400);
    assert.deepEqual(await head(), before);
    const retained = () =>
      Promise.all(
        ["proposals", "resources", "denials", "tokens"].map((table) =>
          db.read("SELECT * FROM " + table + " ORDER BY rowid"),
        ),
      );
    const previous = await retained();
    assert.equal((await send(genesis)).status, 201);
    assert.deepEqual(await retained(), previous);
    assert.equal((await head()).revision, before.revision + 1);
  }
});

test("empty projections retain paged public succession evidence without hidden Commit counts or notes", async (t) => {
  for (const db of await hosts(t)) {
    const { write, record, send, get, reader, load, namespaceId } =
      await setup(db);
    const key = initial.commit.genesis!.owner;
    const successor = Buffer.from(key.split(" ")[1], "base64");
    successor[successor.length - 1] ^= 1;
    const rotate = {
      type: "rotate" as const,
      key: "ssh-ed25519 " + successor.toString("base64"),
    };
    await assert.rejects(
      write(await record({ authority: rotate })),
      denied(409),
    );
    await write(await record({ genesis: initial.commit.genesis }));
    const hidden = await record({ changes: [await ordinary()] });
    await write(hidden);
    const scoped = await issueDevice(db, await load(), id(), {
      name: "not-public",
      permission: "admin",
      scope: { kinds: ["DeviceGrant"] },
      expiresAt: null,
    });
    const attempt = await record({ authority: rotate });
    assert.equal((await send(attempt, scoped.token)).status, 403);
    const note = structuredClone(attempt);
    note.commit.authority!.key += " not-public";
    assert.equal((await send(note)).status, 400);
    const unknown = structuredClone(attempt);
    Object.assign(unknown.commit.authority!, {
      labels: { note: "not-public" },
    });
    assert.equal((await send(unknown)).status, 400);
    const first = await (await get("/trust-evidence?limit=1")).json();
    assert.equal(first.nextCursor, null);
    const transitions: NonNullable<Commit["authority"]>[] = [
      rotate,
      { type: "grant", key, scope: "configuration" },
      { type: "withdraw", key },
      { type: "setRecovery", key },
      { type: "recoverOwner", key: rotate.key, clearAdmins: true },
      { type: "setRecovery", key: null },
    ];
    const expected = [];
    for (const authority of transitions) {
      const body = await record({ authority });
      assert.equal((await send(body)).status, 201);
      expected.push({
        authority,
        version: body.candidate,
        commitId: body.commit.commitId,
        signatures: body.commit.signatures,
        type: authority.type,
        digest: await digest(await commitStatement(body.commit)),
      });
    }
    await write(await record({ revocation: compromise() }));
    const view = await (await get("/changes")).json();
    assert.deepEqual(view.items, []);
    const next = (cursor: string) =>
      get("/trust-evidence?limit=2&cursor=" + cursor);
    const page = await (await get("/trust-evidence?limit=1")).json();
    const items = [];
    let cursor = page.nextCursor;
    while (cursor) {
      const result = await (await next(cursor)).json();
      items.push(...result.items);
      cursor = result.nextCursor;
    }
    assert.deepEqual(items, expected);
    const checkpoints = await (await get("/checkpoints")).json();
    assert.equal(checkpoints.items.length, 9);
    assert.equal(
      (await (await get("/revocations")).json()).directoryVersion,
      1,
    );
    assert.doesNotMatch(
      JSON.stringify({ items, checkpoints, page }),
      /hidden-identity|private-device|secret-zone|not-public|"count"|resourceId|labels|"content"|issuerId/,
    );
    const renew = await (await get("/trust-evidence?limit=1")).json();
    await write(await record({ authority: rotate }));
    assert.equal((await next(renew.nextCursor)).status, 410);
    await db.batch([
      {
        sql: "UPDATE tokens SET info=json_set(info,'$.state','revoked') WHERE ns=? AND id=?",
        args: [namespaceId, reader.info.tokenId],
      },
    ]);
    assert.equal((await next(page.nextCursor)).status, 401);
  }
});

test("Genesis repair preserves damaged evidence atomically and cannot replace the initial signatures", async (t) => {
  const alerts = t.mock.method(console, "error", () => {});
  for (const db of await hosts(t)) {
    const { write, record, admin, app, url, load, head, get, namespaceId } =
      await setup(db);
    const endpoint = url + "/genesis";
    const observe = () =>
      app.request(endpoint, {
        headers: { Authorization: "Bearer " + admin.token },
      });
    assert.equal((await observe()).status, 404);
    const original = await record({ genesis: initial.commit.genesis });
    const accepted = await write(original);
    await write(await record({ revocation: compromise() }));
    const current = await head();
    const verificationPage = await (await get("/checkpoints?limit=1")).json();
    const retained = await db.read("SELECT * FROM denials");
    const key = id();
    const repair = (
      tag: string,
      body = original,
      client = app,
      token = admin.token,
      request = key,
    ) =>
      client.request(endpoint, {
        method: "PUT",
        headers: {
          Authorization: "Bearer " + token,
          "Content-Type": "application/json",
          "Idempotency-Key": request,
          "If-Match": tag,
        },
        body: JSON.stringify(body),
      });
    const intact = await observe();
    assert.equal(intact.status, 200);
    assert.equal((await repair(intact.headers.get("ETag")!)).status, 409);
    assert.equal((await get("/genesis")).status, 403);
    const scoped = await issueDevice(db, await load(), id(), {
      permission: "admin",
      scope: { kinds: ["DeviceGrant"] },
      name: "restricted",
      expiresAt: null,
    });
    const damaged = '{"bad":"invalid stored JSON"';
    await db.batch([
      {
        sql: "UPDATE publications SET body=? WHERE ns=? AND revision=1",
        args: [damaged, namespaceId],
      },
      {
        sql: "UPDATE namespaces SET quota=used WHERE id=?",
        args: [namespaceId],
      },
    ]);
    const observed = await observe();
    assert.equal(observed.status, 200);
    assert.deepEqual((await observed.json()).receipt, accepted);
    const tag = observed.headers.get("ETag")!;
    assert.equal((await repair(tag, original, app, scoped.token)).status, 403);
    assert.equal((await repair(intact.headers.get("ETag")!)).status, 412);
    const regenerated = structuredClone(original);
    regenerated.commit.signatures.push(regenerated.commit.signatures[0]);
    assert.equal((await repair(tag, regenerated)).status, 409);
    const interrupted = createApp(
      {
        read: db.read.bind(db),
        batch: (statements) =>
          db.batch([
            ...statements,
            { sql: "INSERT INTO sync_schema VALUES(0),(0)" },
          ]),
      },
      secret(),
    );
    const alertCount = alerts.mock.callCount();
    assert.equal((await repair(tag, original, interrupted)).status, 409);
    assert.equal(alerts.mock.callCount(), alertCount + 1);
    assert.deepEqual(
      await db.read("SELECT body FROM publications WHERE revision=1"),
      [{ body: damaged }],
    );
    assert.deepEqual(await db.read("SELECT * FROM genesis_repairs"), []);
    assert.deepEqual(
      await db.read("SELECT * FROM audit WHERE operation='restore-genesis'"),
      [],
    );
    assert.deepEqual(
      await db.read("SELECT * FROM receipts WHERE request=?", key),
      [],
    );
    assert.deepEqual(await db.read("SELECT * FROM emergency"), []);
    assert.equal((await repair(tag)).status, 204);
    assert.equal((await repair(tag)).status, 204);
    assert.equal((await repair(tag, regenerated)).status, 409);
    assert.equal(
      (await repair(tag, original, app, admin.token, id())).status,
      412,
    );
    assert.deepEqual(await db.read("SELECT body FROM genesis_repairs"), [
      { body: damaged },
    ]);
    assert.deepEqual(
      await db.read(
        "SELECT actor,target FROM audit WHERE operation='restore-genesis'",
      ),
      [{ actor: admin.info.tokenId, target: accepted.commitId }],
    );
    assert.deepEqual(await db.read("SELECT * FROM denials"), retained);
    assert.deepEqual(await head(), current);
    assert.equal(
      (await get("/checkpoints?cursor=" + verificationPage.nextCursor)).status,
      410,
    );
    assert.equal(
      (await (await observe()).json()).observedDigest,
      accepted.digest,
    );
    assert.deepEqual(
      (await (await get("/checkpoints")).json()).items[0],
      original.checkpoint,
    );
  }
});

test("freeze preserves signed history, fences a pending write and permits protected export", async (t) => {
  for (const db of await hosts(t)) {
    const { app, url, load, record, write, head, admin, reader, namespaceId } =
      await setup(db);
    const epoch = (await head()).epoch;
    const body = { epoch, reason: "unrecoverable_genesis", confirmed: true };
    const request = id();
    const freeze = (
      tag: string,
      token = admin.token,
      data = body,
      key = request,
    ) =>
      app.request(url + "/freeze", {
        method: "POST",
        headers: {
          Authorization: "Bearer " + token,
          "Idempotency-Key": key,
          "Content-Type": "application/json",
          ...(tag ? { "If-Match": tag } : {}),
        },
        body: JSON.stringify(data),
      });
    const unsigned = await publicationTag((await load()).row);
    assert.equal((await freeze(unsigned)).status, 409);
    await write(await record({ genesis: initial.commit.genesis }));
    const scoped = await issueDevice(db, await load(), id(), {
      permission: "admin",
      scope: { names: ["one"] },
      name: "limited",
      expiresAt: null,
    });
    const prior = await head();
    const { row, actor } = await load();
    const tag = await publicationTag(row);
    const pending = await record({ changes: [await ordinary()] });
    assert.equal((await freeze("", admin.token)).status, 428);
    assert.equal((await freeze(unsigned)).status, 412);
    assert.equal((await freeze(tag, reader.token)).status, 403);
    assert.equal((await freeze(tag, scoped.token)).status, 403);
    assert.equal(
      (await freeze(tag, admin.token, { ...body, confirmed: false })).status,
      400,
    );
    assert.equal(
      (await freeze(tag, admin.token, { ...body, epoch: id() })).status,
      409,
    );
    assert.equal((await freeze(tag)).status, 204);
    assert.equal((await freeze(tag)).status, 204);
    assert.equal((await freeze(tag, admin.token, body, id())).status, 409);
    await assert.rejects(publish(db, row, actor, pending, id(), tag));
    await assert.rejects(write(pending));
    assert.deepEqual(await head(), { ...prior, frozen: true });
    assert.equal(
      (
        await db.read(
          "SELECT seq FROM audit WHERE ns=? AND operation='freeze'",
          namespaceId,
        )
      ).length,
      1,
    );
    const restarted = createApp(db, secret());
    const headers = { Authorization: "Bearer " + admin.token };
    const info = await restarted.request(url, { headers });
    assert.deepEqual(await info.json(), {
      namespaceId,
      epoch,
      name: "evidence",
      mode: "signed",
      frozen: true,
    });
    const exportArchive = (token: string) =>
      restarted.request(url + "/exports", {
        method: "POST",
        headers: {
          Authorization: "Bearer " + token,
          "Content-Type": "application/json",
          "Idempotency-Key": id(),
        },
        body: JSON.stringify({ epoch, confirmed: true }),
      });
    assert.equal((await exportArchive(reader.token)).status, 403);
    const manifest = await exportArchive(admin.token);
    assert.equal(manifest.status, 201);
    const archive = (await manifest.json()) as { digest: string };
    const chunk = await restarted.request(
      url + "/exports/" + archive.digest + "/chunks/0",
      { headers },
    );
    assert.equal(chunk.status, 200);
    const text = await chunk.text();
    assert.match(text, /"operation":"freeze"/);
    assert.ok(!text.includes(admin.token));
    const next = await setup(db);
    await next.write(await next.record({ genesis: initial.commit.genesis }));
    assert.notEqual(next.namespaceId, namespaceId);
    assert.equal((await next.head()).frozen, false);
    assert.equal((await next.app.request(next.url, { headers })).status, 401);
  }
});

test("freeze survives reopening the SQLite database", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pathchord-freeze-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "sync.sqlite");
  const db = openSQLite(path, true);
  await initialize(db);
  const { app, url, load, admin, write, record } = await setup(db);
  await write(await record({ genesis: initial.commit.genesis }));
  const { row } = await load();
  const headers = { Authorization: "Bearer " + admin.token };
  const response = await app.request(url + "/freeze", {
    method: "POST",
    headers: {
      ...headers,
      "Content-Type": "application/json",
      "Idempotency-Key": id(),
      "If-Match": await publicationTag(row),
    },
    body: JSON.stringify({
      epoch: row.epoch,
      confirmed: true,
      reason: "unrecoverable_genesis",
    }),
  });
  assert.equal(response.status, 204);
  db.close();
  const reopened = openSQLite(path, false);
  t.after(() => reopened.close());
  const info = await createApp(reopened, secret()).request(url, { headers });
  assert.equal((await info.json()).frozen, true);
});

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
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
  return { namespaceId, reader, load, get, write, send, record, head };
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

import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { canonicalize, parseStrict } from "../src/jcs.ts";
import {
  tree,
  commitStatement,
  checkpointStatement,
  verifyInclusion,
  digest,
  type Proof,
} from "../src/merkle.ts";
import {
  candidate,
  planPublication,
  type Snapshot,
  type Head,
  type Receipt,
} from "../src/publication.ts";
import { groupView } from "../src/selection.ts";
import { purposes, type Publication, type Signature } from "../src/protocol.ts";

type Vector = {
  body: Publication;
  receipt: Receipt;
  head: Head;
  statement: Awaited<ReturnType<typeof commitStatement>>;
};
const { owner, empty, legacy, populated, history, proofs } = parseStrict(
  readFileSync(
    new URL("../fixtures/publications.json", import.meta.url),
    "utf8",
  ),
) as {
  owner: string;
  empty: Vector;
  legacy: Vector;
  populated: Vector;
  history: Vector[];
  proofs: Proof[];
};

function start(v: Vector): Snapshot {
  return {
    head: {
      ...v.body.candidate,
      revision: 0,
      checkpoint: null,
      digest: null,
      frozen: false,
    },
    resources: new Map(),
  };
}

async function advance(snapshot: Snapshot, v: Vector) {
  const result = await planPublication(snapshot, v.body, true);
  assert.equal(result.replay, false);
  assert.deepEqual(result.receipt, v.receipt);
  assert.deepEqual(result.head, v.head);
  return {
    head: result.head,
    resources: new Map([...snapshot.resources, ...result.updates]),
  };
}

test("OpenSSH verifies distinct canonical Commit and Checkpoint statements", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pathchord-verify-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const signers = join(dir, "signers");
  const file = join(dir, "evidence");
  writeFileSync(signers, "owner " + owner + "\n");
  function verify(
    data: unknown,
    sig: Signature,
    purpose: Signature["purpose"],
  ) {
    writeFileSync(file, sig.signature);
    const result = spawnSync(
      "ssh-keygen",
      [
        "-Y",
        "verify",
        "-f",
        signers,
        "-I",
        "owner",
        "-n",
        purposes[purpose],
        "-s",
        file,
      ],
      { input: canonicalize(data) },
    );
    if (result.error) throw result.error;
    return result.status === 0;
  }
  for (const v of [empty, populated, ...history]) {
    const { commit, checkpoint } = v.body;
    assert.ok(checkpoint);
    const statement = checkpointStatement(checkpoint);
    assert.ok(verify(v.statement, commit.signatures[0], "commit"));
    assert.ok(verify(statement, checkpoint.signatures[0], "checkpoint"));
    assert.ok(!verify(v.statement, commit.signatures[0], "checkpoint"));
    assert.ok(
      !verify(
        { ...statement, revision: statement.revision + 1 },
        checkpoint.signatures[0],
        "checkpoint",
      ),
    );
    if (commit.genesis) {
      assert.equal(commit.genesis.owner, owner);
      assert.ok(
        !verify(
          { ...v.statement, genesis: { ...commit.genesis, owner: "changed" } },
          commit.signatures[0],
          "commit",
        ),
      );
    }
  }
});

test("both Genesis baselines transition exactly once without ordinary edits", async () => {
  const prior = await advance(start(legacy), legacy);
  for (const [snapshot, v] of [
    [start(empty), empty],
    [prior, populated],
  ] as const) {
    assert.deepEqual(await commitStatement(v.body.commit), v.statement);
    assert.equal(v.body.commit.changes.length, 0);
    await assert.rejects(
      planPublication(snapshot, v.body, false),
      /full Admin/,
    );
    const next = await advance(snapshot, v);
    assert.deepEqual(next.resources, snapshot.resources);
    assert.ok(next.head.checkpoint);
    await assert.rejects(planPublication(next, v.body, true), /stale/);
    const replay = await planPublication(
      { ...next, receipt: v.receipt },
      v.body,
      true,
    );
    assert.deepEqual(replay, { replay: true, receipt: v.receipt });
  }
  const stale = structuredClone(populated.body);
  stale.commit.genesis!.previous = null;
  await assert.rejects(planPublication(prior, stale, true), /baseline/);
  await assert.rejects(
    planPublication(
      { ...prior, head: { ...prior.head, revision: 2 } },
      populated.body,
      true,
    ),
    /stale/,
  );
});
test("signed create and two offline renames retain parent receipts", async () => {
  let snapshot = await advance(await advance(start(legacy), legacy), populated);
  for (const v of history) {
    assert.deepEqual(await commitStatement(v.body.commit), v.statement);
    const before = canonicalize(snapshot.head);
    for (const mutation of [
      "parent",
      "root",
      "unsigned",
      "epoch",
      "duplicate",
    ]) {
      const bad = structuredClone(v.body);
      if (mutation === "parent") bad.checkpoint!.parentDigest = null;
      if (mutation === "root") bad.checkpoint!.root = "0".repeat(64);
      if (mutation === "unsigned") bad.commit.signatures = [];
      if (mutation === "epoch") bad.commit.epoch = crypto.randomUUID();
      if (mutation === "duplicate")
        bad.commit.changes.push(bad.commit.changes[0]);
      await assert.rejects(planPublication(snapshot, bad, false));
      assert.equal(canonicalize(snapshot.head), before);
    }
    snapshot = await advance(snapshot, v);
  }
  const first = history[0];
  assert.deepEqual(
    (
      await planPublication(
        { ...snapshot, receipt: first.receipt },
        first.body,
        false,
      )
    ).receipt,
    first.receipt,
  );
  const changed = structuredClone(first.body);
  changed.commit.changes.reverse();
  await assert.rejects(
    planPublication({ ...snapshot, receipt: first.receipt }, changed, false),
    /reused/,
  );
  assert.equal(
    snapshot.resources.get(first.body.commit.changes[0].resourceId)?.revision,
    5,
  );
});

test("restricted proof contains no hidden manifest, labels or statistics", async () => {
  const { changes } = history[0].body.commit;
  const statement = history[0].statement;
  const batch = await tree(changes);
  assert.equal(batch.root, statement.root);
  for (const [i, c] of changes.entries()) {
    assert.deepEqual(batch.proof(i), proofs[i]);
    assert.ok(await verifyInclusion(c, proofs[i], statement));
    assert.ok(
      !(await verifyInclusion(
        c,
        { ...proofs[i], siblings: [...proofs[i].siblings, "0".repeat(64)] },
        statement,
      )),
    );
    assert.ok(
      !(await verifyInclusion({ ...c, content: {} }, proofs[i], statement)),
    );
  }
  const visible = changes[0];
  assert.deepEqual(visible.content, { egressRef: "private-hongkong" });
  const response = JSON.stringify({
    visible,
    proof: batch.proof(0),
    statement,
  });
  assert.ok(!response.includes("hidden.example.invalid"));
  for (const extra of ["manifest", "labels", "statistics"]) {
    assert.ok(
      !(await verifyInclusion(
        visible,
        { ...proofs[0], [extra]: {} },
        statement,
      )),
    );
  }
  const match = (c: typeof visible) => c.resourceId === visible.resourceId;
  assert.deepEqual(
    groupView(changes, match, () => true),
    [{ changes: [visible], truncated: false }],
  );
  assert.deepEqual(
    groupView(changes, () => true, match),
    [{ changes: [visible], truncated: true }],
  );
  const tampered = { ...visible, content: { egressRef: "other" } };
  tampered.digest = await digest(tampered.content);
  assert.ok(!(await verifyInclusion(tampered, proofs[0], statement)));
});

test("draft review, rejection and signature do not allocate a formal Revision", async () => {
  const { propose, review } = await import("../src/review.ts");
  const snapshot = start(legacy);
  const draft = structuredClone(history[0].body.commit);
  const evidence = draft.signatures;
  draft.signatures = [];
  const receipt = await propose(snapshot.head, draft);
  assert.ok(!("revision" in receipt));
  const approve = {
    epoch: draft.epoch,
    digest: receipt.digest,
    decision: "approve" as const,
    signatures: evidence,
  };
  assert.ok(!("revision" in (await review(snapshot.head, draft, approve))));
  assert.ok(
    !(
      "revision" in
      (await review(snapshot.head, draft, {
        epoch: draft.epoch,
        digest: receipt.digest,
        decision: "reject",
      }))
    ),
  );
  draft.changes[0].metadata.name = "other";
  await assert.rejects(review(snapshot.head, draft, approve), /changed/);
  assert.equal(candidate(snapshot.head).revision, 1);
  const next = await advance(snapshot, legacy);
  assert.equal(next.head.checkpoint, null);
  assert.equal(next.head.revision, 1);
  assert.deepEqual(legacy.body.commit.signatures, []);
});

test("Merkle batch bounds and odd levels", async () => {
  const c = history[0].body.commit.changes[0];
  await assert.rejects(tree([]));
  await assert.rejects(tree(Array(1025).fill(c)));
  for (const count of [1, 2, 5, 17, 1024]) {
    const built = await tree(Array(count).fill(c));
    assert.ok(
      await verifyInclusion(c, built.proof(count - 1), {
        count,
        root: built.root,
      }),
    );
    assert.ok(built.proof(0).siblings.length <= 10);
    assert.throws(() => built.proof(count));
  }
});

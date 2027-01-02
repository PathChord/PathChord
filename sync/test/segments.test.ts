import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { manifest } from "../src/segments.ts";
test("ordered epoch descriptors match Rust vectors", async () => {
  for (const { segments, root } of JSON.parse(
    readFileSync(new URL("../fixtures/segments.json", import.meta.url), "utf8"),
  )) {
    const descriptors = Array.from({ length: segments }, (_, index) => ({
      index,
      count: 1,
      bytes: 101 + index,
      digest: "01".repeat(32),
      root: "02".repeat(32),
    }));
    if (!segments) await assert.rejects(manifest(descriptors));
    else assert.equal((await manifest(descriptors)).value.root, root);
  }
});
import { verifyDescriptor, commitment } from "../src/segments.ts";
test("descriptor proofs bind order and the reviewed transition", async () => {
  const ds = Array.from({ length: 129 }, (_, index) => ({
    index,
    count: 1,
    bytes: 101 + index,
    digest: "01".repeat(32),
    root: "02".repeat(32),
  }));
  const { proof, value } = await manifest(ds);
  for (const i of [0, 3, 128]) {
    assert(await verifyDescriptor(ds[i], proof(i), value));
    assert(
      !(await verifyDescriptor(
        { ...ds[i], index: (i + 1) % ds.length },
        proof(i),
        value,
      )),
    );
    assert(
      !(await verifyDescriptor(ds[i], [...proof(i), "00".repeat(32)], value)),
    );
  }
  assert.notEqual(
    await commitment(value, { decisionDigest: "a" }),
    await commitment(value, { decisionDigest: "b" }),
  );
});
import { negotiate } from "../src/segments.ts";
import { epochStatement } from "../src/epochs.ts";
import { digest } from "../src/merkle.ts";
test("unsupported hosts receive no POST and legacy commit encoding is unchanged", async () => {
  let calls = 0;
  await assert.rejects(
    negotiate(
      "https://old.invalid",
      crypto.randomUUID(),
      "x".repeat(43),
      async (_, init) => {
        calls++;
        assert(!init?.body);
        assert.equal(init?.redirect, "error");
        return new Response(null, { status: 404 });
      },
    ),
  );
  assert.equal(calls, 1);
  const commit = JSON.parse(
    readFileSync(
      new URL("../fixtures/publications.json", import.meta.url),
      "utf8",
    ),
  ).legacy.body.commit;
  const transition = { decisionDigest: "aa".repeat(32) };
  const { namespaceId, epoch, commitId } = commit;
  assert.deepEqual(
    await epochStatement({ ...commit, transition, changes: [] }),
    {
      version: 1,
      hash: "sha256",
      namespaceId,
      epoch,
      commitId,
      count: 0,
      transition,
      root: await digest({ transition }),
    },
  );
});

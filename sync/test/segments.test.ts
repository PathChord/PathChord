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

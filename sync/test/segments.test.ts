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

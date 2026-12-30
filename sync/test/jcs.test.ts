import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { parse } from "yaml";
import { canonicalize, parseStrict } from "../src/jcs.ts";

const fixtures = JSON.parse(
  readFileSync(new URL("../fixtures/jcs.json", import.meta.url), "utf8"),
);
for (const { name, source, canonical, sha256, yaml = [] } of fixtures.valid) {
  test("canonical bytes and digest: " + name, () => {
    const text = canonicalize(parseStrict(source));
    assert.equal(text, canonical);
    assert.equal(canonicalize(parseStrict(text)), text);
    assert.equal(createHash("sha256").update(text).digest("hex"), sha256);
    for (const input of yaml) assert.equal(canonicalize(parse(input)), text);
  });
}
test("reject invalid wire data", () => {
  for (const source of fixtures.invalid)
    assert.throws(() => parseStrict(source), SyntaxError, source);
  const nested = (depth: number) => "[".repeat(depth) + "0" + "]".repeat(depth);
  assert.doesNotThrow(() => parseStrict(nested(127)));
  assert.throws(() => parseStrict(nested(128)));
});
test("reject non-JSON runtime values instead of silently rewriting them", () => {
  for (const value of [
    undefined,
    NaN,
    Infinity,
    1n,
    new Date(),
    new Array(2),
    { nested: undefined },
    "\ud800",
  ]) {
    assert.throws(() => canonicalize(value));
  }
});

test("dedicated evidence statements use the same roots as the Rust verifier", async () => {
  const { commitStatement } = await import("../src/merkle.ts");
  const fixtures = JSON.parse(
    readFileSync(
      new URL("../fixtures/evidence-statements.json", import.meta.url),
      "utf8",
    ),
  );
  for (const { commit, statement } of fixtures) {
    assert.deepEqual(await commitStatement(commit), statement);
    await assert.rejects(commitStatement({ ...commit, genesis: {} }));
  }
});

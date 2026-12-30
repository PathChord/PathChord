import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { Ajv2020 } from "ajv/dist/2020.js";
import { fullFormats } from "ajv-formats/dist/formats.js";
import { parse } from "yaml";
import {
  maxChangePageBytes,
  maxBodyBytes,
  maxChanges,
} from "../src/protocol.ts";

const read = (path: string) =>
  readFileSync(new URL(path, import.meta.url), "utf8");
const api = parse(read("../openapi.yaml"));
const fixtures = JSON.parse(read("../fixtures/api-v1.json"));
const vectors = JSON.parse(read("../fixtures/publications.json"));
const limits = api["x-draft-limits"];

// Resolve the OpenAPI components as a single JSON Schema document. Referenced
// schemas share definitions and no validator fetches an external resource.
const ajv = new Ajv2020({
  strict: true,
  strictRequired: false,
  allErrors: true,
});
ajv.addFormat("uuid", fullFormats.uuid);
ajv.addFormat("date-time", fullFormats["date-time"]);
const id = "https://sync.example.invalid/api/v1/schema";
const defs = JSON.parse(
  JSON.stringify(api.components.schemas).replaceAll(
    "#/components/schemas/",
    "#/$defs/",
  ),
);
ajv.addSchema({ $defs: defs }, id);

function check(name: string, payload: unknown, expected = true) {
  const validate = ajv.getSchema(id + "#/$defs/" + name);
  assert.ok(validate, "Missing schema: " + name);
  assert.equal(
    validate(payload),
    expected,
    name + ": " + ajv.errorsText(validate.errors),
  );
}

test("v1 has local references, unique operations and explicit access and write conditions", () => {
  assert.equal(api.openapi, "3.1.0");
  assert.match(api.servers[0].url, /^https:\/\/[^/]+\/api\/v1$/);
  assert.deepEqual(api.security, [{ NamespaceToken: [] }]);
  const ids = new Set<string>();
  for (const path of Object.keys(api.paths)) {
    const item = api.paths[path];
    const variables = Array.from(path.matchAll(/\{(\w+)\}/g), (m) => m[1]);
    const declared = (item.parameters ?? []).map(
      (p: { $ref: string }) =>
        api.components.parameters[p.$ref.split("/").at(-1)!].name,
    );
    assert.deepEqual(declared, variables);
    for (const method of Object.keys(item).filter(
      (key) => key !== "parameters",
    )) {
      const {
        operationId,
        parameters = [],
        security,
        responses,
      } = item[method];
      assert.ok(operationId && !ids.has(operationId), operationId);
      ids.add(operationId);
      assert.ok(responses.default);
      if (security?.length === 0) assert.equal(operationId, "redeemInvitation");
      if (method !== "get")
        assert.ok(
          parameters.some(
            (p: { $ref: string }) =>
              p.$ref === "#/components/parameters/IdempotencyKey",
          ),
          operationId,
        );
    }
  }
  for (const [, ref] of JSON.stringify(api).matchAll(/"\$ref":"([^"]+)"/g)) {
    assert.ok(ref.startsWith("#/components/"));
    assert.ok(
      ref
        .split("/")
        .slice(1)
        .reduce((entry, key) => entry[key], api),
      ref,
    );
  }
  for (const name of Object.keys(defs))
    assert.ok(ajv.getSchema(id + "#/$defs/" + name), name);
  const publish = api.paths["/namespaces/{namespaceId}/publications"].post;
  assert.ok(
    publish.parameters.some(
      (p: { $ref: string }) => p.$ref === "#/components/parameters/IfMatch",
    ),
  );
  assert.ok(publish.responses["412"]);
  assert.ok(
    api.paths["/namespaces/{namespaceId}/manifest"].get.responses["304"],
  );
  assert.ok(!api.paths["/namespaces/{namespaceId}/checkpoints"].post);
});

test("draft examples and rejection fixtures conform to their named schemas", () => {
  for (const [name, value] of fixtures.valid) check(name, value);
  for (const [name, value] of fixtures.invalid) check(name, value, false);
  for (const [name, schema] of Object.entries(api.components.schemas) as [
    string,
    { examples?: unknown[] },
  ][]) {
    for (const value of schema.examples ?? []) check(name, value);
  }
});

test("shared publication fixtures include unsigned, Genesis and signed descendants", () => {
  for (const { body, receipt } of [
    vectors.empty,
    vectors.legacy,
    vectors.populated,
    ...vectors.history,
  ]) {
    check("Publication", body);
    check("PublicationReceipt", receipt);
    check("ProposalReceipt", receipt, false);
    check("Proposal", body.commit, body.operation !== "genesis");
    const { revision, ...proposal } = receipt;
    assert.equal(revision, body.candidate.revision);
    check("PublicationReceipt", proposal, false);
    check("ProposalReceipt", proposal);
  }
  for (const proof of vectors.proofs) check("Proof", proof);
  const init = vectors.empty.body;
  check("Publication", { ...init, operation: "publish" }, false);
  check("Publication", { ...init, checkpoint: null }, false);
  check(
    "Publication",
    { ...init, commit: { ...init.commit, signatures: [] } },
    false,
  );
  check(
    "Publication",
    {
      ...init,
      checkpoint: { ...init.checkpoint, signatures: init.commit.signatures },
    },
    false,
  );
  check(
    "Publication",
    {
      ...init,
      checkpoint: { ...init.checkpoint, parentDigest: "a".repeat(64) },
    },
    false,
  );
  const first = vectors.history[0].body;
  check(
    "Publication",
    { ...first, commit: { ...first.commit, signatures: [] } },
    false,
  );
  check("Checkpoint", { ...first.checkpoint, parentDigest: null }, false);
  const change = first.commit.changes[0];
  check("Change", { ...change, base: { revision: 1 } }, false);
  check(
    "Change",
    { ...change, operation: "delete", base: { revision: 1 } },
    false,
  );
  check(
    "Change",
    {
      ...change,
      operation: "update",
      base: { revision: 1, commitId: first.commit.commitId },
    },
    false,
  );
  check("Change", {
    ...change,
    operation: "delete",
    base: { revision: 1 },
    content: null,
  });
});

test("limits and structural bounds match the protocol", () => {
  assert.equal(limits.maxChangesPerCommit, maxChanges);
  assert.equal(limits.maxWireBytes, maxBodyBytes);
  assert.equal(limits.maxChangePageBytes, maxChangePageBytes);
  assert.equal(limits.maxExpandedBytes, maxBodyBytes);
  assert.equal(limits.maxProofSteps, Math.ceil(Math.log2(maxChanges)));
  assert.ok(limits.maxRetryAttempts > 0);
  assert.ok(
    limits.initialBackoffMs > 0 &&
      limits.initialBackoffMs <= limits.maxBackoffMs,
  );
  const commit = vectors.legacy.body.commit;
  check("Commit", { ...commit, changes: [] }, false);
  check(
    "Commit",
    { ...commit, changes: Array(maxChanges + 1).fill(commit.changes[0]) },
    false,
  );
  check(
    "Proof",
    {
      count: maxChanges,
      index: 0,
      siblings: Array(limits.maxProofSteps + 1).fill("a".repeat(64)),
    },
    false,
  );
  const limit = ajv.compile(api.components.parameters.Limit.schema);
  assert.ok(limit(limits.maxPageItems));
  assert.ok(!limit(limits.maxPageItems + 1));
  assert.ok(!limit(0));
});

test("conditional publication requests and receipts bind to route schemas", () => {
  const ns = api.paths;
  const schemaOf = (media: {
    content: Record<string, { schema: { $ref: string } }>;
  }) => media.content["application/json"].schema.$ref.split("/").at(-1)!;
  const publish = ns["/namespaces/{namespaceId}/publications"].post;
  const submit = ns["/namespaces/{namespaceId}/commits"].post;
  check(schemaOf(submit.requestBody), vectors.legacy.body.commit);
  check(schemaOf(submit.requestBody), vectors.empty.body.commit, false);
  check(schemaOf(submit.responses["201"]), vectors.empty.receipt, false);
  check(schemaOf(publish.requestBody), vectors.populated.body);
  check(schemaOf(publish.responses["201"]), vectors.populated.receipt);
  const candidate = ns["/namespaces/{namespaceId}/publications/candidate"].get;
  const first = {
    mode: "unsigned",
    head: null,
    checkpointDigest: null,
    candidate: vectors.empty.body.candidate,
  };
  check(schemaOf(candidate.responses["200"]), first);
  check(
    schemaOf(candidate.responses["200"]),
    { ...first, mode: "signed" },
    false,
  );
  const headers = api.components.parameters;
  check(schemaOf(ns["/namespaces/{namespaceId}/tokens"].post.requestBody), {
    name: "reader",
    permission: "read",
    expiresAt: null,
    scope: { namespaces: ["default"] },
  });
  assert.equal(headers.IfMatch.required, true);
  assert.equal(headers.IdempotencyKey.required, true);
  assert.equal(headers.IfNoneMatch.name, "If-None-Match");
  assert.equal(api.components.headers.RetryAfter.required, true);
});

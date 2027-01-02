// Compile the same OpenAPI request schemas for Node and Workers. Workers do
// not need eval, a YAML parser, or dynamic compilation on a request path.
import { readFileSync, mkdirSync, writeFileSync } from "node:fs";
import { Ajv2020 } from "ajv/dist/2020.js";
import { fullFormats } from "ajv-formats/dist/formats.js";
import standalone from "ajv/dist/standalone/index.js";
import { parse } from "yaml";
import { build } from "esbuild";

const api = parse(readFileSync("openapi.yaml", "utf8"));
const ajv = new Ajv2020({
  code: { source: true },
  strict: true,
  strictRequired: false,
});
for (const name of ["uuid", "date-time"])
  ajv.addFormat(name, fullFormats[name]);
const id = "https://sync.example.invalid/api/v1/schema";
const defs = JSON.parse(
  JSON.stringify(api.components.schemas).replaceAll(
    "#/components/schemas/",
    "#/$defs/",
  ),
);
// Retention removes payloads only from superseded unsigned changes.
const retained = ["resourceId", "kind", "metadata", "base"];
defs.RetainedCommit = {
  type: "object",
  additionalProperties: false,
  required: defs.Commit.required,
  properties: {
    ...Object.fromEntries(
      ["namespaceId", "epoch", "commitId"].map((k) => [
        k,
        defs.Commit.properties[k],
      ]),
    ),
    signatures: { const: [] },
    changes: {
      type: "array",
      minItems: 1,
      maxItems: 1024,
      items: {
        type: "object",
        additionalProperties: false,
        required: retained,
        properties: Object.fromEntries(
          retained.map((k) => [k, defs.Change.properties[k]]),
        ),
      },
    },
  },
};
ajv.addSchema({ $defs: defs }, id);
const schemaNames = [
  "NewNamespace",
  "Grant",
  "NewInvitation",
  "Redemption",
  "Commit",
  "Proposal",
  "Review",
  "Publication",
  "EpochPublication",
  "SegmentDescriptor",
  "EpochSegment",
  "HandoffRequest",
  "PublicationReceipt",
  "ProposalReceipt",
  "ReviewReceipt",
  "Selector",
  "Freeze",
  "Quota",
  "Retention",
  "RevisionPin",
  "ExportRequest",
  "ImportRequest",
  "RetainedCommit",
];
const formats = await import("ajv/dist/compile/codegen/index.js");
ajv.opts.code.formats = formats._`require("ajv-formats/dist/formats").fullFormats`;
const source = standalone(
  ajv,
  Object.fromEntries(schemaNames.map((n) => [n, id + "#/$defs/" + n])),
);
mkdirSync("dist", { recursive: true });
await build({
  stdin: { contents: source, resolveDir: process.cwd() },
  format: "esm",
  bundle: true,
  outfile: "dist/validate.js",
});
writeFileSync(
  "dist/validate.d.ts",
  "declare const validators: Record<" +
    schemaNames.map((n) => JSON.stringify(n)).join("|") +
    ", (value:unknown)=>boolean>;\nexport default validators;\n",
);

const assets = Object.fromEntries(
  ["index.html", "console.css"].map((name) => [
    name,
    readFileSync("web/" + name, "utf8"),
  ]),
);
const bundle = await build({
  entryPoints: ["web/console.js"],
  bundle: true,
  platform: "browser",
  format: "iife",
  write: false,
  minify: true,
});
assets["console.js"] = bundle.outputFiles[0].text;
writeFileSync(
  "dist/assets.js",
  "export default " + JSON.stringify(assets) + ";\n",
);
writeFileSync(
  "dist/assets.d.ts",
  "declare const assets: Record<string,string>;\nexport default assets;\n",
);

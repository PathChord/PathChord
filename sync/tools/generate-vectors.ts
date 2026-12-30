// Regenerating intentionally replaces all linked signatures. No private key is retained.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { canonicalize } from "../src/jcs.ts";
import {
  commitStatement,
  checkpointStatement,
  digest,
  tree,
  nonce,
} from "../src/merkle.ts";
import {
  purposes,
  type Commit,
  type Change,
  type Signature,
  type Publication,
  type Checkpoint,
} from "../src/protocol.ts";
import {
  candidate,
  genesisBaseline,
  planPublication,
  type Snapshot,
  type Head,
} from "../src/publication.ts";

const dir = mkdtempSync(join(tmpdir(), "pathchord-fixtures-"));
const key = join(dir, "owner");
const uuid = () => crypto.randomUUID();

try {
  execFileSync("ssh-keygen", [
    "-q",
    "-t",
    "ed25519",
    "-N",
    "",
    "-C",
    "",
    "-f",
    key,
  ]);
  const owner = readFileSync(key + ".pub", "utf8").trim();
  const keyId = execFileSync("ssh-keygen", ["-lf", key + ".pub"], {
    encoding: "utf8",
  }).split(" ")[1];
  function sign(value: unknown, purpose: Signature["purpose"]): Signature {
    const signature = execFileSync(
      "ssh-keygen",
      [
        "-q",
        "-Y",
        "sign",
        "-n",
        purposes[purpose],
        "-O",
        "hashalg=sha256",
        "-f",
        key,
      ],
      { input: canonicalize(value), encoding: "utf8" },
    );
    return {
      keyId,
      algorithm: "ssh-ed25519",
      hash: "sha256",
      format: "sshsig",
      version: 1,
      purpose,
      signature,
    };
  }
  const scope = { namespaceId: uuid(), epoch: uuid() };
  const initial: Head = {
    ...scope,
    revision: 0,
    checkpoint: null,
    digest: null,
    frozen: false,
  };
  let snapshot: Snapshot = { head: initial, resources: new Map() };
  const authorityDigest = await digest({ owner, recoveryKey: null });
  const revocationDigest = await digest([]);
  const state: Record<string, unknown> = {};
  async function issue(commit: Commit, signed = true) {
    const version = candidate(snapshot.head);
    const statement = await commitStatement(commit);
    let checkpoint: Checkpoint | null = null;
    if (signed) {
      commit.signatures = [sign(statement, "commit")];
      for (const change of commit.changes)
        state[change.resourceId] = {
          revision: version.revision,
          commitId: commit.commitId,
          digest: await digest(change),
        };
      checkpoint = {
        ...version,
        root: statement.root,
        commitId: commit.commitId,
        stateDigest: await digest(state),
        revocationDigest,
        revocationVersion: 0,
        authorityDigest,
        parentDigest: snapshot.head.checkpoint,
        signatures: [],
        ...(commit.genesis ? { genesis: commit.genesis } : {}),
      };
      checkpoint.signatures = [
        sign(checkpointStatement(checkpoint), "checkpoint"),
      ];
    }
    const body: Publication = {
      operation: commit.genesis ? "genesis" : "publish",
      candidate: version,
      commit,
      checkpoint,
    };
    const result = await planPublication(snapshot, body, true);
    if (result.replay) throw new Error("unexpected replay");
    snapshot = {
      head: result.head,
      resources: new Map([...snapshot.resources, ...result.updates]),
    };
    return { body, statement, receipt: result.receipt, head: result.head };
  }
  function genesis(): Commit {
    return {
      ...scope,
      commitId: uuid(),
      changes: [],
      signatures: [],
      genesis: {
        owner,
        recoveryKey: null,
        previous: genesisBaseline(snapshot.head),
      },
    };
  }
  const empty = await issue(genesis());
  // Independent populated Namespace, with a prior unsigned publication.
  scope.namespaceId = uuid();
  scope.epoch = uuid();
  snapshot = { head: { ...initial, ...scope }, resources: new Map() };
  const make = (changes: Change[]): Commit => ({
    ...scope,
    commitId: uuid(),
    changes,
    signatures: [],
  });
  async function create(
    kind: string,
    name: string,
    content: Change["content"],
    groupId: string,
  ): Promise<Change> {
    return {
      kind,
      resourceId: uuid(),
      groupId,
      metadata: { namespace: "default", name },
      content,
      nonce: nonce(),
      operation: "create",
      base: null,
      digest: await digest(content),
    };
  }
  const legacy = await issue(
    make([await create("Example", "legacy", { approved: false }, uuid())]),
    false,
  );
  const populated = await issue(genesis());
  const group = uuid();
  const first = make([
    await create(
      "ExampleRule",
      "visible",
      { egressRef: "private-hongkong" },
      group,
    ),
    await create(
      "ExampleExit",
      "private-hongkong",
      { host: "hidden.example.invalid" },
      group,
    ),
    await create("Example", "separate", { priority: 1 }, uuid()),
  ]);
  function edit(previous: Commit, name: string) {
    return make([
      {
        ...previous.changes[0],
        metadata: { namespace: "default", name },
        nonce: nonce(),
        operation: "update",
        base: { commitId: previous.commitId },
      },
    ]);
  }
  const second = edit(first, "renamed");
  const third = edit(second, "final");
  const batch = await tree(first.changes);
  const proofs = first.changes.map((_, i) => batch.proof(i));
  const history = [];
  for (const c of [first, second, third]) history.push(await issue(c));
  writeFileSync(
    new URL("../fixtures/publications.json", import.meta.url),
    JSON.stringify(
      { owner, empty, legacy, populated, history, proofs },
      null,
      2,
    ) + "\n",
  );
} finally {
  rmSync(dir, { recursive: true, force: true });
}

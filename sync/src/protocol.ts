// v1 wire types. Local storage row IDs and server receipt times never enter a signature.
export type Scope = { namespaceId: string; epoch: string };
export type Version = Scope & { revision: number };
export type Genesis = {
  owner: string;
  recoveryKey: string | null;
  previous: { revision: number; digest: string } | null;
};
export type Signature = {
  keyId: string;
  format: "sshsig";
  version: 1;
  purpose: "commit" | "checkpoint";
  algorithm: string;
  hash: "sha256";
  signature: string;
};
export type Change = {
  resourceId: string;
  kind: string;
  metadata: {
    namespace: string;
    name: string;
    labels?: Record<string, string>;
    compatibility?: { ingress?: string; egress?: string };
  };
  operation: "create" | "update" | "restore" | "delete";
  base: null | { revision: number } | { commitId: string };
  groupId: string;
  content: Record<string, unknown> | null;
  digest: string;
  nonce: string;
};
export type Revocation = {
  type: "compromise";
  fingerprint: string;
  scope: "namespace" | "global";
};
export type Repair = {
  observedDigest: string;
  parentRevision: number;
  parentDigest: string;
};
// These records are public to every reader. Never add administrative notes,
// key comments or other fields unrelated to signature verification.
export type Authority =
  | { type: "grant"; key: string; scope: "configuration" | "device" | "both" }
  | { type: "withdraw" | "rotate"; key: string }
  | { type: "recoverOwner"; key: string; clearAdmins: boolean }
  | { type: "setRecovery"; key: string | null };
export type Commit = Scope & {
  authority?: Authority;
  revocation?: Revocation;
  repair?: Repair;
  commitId: string;
  changes: Change[];
  signatures: Signature[];
  genesis?: Genesis;
};
export type Checkpoint = Version & {
  commitId: string;
  root: string;
  parentDigest: string | null;
  stateDigest: string;
  authorityDigest: string;
  revocationVersion: number;
  revocationDigest: string;
  genesis?: Genesis;
  signatures: Signature[];
};
export type Publication = {
  operation: "genesis" | "publish" | "recover";
  candidate: Version;
  commit: Commit;
  checkpoint: Checkpoint | null;
};
export const purposes = {
  commit: "pathchord-sync-commit-v1",
  checkpoint: "pathchord-sync-checkpoint-v1",
} as const;
export const maxChanges = 1024;
export const maxBodyBytes = 1024 * 1024;
export const sameScope = (a: Scope, b: Scope) =>
  a.namespaceId === b.namespaceId && a.epoch === b.epoch;

// A single visible item may include both a maximal proposal and its separately
// uploaded review signatures. Allow proof and paging overhead as well.
export const maxChangePageBytes = 2 * maxBodyBytes + 8192;

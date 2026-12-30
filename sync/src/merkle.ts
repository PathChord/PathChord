import { canonicalize } from "./jcs.ts";
import {
  maxChanges,
  type Change,
  type Commit,
  type Checkpoint,
} from "./protocol.ts";

const encoder = new TextEncoder();
const hex = (bytes: Uint8Array) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (s: string) => {
  if (!/^[0-9a-f]{64}$/.test(s)) throw new Error("invalid SHA-256 digest");
  return Uint8Array.from(s.match(/../g)!, (pair) => parseInt(pair, 16));
};
export async function sha256(bytes: Uint8Array<ArrayBuffer>) {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}
export const digest = (value: unknown) =>
  sha256(encoder.encode(canonicalize(value)));
export const nonce = () => hex(crypto.getRandomValues(new Uint8Array(16)));

async function leaf(change: Change) {
  if (
    !/^[0-9a-f]{32}$/.test(change.nonce) ||
    change.digest !== (await digest(change.content))
  )
    throw new Error("invalid change commitment");
  const payload = encoder.encode(canonicalize(change));
  const input = new Uint8Array(payload.length + 1);
  input.set(payload, 1);
  return sha256(input);
}
function pair(left: string, right: string) {
  const bytes = new Uint8Array(65);
  bytes[0] = 1;
  bytes.set(fromHex(left), 1);
  bytes.set(fromHex(right), 33);
  return sha256(bytes);
}

export type Proof = { index: number; count: number; siblings: string[] };

// Ordered leaves. Promote an unpaired node unchanged. Never disclose sibling metadata.
export async function tree(changes: readonly Change[]) {
  const count = changes.length;
  if (!count || count > maxChanges) throw new RangeError("invalid batch size");
  let level = await Promise.all(changes.map(leaf));
  const levels = [level];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2)
      next.push(i + 1 < level.length ? pair(level[i], level[i + 1]) : level[i]);
    level = await Promise.all(next);
    levels.push(level);
  }
  return {
    root: level[0],
    proof(index: number): Proof {
      if (!Number.isInteger(index) || index < 0 || index >= count)
        throw new RangeError("invalid proof index");
      const siblings = [];
      let at = index;
      for (const row of levels) {
        if ((at ^ 1) < row.length) siblings.push(row[at ^ 1]);
        at >>= 1;
      }
      return { index, count, siblings };
    },
  };
}

export async function verifyInclusion(
  change: Change,
  proof: Proof,
  signed: { root: string; count: number },
) {
  const { index, count, siblings } = proof;
  if (
    Object.keys(proof).sort().join(",") !== "count,index,siblings" ||
    count !== signed.count ||
    !Number.isInteger(count) ||
    count < 1 ||
    count > maxChanges ||
    !Number.isInteger(index) ||
    index < 0 ||
    index >= count ||
    !Array.isArray(siblings) ||
    siblings.length > 10
  )
    return false;
  let at = index,
    width = count,
    used = 0;
  try {
    let hash = await leaf(change);
    while (width > 1) {
      if ((at ^ 1) < width) {
        const sibling = siblings[used++];
        if (typeof sibling !== "string") return false;
        hash = await (at % 2 ? pair(sibling, hash) : pair(hash, sibling));
      }
      at >>= 1;
      width = Math.ceil(width / 2);
    }
    return used === siblings.length && hash === signed.root;
  } catch {
    return false;
  }
}

export async function commitStatement(commit: Commit) {
  const {
    namespaceId,
    epoch,
    commitId,
    changes,
    genesis,
    revocation,
    repair,
    authority,
  } = commit;
  if (genesis && changes.length)
    throw new Error("Genesis cannot contain edits");
  const special = {
    ...(genesis ? { genesis } : {}),
    ...(revocation ? { revocation } : {}),
    ...(repair ? { repair } : {}),
    ...(authority ? { authority } : {}),
  };
  const countSpecial = Object.keys(special).length;
  if (countSpecial > 1 || (countSpecial && changes.length))
    throw new Error("invalid change commitment");
  const root = countSpecial
    ? await digest(special)
    : (await tree(changes)).root;
  return {
    version: 1,
    hash: "sha256",
    namespaceId,
    epoch,
    commitId,
    count: changes.length,
    root,
    ...special,
  };
}

export function checkpointStatement(checkpoint: Checkpoint) {
  const { signatures: _, ...statement } = checkpoint;
  return statement;
}

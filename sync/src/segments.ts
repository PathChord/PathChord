import { digest, tree } from "./merkle.ts";
import { canonicalize } from "./jcs.ts";
import type { Change } from "./protocol.ts";
import validators from "../dist/validate.js";
export const limits = {
  format: "epoch-segments-v1",
  maxSegments: 1024,
  maxChanges: 1024,
  maxBytes: 1048576,
  pageSize: 128,
} as const;
export type Descriptor = {
  index: number;
  bytes: number;
  count: number;
  digest: string;
  root: string;
};
export type Manifest = {
  format: typeof limits.format;
  segments: number;
  count: number;
  bytes: number;
  root: string;
};
export async function describe(
  index: number,
  changes: Change[],
): Promise<Descriptor> {
  const wire = canonicalize(changes);
  const bytes = new TextEncoder().encode(wire).length;
  if (bytes > limits.maxBytes || !validators.EpochSegment(changes))
    throw Error("invalid segment");
  return {
    index,
    bytes,
    count: changes.length,
    digest: await digest(changes),
    root: (await tree(changes)).root,
  };
}
const pair = (a: string, b: string) => digest(["epoch-pair-v1", a, b]);
export async function manifest(descriptors: Descriptor[]) {
  if (!descriptors.length || descriptors.length > limits.maxSegments)
    throw Error("invalid segment count");
  let bytes = 0,
    count = 0;
  let level = await Promise.all(
    descriptors.map((d, i) => {
      if (!validators.SegmentDescriptor(d) || d.index !== i)
        throw Error("invalid descriptor");
      bytes += d.bytes;
      count += d.count;
      return digest(["epoch-segment-v1", d]);
    }),
  );
  const levels = [level];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2)
      next.push(i + 1 < level.length ? pair(level[i], level[i + 1]) : level[i]);
    level = await Promise.all(next);
    levels.push(level);
  }
  const value: Manifest = {
    format: limits.format,
    segments: descriptors.length,
    bytes,
    count,
    root: level[0],
  };
  return {
    value,
    proof(index: number) {
      if (!Number.isInteger(index) || index < 0 || index >= descriptors.length)
        throw Error("invalid index");
      const siblings = [];
      for (const row of levels) {
        if ((index ^ 1) < row.length) siblings.push(row[index ^ 1]);
        index >>= 1;
      }
      return siblings;
    },
  };
}

export async function verifyDescriptor(
  d: Descriptor,
  siblings: string[],
  m: Manifest,
) {
  if (
    !validators.SegmentDescriptor(d) ||
    m.format !== limits.format ||
    !Number.isSafeInteger(m.segments) ||
    m.segments > limits.maxSegments ||
    d.index >= m.segments ||
    siblings.length > 10
  )
    return false;
  let at = d.index,
    width = m.segments,
    used = 0,
    hash = await digest(["epoch-segment-v1", d]);
  while (width > 1) {
    if ((at ^ 1) < width) {
      const sibling = siblings[used++];
      if (typeof sibling !== "string" || !/^[0-9a-f]{64}$/.test(sibling))
        return false;
      hash = at % 2 ? await pair(sibling, hash) : await pair(hash, sibling);
    }
    at >>= 1;
    width = Math.ceil(width / 2);
  }
  return used === siblings.length && hash === m.root;
}
export const commitment = (manifest: Manifest, transition: unknown) =>
  digest(["epoch-continuation-v1", manifest, transition]);

export async function negotiate(
  origin: string,
  namespaceId: string,
  token: string,
  send = fetch,
) {
  if (
    new URL(origin).origin !== origin ||
    !origin.startsWith("https://") ||
    !/^[a-f0-9-]{36}$/.test(namespaceId) ||
    !/^[a-zA-Z0-9_-]{43,128}$/.test(token)
  )
    throw Error("Invalid destination");
  const r = await send(
    origin + "/api/v1/namespaces/" + namespaceId + "/epoch-staging",
    { headers: { Authorization: "Bearer " + token }, redirect: "error" },
  );
  if (
    !r.ok ||
    canonicalize(((await r.json()) as { limits?: unknown }).limits) !==
      canonicalize(limits)
  )
    throw Error("Segmented recovery unsupported");
  return limits;
}

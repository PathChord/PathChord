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

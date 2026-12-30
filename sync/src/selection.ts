import type { Change } from "./protocol.ts";

// Complete the Token view before local selection. A redacted sibling is not
// evidence that an authorized member was excluded by local filters.
export function groupView(
  changes: readonly Change[],
  authorized: (c: Change) => boolean,
  selected: (c: Change) => boolean,
) {
  const groups = new Map<string, { changes: Change[]; truncated: boolean }>();
  for (const change of changes) {
    if (!authorized(change)) continue;
    const group = groups.get(change.groupId) ?? {
      changes: [],
      truncated: false,
    };
    if (selected(change)) group.changes.push(change);
    else group.truncated = true;
    groups.set(change.groupId, group);
  }
  return [...groups.values()].filter((g) => g.changes.length);
}

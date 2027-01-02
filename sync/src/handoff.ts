import type { Hono } from "hono";
import { fullAdmin } from "./grants.ts";
import { input, requestId } from "./http.ts";
import { Conflict } from "./publication.ts";
import type { Access } from "./storage/access.ts";
import type { Database } from "./storage/db.ts";
import { publicationTag, verifySnapshot } from "./storage/publish.ts";
type Env = { Variables: { access: Access } };
export type Plan = {
  id: string;
  namespaceId: string;
  epoch: string;
  source: string;
  target: string;
  archive: string;
  head: string;
  generation: number;
};
type Request = {
  action: "prepare" | "seal" | "cancel" | "release";
  plan: Plan;
  proof?: string;
};
const path = "/namespaces/:ns/handoff";
function admin(a: Access) {
  if (!fullAdmin(a.actor)) throw new Conflict("full Admin required", 403);
  return a;
}
function origin(s: string) {
  try {
    return new URL(s).origin === s && s.startsWith("https://");
  } catch {
    return false;
  }
}
export function handoffs<P extends string>(
  app: Hono<Env, {}, P>,
  db: Database,
) {
  app.get(path, async (c) => {
    const { row, actor } = admin(c.get("access"));
    const tag = await publicationTag(row);
    await verifySnapshot(db, row, actor);
    c.header("ETag", tag);
    return c.json({ version: 1, generation: row.generation, phase: "idle" });
  });
  app.post(path, async (c) => {
    const a = admin(c.get("access"));
    const key = requestId(c);
    const body = await input<Request>(c, "HandoffRequest");
    const { plan } = body;
    if (
      !origin(plan.source) ||
      !origin(plan.target) ||
      plan.source === plan.target ||
      plan.namespaceId !== a.row.id
    )
      throw new Conflict("invalid origins", 400);
    const match = c.req.header("if-match");
    if (!match) throw new Conflict("condition required", 428);
    if (match !== (await publicationTag(a.row)))
      throw new Conflict("stale handoff", 412);
    throw new Conflict("unavailable handoff", 409);
  });
}

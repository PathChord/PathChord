import { staging } from "./staging.ts";
import { handoffs } from "./handoff.ts";
import { epochs } from "./epochs.ts";
import { imports } from "./import.ts";
import { archives } from "./archive.ts";
import { genesisRecovery } from "./genesis.ts";
import { evidence } from "./evidence.ts";
import { retention } from "./retention.ts";
import { limits, account } from "./limits.ts";
import assets from "../dist/assets.js";
import { management } from "./management.ts";
import { proposals } from "./proposals.ts";
import { reads } from "./reads.ts";
import { Hono } from "hono";
import { bearer, input, requestId, uuid } from "./http.ts";
import {
  candidate,
  Conflict,
  genesisBaseline,
  type Head,
} from "./publication.ts";
import { checkSchema, type Database } from "./storage/db.ts";
import { createNamespace, describe, verifier } from "./storage/namespaces.ts";
import {
  authenticate,
  issueDevice,
  issueInvite,
  exchange,
  type Access,
} from "./storage/access.ts";
import { publish, publicationTag } from "./storage/publish.ts";

const errors: Record<number, string> = {
  400: "invalid_request",
  401: "unauthorized",
  403: "forbidden",
  404: "not_found",
  409: "conflict",
  410: "cursor_expired",
  412: "stale_precondition",
  413: "body_too_large",
  428: "precondition_required",
  429: "rate_limited",
  503: "unavailable",
  507: "quota_exceeded",
};
function failure(status: number) {
  const code = errors[status] ?? "unavailable";
  return Response.json(
    { code, message: code.replaceAll("_", " ") },
    {
      status,
      headers: {
        "Cache-Control": "no-store",
        ...(status === 503 ? { "Retry-After": "5" } : {}),
      },
    },
  );
}

export function createApp(db: Database, root: string) {
  if (!/^[A-Za-z0-9_-]{43,128}$/.test(root))
    throw new Error("Root Token must be a private base64url secret");
  const rootDigest = verifier(root);
  const router = new Hono<{ Variables: { access: Access } }>();
  for (const [path, file, type] of [
    ["/", "index.html", "text/html"],
    ["/console.js", "console.js", "text/javascript"],
    ["/console.css", "console.css", "text/css"],
  ]) {
    router.get(
      path,
      () =>
        new Response(assets[file], {
          headers: {
            "Content-Type": type + "; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy":
              "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
          },
        }),
    );
  }
  const app = router.basePath("/api/v1");
  app.onError((e) => {
    if (e instanceof Conflict) return failure(e.status);
    if (
      /UNIQUE constraint failed|retired namespace|sealed writer/.test(e.message)
    )
      return failure(409);
    if (/sync_precondition/.test(e.message)) return failure(412);
    return failure(503);
  });
  app.notFound(() => failure(404));
  app.use("*", async (c, next) => {
    c.header("Cache-Control", "no-store");
    await checkSchema(db);
    await next();
  });
  app.get("/health", (c) => c.json({ status: "ok" }));
  app.post("/namespaces", async (c) => {
    if ((await verifier(bearer(c))) !== (await rootDigest)) return failure(401);
    const id = requestId(c);
    const body = await input<{
      name: string;
      quotaBytes?: number;
      namespaceId?: string;
    }>(c, "NewNamespace");
    // An explicit UUID creates an empty, isolated migration destination.
    return c.json(
      await createNamespace(db, body, id, body.namespaceId !== undefined),
      201,
    );
  });
  app.post("/invitations/redeem", async (c) =>
    c.json(await exchange(db, requestId(c), await input(c, "Redemption")), 201),
  );
  limits(app, db, rootDigest);
  app.use("/namespaces/:ns/*", async (c, next) => {
    const ns = c.req.param("ns");
    if (!ns || !uuid.test(ns)) return failure(404);
    const access = await authenticate(db, ns, bearer(c));
    if (
      !c.req.path.endsWith("/handoff") &&
      !c.req.path.startsWith("/api/v1/namespaces/" + ns + "/imports/") &&
      (
        await db.read(
          "SELECT 1 FROM import_targets WHERE ns=? AND activated IS NULL",
          ns,
        )
      ).length
    )
      return failure(409);
    c.set("access", access);
    await next();
    if (
      c.req.method === "GET" &&
      (await db.read("SELECT 1 FROM retirements WHERE ns=?", ns)).length
    )
      c.res = failure(401);
  });
  app.get("/namespaces/:ns", async (c) => {
    const { row } = c.get("access");
    c.header("ETag", await publicationTag(row));
    return c.json(describe(row));
  });
  app.post("/namespaces/:ns/tokens", async (c) =>
    c.json(
      await issueDevice(
        db,
        c.get("access"),
        requestId(c),
        await input(c, "Grant"),
      ),
      201,
    ),
  );
  app.post("/namespaces/:ns/invitations", async (c) =>
    c.json(
      await issueInvite(
        db,
        c.get("access"),
        requestId(c),
        await input(c, "NewInvitation"),
      ),
      201,
    ),
  );
  app.get("/namespaces/:ns/publications/candidate", async (c) => {
    const { row, actor } = c.get("access");
    if (actor.grant.permission === "read") return failure(403);
    const head: Head = JSON.parse(row.head);
    c.header("ETag", await publicationTag(row));
    return c.json({
      mode: describe(row).mode,
      candidate: candidate(head),
      head: genesisBaseline(head),
      checkpointDigest: head.checkpoint,
    });
  });
  app.post("/namespaces/:ns/publications", async (c) => {
    const { actor, row } = c.get("access");
    const match = c.req.header("if-match");
    if (!match) return failure(428);
    const id = requestId(c);
    return c.json(
      await publish(db, row, actor, await input(c, "Publication"), id, match),
      201,
    );
  });
  account(app, db);
  retention(app, db, rootDigest);
  evidence(app, db);
  genesisRecovery(app, db);
  handoffs(app, db);
  staging(app, db);
  epochs(app, db);
  archives(app, db);
  imports(app, db);
  management(app, db);
  proposals(app, db);
  reads(app, db);
  return app;
}

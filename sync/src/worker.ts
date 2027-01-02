import type { D1Database } from "@cloudflare/workers-types";
import { createApp } from "./app.ts";
import { wrapD1 } from "./storage/d1.ts";
import { reclaim } from "./storage/retirement.ts";
export default {
  async scheduled(_event: unknown, env: { DB: D1Database }) {
    const db = wrapD1(env.DB);
    for (let batch = 0; batch < 12 && (await reclaim(db)); batch++) {}
  },
  fetch(request: Request, env: { DB: D1Database; SYNC_ROOT_TOKEN: string }) {
    if (new URL(request.url).protocol !== "https:")
      return new Response(null, { status: 400 });
    if (!env.DB || !env.SYNC_ROOT_TOKEN)
      return new Response(null, { status: 503 });
    return createApp(wrapD1(env.DB), env.SYNC_ROOT_TOKEN).fetch(request);
  },
};

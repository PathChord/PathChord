import type { Context } from "hono";
import validators from "../dist/validate.js";
import { parseStrict } from "./jcs.ts";
import { maxBodyBytes } from "./protocol.ts";
import { Conflict } from "./publication.ts";

export const uuid =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function requestId(c: Context) {
  const id = c.req.header("idempotency-key");
  if (!id || !uuid.test(id)) throw new Conflict("invalid request ID", 400);
  return id;
}
export function bearer(c: Context) {
  const token = /^Bearer ([A-Za-z0-9_-]{43,128})$/i.exec(
    c.req.header("Authorization") ?? "",
  )?.[1];
  if (!token) throw new Conflict("unauthorized", 401);
  return token;
}

// Validate the actual body length even without a Content-Length header.
export async function input<T>(
  c: Context,
  name: keyof typeof validators,
): Promise<T> {
  const reader = c.req.raw.body?.getReader();
  if (
    !reader ||
    c.req.header("content-type")?.split(";")[0]?.trim().toLowerCase() !==
      "application/json" ||
    !["identity", undefined].includes(c.req.header("content-encoding"))
  )
    throw new Conflict("invalid request", 400);
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let source = "",
    size = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBodyBytes) {
        await reader.cancel();
        throw new Conflict("too large", 413);
      }
      source += decoder.decode(value, { stream: true });
    }
    const value = parseStrict(source + decoder.decode());
    function checkDepth(x: unknown, depth: number) {
      if (x === null || typeof x !== "object") return;
      if (depth >= 64) throw new SyntaxError();
      for (const child of Object.values(x)) checkDepth(child, depth + 1);
    }
    checkDepth(value, 0);
    if (validators[name](value)) return value as T;
  } catch (e) {
    if (e instanceof Conflict) throw e;
  } finally {
    reader.releaseLock();
  }
  throw new Conflict("invalid request", 400);
}

import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { canonicalize, parseStrict } from "../src/jcs.ts";
import { digest, sha256 } from "../src/merkle.ts";
import type { Plan } from "../src/handoff.ts";
import { transfer } from "./import.ts";
import { verifyCutover } from "./verify-cutover.ts";
import validators from "../dist/validate.js";

type Endpoint = { origin: string; token: string };
type State = {
  version: number;
  phase: string;
  generation: number;
  side?: string;
  plan?: Plan;
  commitment?: string;
  proof?: string;
};
const failed = () =>
  Error(
    "Handoff incomplete. Check both hosts and resume with the same journal.",
  );
export async function coordinate(
  source: Endpoint,
  target: Endpoint,
  ns: string,
  journal: string,
  confirm: (prompt: string) => Promise<boolean>,
  send = fetch,
  abort = false,
) {
  if (
    source.origin === target.origin ||
    source.token === target.token ||
    !/^[0-9a-f-]{36}$/.test(ns)
  )
    throw failed();
  for (const { origin, token } of [source, target]) {
    if (
      !origin.startsWith("https://") ||
      new URL(origin).origin !== origin ||
      !/^[A-Za-z0-9_-]{43,128}$/.test(token)
    )
      throw failed();
  }
  const base = "/api/v1/namespaces/" + ns;
  async function request(
    host: Endpoint,
    path: string,
    body?: unknown,
    tag?: string,
  ) {
    const response = await send(host.origin + base + path, {
      redirect: "error",
      signal: AbortSignal.timeout(30000),
      method: body ? "POST" : "GET",
      headers: {
        Authorization: "Bearer " + host.token,
        ...(body
          ? {
              "Content-Type": "application/json",
              "Idempotency-Key": crypto.randomUUID(),
            }
          : {}),
        ...(tag ? { "If-Match": tag } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!response.ok) throw failed();
    return response;
  }
  async function inspect(host: Endpoint) {
    const response = await request(host, "/handoff");
    const tag = response.headers.get("etag");
    const state = (await response.json()) as State;
    if (!tag || state.version !== 1 || !Number.isSafeInteger(state.generation))
      throw failed();
    return { tag, state };
  }
  const description = ns + " from " + source.origin + " to " + target.origin;
  if (
    !(await confirm(
      abort
        ? "Cancel the pending handoff for " + description + "?"
        : "Export sensitive history and pending changes for " +
            description +
            "?",
    ))
  )
    return false;
  const old = await inspect(source),
    dest = await inspect(target);
  const saved = existsSync(journal)
    ? (parseStrict(readFileSync(journal, "utf8")) as Plan)
    : undefined;
  if (
    saved &&
    (saved.namespaceId !== ns ||
      saved.source !== source.origin ||
      saved.target !== target.origin ||
      !validators.HandoffRequest({ action: "prepare", plan: saved }))
  )
    throw failed();
  const start = async () => {
    const current = await (await request(source, "")).json();
    if (current.frozen || current.namespaceId !== ns) throw failed();
    return current.epoch as string;
  };
  const epoch = saved?.epoch ?? (await start());
  const archive = abort
    ? null
    : await (
        await request(source, "/exports", { epoch, confirmed: true })
      ).json();
  const plan: Plan = saved ?? {
    id: crypto.randomUUID(),
    namespaceId: ns,
    source: source.origin,
    target: target.origin,
    archive: archive?.digest,
    head: old.tag,
    generation: old.state.generation,
    epoch,
  };
  if (!saved) {
    if (abort || !validators.HandoffRequest({ action: "prepare", plan }))
      throw failed();
    writeFileSync(journal, canonicalize(plan), {
      mode: 0o600,
      flag: "wx",
      flush: true,
    });
  }
  const wire = canonicalize(plan);
  const matches = (s: State) => s.plan && canonicalize(s.plan) === wire;
  async function act(
    host: Endpoint,
    tag: string,
    action: string,
    proof?: string,
  ) {
    const s = (await (
      await request(host, "/handoff", { action, plan, proof }, tag)
    ).json()) as State;
    if (!matches(s)) throw failed();
    return s;
  }
  let left = old.state,
    right = dest.state;
  if (abort) {
    if (
      !matches(left) ||
      !["prepared", "sealed", "cancelled"].includes(left.phase)
    )
      throw failed();
    if (matches(right) && right.phase === "prepared")
      right = await act(target, dest.tag, "cancel");
    if (left.phase === "sealed") {
      if (!matches(right) || right.phase !== "cancelled" || !right.proof)
        throw failed();
      left = await act(source, old.tag, "release", right.proof);
    } else if (left.phase === "prepared")
      left = await act(source, old.tag, "cancel");
    return left.phase === "cancelled";
  }
  if (
    !validators.ImportRequest({ archive, confirmed: true }) ||
    archive.namespaceId !== ns ||
    archive.epoch !== epoch ||
    archive.digest !== plan.archive ||
    old.tag !== plan.head
  )
    throw failed();
  if (!matches(left)) left = await act(source, old.tag, "prepare");
  if (!["prepared", "sealed"].includes(left.phase) || !left.commitment)
    throw failed();
  if (!matches(right))
    right = await act(target, dest.tag, "prepare", left.commitment);
  if (!right.commitment) throw failed();
  if (left.phase === "prepared") {
    if (
      right.phase !== "prepared" ||
      !(await confirm("Seal the old writer for " + description + "?"))
    )
      return false;
    left = await act(source, old.tag, "seal", right.commitment);
  }
  if (
    left.phase !== "sealed" ||
    !left.proof ||
    (await digest([wire, left.proof])) !== left.commitment
  )
    throw failed();
  if (right.phase === "prepared") {
    const sealedArchive = await (
      await request(source, "/exports", { epoch, confirmed: true })
    ).json();
    if (canonicalize(sealedArchive) !== canonicalize(archive)) throw failed();
    const chunks = [];
    for (const [index, hash] of archive.chunks.entries()) {
      const data = Buffer.from(
        await (
          await request(source, "/exports/" + plan.archive + "/chunks/" + index)
        ).arrayBuffer(),
      );
      if ((await sha256(data)) !== hash) throw failed();
      chunks.push(data.toString("base64"));
    }
    const sealed = left;
    const dispatch: typeof fetch = async (url, init) => {
      if (!String(url).endsWith("/activate")) return send(url, init);
      const [a, b] = await Promise.all([inspect(source), inspect(target)]);
      if (
        !matches(a.state) ||
        !matches(b.state) ||
        a.state.phase !== "sealed" ||
        a.state.proof !== sealed.proof ||
        b.state.phase !== "prepared" ||
        b.state.commitment !== right.commitment
      )
        throw failed();
      const headers = new Headers(init?.headers);
      headers.set("X-Handoff-Seal", sealed.proof!);
      return send(url, { ...init, headers });
    };
    if (
      !(await transfer(
        target.origin,
        JSON.stringify({ archive, chunks }),
        target.token,
        confirm,
        dispatch,
      ))
    )
      return false;
  } else if (right.phase !== "activated") throw failed();
  return verifyCutover(source, target, archive, confirm, send);
}
if (import.meta.main) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const [ns, file, a, af, b, bf, mode] = process.argv.slice(2);
    if (!["resume", "abort"].includes(mode)) throw failed();
    const endpoint = (origin: string, path: string) => ({
      origin,
      token: readFileSync(path, "utf8").trimEnd(),
    });
    const ok = await coordinate(
      endpoint(a, af),
      endpoint(b, bf),
      ns,
      file,
      async (prompt) =>
        !!process.stdin.isTTY &&
        (await rl.question(prompt + " Type yes to continue. ")) === "yes",
      fetch,
      mode === "abort",
    );
    if (!ok) throw failed();
    console.log(
      mode === "abort"
        ? "Cancelled. Inspect source state."
        : "Verified. Keep the old writer sealed and review each device.",
    );
  } catch {
    console.error(failed().message);
    process.exitCode = 1;
  } finally {
    rl.close();
  }
}

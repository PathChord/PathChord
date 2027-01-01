// Read both quiesced writers independently. A successful comparison is a
// storage check only. Each client still owns its trusted head and queue.
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { canonicalize, parseStrict } from "../src/jcs.ts";
import { digest, sha256 } from "../src/merkle.ts";
import { maxBodyBytes } from "../src/protocol.ts";
import validators from "../dist/validate.js";

type Endpoint = { origin: string; token: string };
type Manifest = {
  namespaceId: string;
  epoch: string;
  digest: string;
  chunks: string[];
  complete: true;
};
type Snapshot = { endpoint: Endpoint; tag: string; manifest: Manifest };
const invalid = () =>
  Error(
    "Cutover evidence is incomplete or inconsistent. Keep both writers paused.",
  );
export async function verifyCutover(
  source: Endpoint,
  target: Endpoint,
  expected: Manifest,
  confirm: (prompt: string) => Promise<boolean>,
  send = fetch,
) {
  const { digest: hash, ...unsigned } = expected;
  if (
    !validators.ImportRequest({ archive: expected, confirmed: true }) ||
    (await digest(unsigned)) !== hash ||
    source.origin === target.origin ||
    source.token === target.token
  )
    throw invalid();
  for (const { origin, token } of [source, target]) {
    const url = new URL(origin);
    if (
      url.origin !== origin ||
      url.protocol !== "https:" ||
      !/^[A-Za-z0-9_-]{43,128}$/.test(token)
    )
      throw invalid();
  }
  const base = "/api/v1/namespaces/" + expected.namespaceId;
  if (
    !(await confirm(
      `Read retained history including credentials and pending submissions independently from ${source.origin} and ${target.origin} for ${expected.namespaceId} Epoch ${expected.epoch} digest ${hash}?`,
    ))
  )
    return false;
  async function read(endpoint: Endpoint, path: string, limit: number) {
    const create = path === "/exports";
    const response = await send(endpoint.origin + base + path, {
      method: create ? "POST" : "GET",
      redirect: "error",
      signal: AbortSignal.timeout(30000),
      headers: {
        Authorization: "Bearer " + endpoint.token,
        ...(create
          ? {
              "Content-Type": "application/json",
              "Idempotency-Key": crypto.randomUUID(),
            }
          : {}),
      },
      body: create
        ? JSON.stringify({ epoch: expected.epoch, confirmed: true })
        : undefined,
    });
    if (response.status !== (create ? 201 : 200) || !response.body)
      throw invalid();
    const reader = response.body.getReader();
    let size = 0;
    const parts: Uint8Array[] = [];
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > limit) {
        await reader.cancel();
        throw invalid();
      }
      parts.push(value);
    }
    return { tag: response.headers.get("etag"), bytes: Buffer.concat(parts) };
  }
  const decode = (bytes: Buffer) =>
    parseStrict(new TextDecoder("utf8", { fatal: true }).decode(bytes));
  async function snapshot(endpoint: Endpoint): Promise<Snapshot> {
    const { tag, bytes } = await read(endpoint, "", maxBodyBytes);
    const info = decode(bytes) as Record<string, unknown>;
    if (
      !tag ||
      info.namespaceId !== expected.namespaceId ||
      info.epoch !== expected.epoch ||
      info.frozen !== false
    )
      throw invalid();
    const manifest = decode(
      (await read(endpoint, "/exports", maxBodyBytes)).bytes,
    ) as Manifest;
    if (canonicalize(manifest) !== canonicalize(expected)) throw invalid();
    return { endpoint, tag, manifest };
  }
  const pair = await Promise.all([snapshot(source), snapshot(target)]);
  if (pair[0].tag !== pair[1].tag) throw invalid();
  for (const [index, commitment] of expected.chunks.entries()) {
    const readChunk = async ({ endpoint, manifest }: Snapshot) => {
      const { bytes } = await read(
        endpoint,
        `/exports/${manifest.digest}/chunks/${index}`,
        maxBodyBytes,
      );
      if (bytes.length === 0 || (await sha256(bytes)) !== commitment)
        throw invalid();
      return bytes;
    };
    const [a, b] = await Promise.all(pair.map(readChunk));
    if (!a.equals(b)) throw invalid();
    if (index === 0) {
      const end = a.indexOf(10);
      if (end < 0) throw invalid();
      const first = decode(a.subarray(0, end)) as {
        section: string;
        record: { head: string };
      };
      const head = parseStrict(first.record.head) as Record<string, unknown>;
      if (
        first.section !== "namespace" ||
        head.namespaceId !== expected.namespaceId ||
        head.epoch !== expected.epoch ||
        head.frozen !== false ||
        '"' + (await digest(head)) + '"' !== pair[0].tag
      )
        throw invalid();
    }
  }
  // Catch publication, withdrawal or pending-only changes during comparison.
  for (const { endpoint, tag } of pair)
    if ((await snapshot(endpoint)).tag !== tag) throw invalid();
  return true;
}

if (import.meta.main) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const [backup, oldOrigin, oldFile, newOrigin, newFile] =
      process.argv.slice(2);
    const { archive } = parseStrict(readFileSync(backup, "utf8")) as {
      archive: Manifest;
    };
    const endpoint = (origin: string, file: string) => ({
      origin,
      token: readFileSync(file, "utf8").trimEnd(),
    });
    const ok = await verifyCutover(
      endpoint(oldOrigin, oldFile),
      endpoint(newOrigin, newFile),
      archive,
      async (prompt) =>
        process.stdin.isTTY &&
        (await rl.question(prompt + " Type yes to continue. ")) === "yes",
    );
    if (!ok) process.exitCode = 1;
    console.log(
      ok
        ? "Storage matches. Keep the previous writer stopped and verify each client's trusted history and consent."
        : "Comparison cancelled.",
    );
  } catch {
    console.error(invalid().message);
    process.exitCode = 1;
  } finally {
    rl.close();
  }
}

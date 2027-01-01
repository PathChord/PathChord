// Run from the built source checkout with Node's TypeScript support.
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import validators from "../dist/validate.js";
import { parseStrict } from "../src/jcs.ts";
import { digest, sha256 } from "../src/merkle.ts";
import { maxBodyBytes } from "../src/protocol.ts";

type Backup = {
  archive: {
    namespaceId: string;
    epoch: string;
    complete: true;
    digest: string;
    chunks: string[];
  };
  chunks: string[];
};
export async function transfer(
  origin: string,
  backup: string,
  token: string,
  confirm: (prompt: string) => Promise<boolean>,
  send = fetch,
) {
  const target = new URL(origin);
  if (
    target.protocol !== "https:" ||
    target.origin !== origin ||
    !/^[A-Za-z0-9_-]{43,128}$/.test(token)
  )
    throw Error("Invalid destination or credential");
  const data = parseStrict(backup) as Backup;
  const { archive, chunks } = data;
  if (
    Object.keys(data).length !== 2 ||
    !validators.ImportRequest({ archive, confirmed: true }) ||
    !Array.isArray(chunks) ||
    chunks.length !== archive.chunks.length
  )
    throw Error("Incomplete backup");
  const { digest: hash, ...manifest } = archive;
  if ((await digest(manifest)) !== hash) throw Error("Invalid manifest");
  for (const [i, part] of chunks.entries()) {
    if (
      typeof part !== "string" ||
      !part.length ||
      part.length > 4 * Math.ceil(maxBodyBytes / 3)
    )
      throw Error("Invalid chunk");
    const bytes = Buffer.from(part, "base64");
    if (
      bytes.toString("base64") !== part ||
      bytes.length > maxBodyBytes ||
      (await sha256(bytes)) !== archive.chunks[i]
    )
      throw Error("Invalid chunk");
  }
  const summary = `${archive.namespaceId} Epoch ${archive.epoch} SHA-256 ${hash} to ${origin}`;
  if (
    !(await confirm(
      `Send all retained history including old credentials, subscription URLs and pending submissions for ${summary}?`,
    ))
  )
    return false;
  async function request(path: string, body?: Buffer, tag?: string) {
    // Reproduce the same request identifiers after interruption without a token journal.
    const id = (await digest([origin, path, hash]))
      .slice(0, 32)
      .replace(/^(.{8})(.{4})(.{4})(.{4})/, "$1-$2-$3-$4-");
    const response = await send(origin + "/api/v1/" + path, {
      method: body ? "PUT" : "POST",
      redirect: "error",
      headers: {
        Authorization: "Bearer " + token,
        "Idempotency-Key": id,
        "Content-Type": body ? "application/octet-stream" : "application/json",
        ...(tag ? { "If-Match": tag } : {}),
      },
      body: body
        ? new Uint8Array(body)
        : JSON.stringify(tag ? {} : { archive, confirmed: true }),
    });
    if (response.status !== (path === "imports" ? 201 : 204))
      throw Error(`Destination refused request (${response.status})`);
    return response;
  }
  const tag = (await request("imports")).headers.get("etag");
  if (!tag) throw Error("Missing destination condition");
  const path = `namespaces/${archive.namespaceId}/imports/${hash}/`;
  for (const [i, part] of chunks.entries())
    await request(path + "chunks/" + i, Buffer.from(part, "base64"));
  if (
    !(await confirm(
      `Activate ${summary}? Clients must independently approve migration.`,
    ))
  )
    return false;
  await request(path + "activate", undefined, tag);
  return true;
}
if (import.meta.main) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const [origin, file, credential] = process.argv.slice(2);
    const ok = await transfer(
      origin,
      readFileSync(file, "utf8"),
      readFileSync(credential, "utf8").trimEnd(),
      async (prompt) =>
        process.stdin.isTTY &&
        (await rl.question(prompt + " Type yes to proceed. ")) === "yes",
    );
    console.log(
      ok
        ? "Activated. Verify the destination before client cutover."
        : "Cancelled. No activation requested.",
    );
  } catch {
    console.error(
      "Import failed. Verify the backup, destination state, quota and Admin credential before retrying.",
    );
    process.exitCode = 1;
  } finally {
    rl.close();
  }
}

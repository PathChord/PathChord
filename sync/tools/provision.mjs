// Optional, explicit provisioning step shared by Node and Workers deployments.
// Never print a credential, place it on the command line or follow redirects.
import { open, readFile } from "node:fs/promises";
import { createHash } from "node:crypto";

const {
  SYNC_ORIGIN,
  SYNC_DEFAULT_NAMESPACE: name,
  SYNC_ROOT_TOKEN: root,
  SYNC_ADMIN_FILE: file,
} = process.env;
if (!name || !file || !root || !SYNC_ORIGIN)
  throw new Error(
    "Set SYNC_ORIGIN, SYNC_DEFAULT_NAMESPACE, SYNC_ROOT_TOKEN and SYNC_ADMIN_FILE",
  );
const origin = new URL(SYNC_ORIGIN);
if (
  origin.origin !== SYNC_ORIGIN ||
  !(
    origin.protocol === "https:" ||
    (origin.protocol === "http:" && origin.hostname === "127.0.0.1")
  )
)
  throw new Error("Use an HTTPS origin or the local loopback upstream");
const id = createHash("sha256")
  .update(JSON.stringify([origin.origin, name]))
  .digest("hex")
  .slice(0, 32)
  .replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
try {
  const saved = JSON.parse(await readFile(file, "utf8"));
  if (
    saved.origin !== origin.origin ||
    saved.namespace?.name !== name ||
    !saved.admin?.token
  )
    throw new Error("Existing Admin file does not match");
  process.exitCode = 0;
} catch (error) {
  if (error.code !== "ENOENT") throw error;
  const output = await open(file, "wx", 0o600);
  try {
    const response = await fetch(origin.origin + "/api/v1/namespaces", {
      method: "POST",
      redirect: "error",
      headers: {
        Authorization: "Bearer " + root,
        "Idempotency-Key": id,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name }),
    });
    if (response.status !== 201)
      throw new Error(
        "Namespace provisioning failed: HTTP " +
          response.status +
          ". Check server state before retrying.",
      );
    const { namespace, admin } = await response.json();
    await output.writeFile(
      JSON.stringify({ origin: origin.origin, namespace, admin }) + "\n",
    );
    await output.sync();
  } finally {
    await output.close();
  }
}

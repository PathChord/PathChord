import { checkSchema, type Database } from "./db.ts";

// Foreign keys require child rows first. Only these constants become SQL names.
const tables = [
  "import_chunks",
  "import_targets",
  "tokens",
  "invitations",
  "denials",
  "genesis_repairs",
  "resources",
  "publications",
  "proposals",
  "pins",
  "retired",
  "exports",
  "policies",
  "pruning",
  "emergency",
  "imported_audit",
  "audit",
  "receipts",
  "handoffs",
  "namespaces",
];
export async function reclaim(db: Database) {
  await checkSchema(db);
  const [entry] = await db.read<{ ns: string; step: number }>(
    "SELECT ns,step FROM retirements WHERE step<? ORDER BY recorded,ns LIMIT 1",
    tables.length,
  );
  if (!entry) return false;
  const { ns, step } = entry;
  const table = tables[step];
  const predicate =
    table === "namespaces"
      ? "id=?"
      : table === "receipts"
        ? "ns=? OR (ns='' AND operation='create' AND result=?)"
        : "ns=?";
  const args = table === "receipts" ? [ns, ns] : [ns];
  await db.batch([
    {
      sql: `DELETE FROM ${table} WHERE rowid IN (SELECT rowid FROM ${table} WHERE ${predicate} LIMIT 32)`,
      args,
    },
    {
      sql: `UPDATE retirements SET step=step+1 WHERE ns=? AND step=? AND NOT EXISTS(SELECT 1 FROM ${table} WHERE ${predicate})`,
      args: [ns, step, ...args],
    },
  ]);
  return true;
}
export async function cleanupProgress(db: Database) {
  return db.read<{ ns: string; step: number }>(
    "SELECT ns,step FROM retirements WHERE step<? ORDER BY recorded,ns LIMIT 100",
    tables.length,
  );
}

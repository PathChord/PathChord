import { evidenceSchema } from "./evidence-schema.ts";
export type Bind = string | number | null;
export type Statement = { sql: string; args?: Bind[] };
export interface Database {
  read<T>(sql: string, ...args: Bind[]): Promise<T[]>;
  batch(statements: Statement[]): Promise<void>;
}

// Migrations are explicit. Never create an empty service on a missing binding.
export const initial = [
  "CREATE TABLE sync_schema (version INTEGER PRIMARY KEY)",
  "CREATE TABLE namespaces (id TEXT PRIMARY KEY, epoch TEXT NOT NULL, name TEXT NOT NULL, head TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 0, quota INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0)",
  "CREATE TABLE tokens (ns TEXT NOT NULL, id TEXT NOT NULL, verifier TEXT NOT NULL UNIQUE, info TEXT NOT NULL, PRIMARY KEY(ns,id), FOREIGN KEY(ns) REFERENCES namespaces(id))",
  "CREATE TABLE invitations (ns TEXT NOT NULL, id TEXT NOT NULL, verifier TEXT NOT NULL UNIQUE, info TEXT NOT NULL, PRIMARY KEY(ns,id), FOREIGN KEY(ns) REFERENCES namespaces(id))",
  "CREATE TABLE receipts (ns TEXT NOT NULL, epoch TEXT NOT NULL, actor TEXT NOT NULL, operation TEXT NOT NULL, request TEXT NOT NULL, fingerprint TEXT NOT NULL, result TEXT NOT NULL, PRIMARY KEY(ns,epoch,actor,operation,request))",
  "CREATE TABLE publications (ns TEXT NOT NULL, epoch TEXT NOT NULL, revision INTEGER NOT NULL, commit_id TEXT NOT NULL, body TEXT NOT NULL, receipt TEXT NOT NULL, PRIMARY KEY(ns,epoch,revision), UNIQUE(ns,epoch,commit_id))",
  "CREATE TABLE resources (ns TEXT NOT NULL, epoch TEXT NOT NULL, id TEXT NOT NULL, revision INTEGER NOT NULL, commit_id TEXT NOT NULL, change TEXT NOT NULL, PRIMARY KEY(ns,epoch,id))",
  "CREATE TABLE proposals (ns TEXT NOT NULL, epoch TEXT NOT NULL, id TEXT NOT NULL, body TEXT NOT NULL, digest TEXT NOT NULL, decision TEXT, PRIMARY KEY(ns,epoch,id))",
  "CREATE TABLE audit (seq INTEGER PRIMARY KEY, ns TEXT NOT NULL, actor TEXT NOT NULL, operation TEXT NOT NULL, target TEXT NOT NULL, recorded INTEGER NOT NULL)",
  // Turn a failed SQL predicate into a rollback on both D1 and SQLite.
  "CREATE TABLE sync_guard (ok INTEGER NOT NULL CONSTRAINT sync_precondition CHECK(ok=1))",
  "INSERT INTO sync_schema(version) VALUES (1)",
];

export const upgrade = [
  "INSERT INTO sync_guard SELECT 0 WHERE (SELECT count(*) FROM sync_schema)<>1 OR NOT EXISTS(SELECT 1 FROM sync_schema WHERE version=1)",
  ...evidenceSchema,
  "CREATE TABLE pins(ns TEXT NOT NULL,epoch TEXT NOT NULL,revision INTEGER NOT NULL,PRIMARY KEY(ns,epoch,revision))",
  "CREATE TABLE policies(ns TEXT PRIMARY KEY,retention TEXT NOT NULL)",
  "CREATE TABLE pruning(ns TEXT PRIMARY KEY,through INTEGER NOT NULL)",
  "CREATE TABLE retired(ns TEXT NOT NULL,epoch TEXT NOT NULL,id TEXT NOT NULL,PRIMARY KEY(ns,epoch,id))",
  "CREATE TABLE exports(ns TEXT NOT NULL,actor TEXT NOT NULL,request TEXT NOT NULL,generation INTEGER NOT NULL,digest TEXT NOT NULL,bookmarks TEXT NOT NULL,PRIMARY KEY(ns,actor,request))",
  "UPDATE sync_schema SET version=2 WHERE version=1",
];
export const recovery = [
  "INSERT INTO sync_guard SELECT 0 WHERE (SELECT count(*) FROM sync_schema)<>1 OR NOT EXISTS(SELECT 1 FROM sync_schema WHERE version=2)",
  "CREATE TABLE genesis_repairs(ns TEXT NOT NULL,epoch TEXT NOT NULL,revision INTEGER NOT NULL,actor TEXT NOT NULL,request TEXT NOT NULL,observed TEXT NOT NULL,body TEXT NOT NULL,PRIMARY KEY(ns,epoch,actor,request),FOREIGN KEY(ns,epoch,revision) REFERENCES publications(ns,epoch,revision))",
  "UPDATE sync_schema SET version=3 WHERE version=2",
];
export const imports = [
  "INSERT INTO sync_guard SELECT 0 WHERE (SELECT count(*) FROM sync_schema)<>1 OR NOT EXISTS(SELECT 1 FROM sync_schema WHERE version=3)",
  "CREATE TABLE import_targets(ns TEXT PRIMARY KEY,actor TEXT NOT NULL,request TEXT,manifest TEXT,digest TEXT,generation INTEGER,bytes INTEGER NOT NULL DEFAULT 0,activated TEXT,FOREIGN KEY(ns) REFERENCES namespaces(id))",
  "CREATE TABLE import_chunks(ns TEXT NOT NULL,part INTEGER NOT NULL,request TEXT NOT NULL,data TEXT NOT NULL,PRIMARY KEY(ns,part),UNIQUE(ns,request),FOREIGN KEY(ns) REFERENCES import_targets(ns))",
  "CREATE TABLE imported_audit(ns TEXT NOT NULL,seq INTEGER NOT NULL,actor TEXT NOT NULL,operation TEXT NOT NULL,target TEXT NOT NULL,recorded INTEGER NOT NULL,PRIMARY KEY(ns,seq))",
  "UPDATE sync_schema SET version=4 WHERE version=3",
];
export const retirement = [
  "INSERT INTO sync_guard SELECT 0 WHERE (SELECT count(*) FROM sync_schema)<>1 OR NOT EXISTS(SELECT 1 FROM sync_schema WHERE version=4)",
  "CREATE TABLE retirements(ns TEXT PRIMARY KEY,request TEXT NOT NULL,fingerprint TEXT NOT NULL,recorded INTEGER NOT NULL,step INTEGER NOT NULL DEFAULT 0)",
  "CREATE TRIGGER retired_uuid BEFORE INSERT ON namespaces WHEN EXISTS(SELECT 1 FROM retirements WHERE ns=NEW.id) BEGIN SELECT RAISE(ABORT,'retired namespace'); END",
  "UPDATE sync_schema SET version=5 WHERE version=4",
];
export const handoff = [
  "INSERT INTO sync_guard SELECT 0 WHERE (SELECT count(*) FROM sync_schema)<>1 OR NOT EXISTS(SELECT 1 FROM sync_schema WHERE version=5)",
  "CREATE TABLE handoffs(ns TEXT PRIMARY KEY,plan TEXT NOT NULL,side TEXT NOT NULL,phase TEXT NOT NULL,proof TEXT NOT NULL,peer TEXT,FOREIGN KEY(ns) REFERENCES namespaces(id))",
  "CREATE TRIGGER sealed_writer BEFORE UPDATE ON namespaces WHEN EXISTS(SELECT 1 FROM handoffs WHERE ns=OLD.id AND phase='sealed') BEGIN SELECT RAISE(ABORT,'sealed writer'); END",
  "UPDATE sync_schema SET version=6 WHERE version=5",
];
export const segmented = [
  "INSERT INTO sync_guard SELECT 0 WHERE (SELECT count(*) FROM sync_schema)<>1 OR NOT EXISTS(SELECT 1 FROM sync_schema WHERE version=6)",
  "CREATE TABLE epoch_stages(ns TEXT PRIMARY KEY,epoch TEXT NOT NULL,actor TEXT NOT NULL,generation INTEGER NOT NULL,request TEXT NOT NULL,body TEXT NOT NULL,expires INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0)",
  "CREATE TABLE epoch_parts(ns TEXT NOT NULL,epoch TEXT NOT NULL,part INTEGER NOT NULL,descriptor TEXT NOT NULL,body TEXT NOT NULL,PRIMARY KEY(ns,epoch,part))",
  "UPDATE sync_schema SET version=7 WHERE version=6",
];
export const migrations = [
  initial,
  upgrade,
  recovery,
  imports,
  retirement,
  handoff,
  segmented,
];
export const schema = migrations.flat();
export const schemaVersion = migrations.length;
export async function checkSchema(db: Database) {
  const rows = await db.read<{ version: number }>(
    "SELECT version FROM sync_schema LIMIT 2",
  );
  if (rows.length !== 1 || rows[0].version !== schemaVersion)
    throw new Error("incompatible sync schema");
}

export async function initialize(db: Database) {
  const existing = await db.read<{ name: string }>(
    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'",
  );
  if (existing.length) {
    const versions = await db.read<{ version: number }>(
      "SELECT version FROM sync_schema LIMIT 2",
    );
    if (
      versions.length === 1 &&
      versions[0].version >= 1 &&
      versions[0].version < schemaVersion
    )
      await db.batch(
        migrations
          .slice(versions[0].version)
          .flat()
          .map((sql) => ({ sql })),
      );
    await checkSchema(db);
    return;
  }
  await db.batch(schema.map((sql) => ({ sql })));
  await checkSchema(db);
}
export function assertChanged(): Statement {
  return { sql: "INSERT INTO sync_guard SELECT 0 WHERE changes() <> 1" };
}

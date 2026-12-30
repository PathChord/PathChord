import { closeSync, openSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { pathToFileURL } from "node:url";
import type { Bind, Database, Statement } from "./db.ts";

export function openSQLite(
  path: string,
  create: boolean,
): Database & { close(): void } {
  if (!path || (!create && path === ":memory:"))
    throw new Error("existing sync storage required");

  // Only explicit provisioning may create files. Open the actual SQLite handle
  // in rw mode so a missing volume cannot become a new database during startup.
  if (create && path !== ":memory:") closeSync(openSync(path, "a", 0o600));
  const source =
    path === ":memory:" ? path : pathToFileURL(path).href + "?mode=rw";
  const connection = new DatabaseSync(source, {
    enableForeignKeyConstraints: true,
    timeout: 5000,
  });
  return {
    close: () => connection.close(),
    async read<T>(sql: string, ...args: Bind[]): Promise<T[]> {
      // Node returns null-prototype records, D1 returns ordinary objects.
      return connection
        .prepare(sql)
        .all(...args)
        .map((row) => ({ ...row }) as T);
    },
    async batch(statements: Statement[]) {
      if (!statements.length) return;
      // No awaits between BEGIN and COMMIT. A request cannot join another
      // request's transaction on this connection.
      connection.exec("BEGIN IMMEDIATE");
      try {
        for (const { sql, args = [] } of statements)
          connection.prepare(sql).run(...args);
        connection.exec("COMMIT");
      } catch (error) {
        if (connection.isTransaction) connection.exec("ROLLBACK");
        throw error;
      }
    },
  };
}

import type { D1Database } from "@cloudflare/workers-types";
import type { Bind, Database, Statement } from "./db.ts";

export function wrapD1(binding: D1Database): Database {
  if (!binding) throw new Error("missing D1 binding");

  function prepare(sql: string, args: Bind[] = []) {
    const statement = binding.prepare(sql);
    return args.length ? statement.bind(...args) : statement;
  }

  return {
    async read<T>(sql: string, ...args: Bind[]): Promise<T[]> {
      const response = await prepare(sql, args).all<T>();
      if (!response.success) throw new Error("D1 read failed");
      return response.results.map((row) => ({ ...row }));
    },
    async batch(statements: Statement[]) {
      if (!statements.length) return;
      // One D1 batch is the transaction boundary. Never split a large group
      // into independently durable calls or retry only part of a failure.
      const results = await binding.batch(
        statements.map(({ sql, args }) => prepare(sql, args)),
      );
      if (
        results.length !== statements.length ||
        results.some((r) => !r.success)
      )
        throw new Error("incomplete D1 batch");
    },
  };
}

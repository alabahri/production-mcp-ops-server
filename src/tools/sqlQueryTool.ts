import { z } from "zod";
import { validateReadOnlySql } from "../security/sqlGuard.js";
import { PolicyEnvelopeShape, type PolicyEnvelope, type ToolDefinition } from "../server/policyGateway.js";

export const SqlQueryArgsShape = {
  sql: z.string().min(1).max(4000),
  maxRows: z.number().int().min(1).max(100).default(25),
  ...PolicyEnvelopeShape,
};

export type SqlQueryArgs = {
  sql: string;
  maxRows: number;
};

export interface SqlQueryResult {
  executedSql: string;
  rowCount: number;
  rows: Record<string, unknown>[];
}

export const sqlQueryTool: ToolDefinition<SqlQueryArgs, SqlQueryResult> = {
  name: "ops_query_readonly",
  riskTier: "read",
  schema: z.object(SqlQueryArgsShape) as z.ZodType<SqlQueryArgs & Partial<PolicyEnvelope>>,
  describeDryRun(args) {
    const check = validateReadOnlySql(args.sql, args.maxRows);
    return {
      action: "readonly_sql_query",
      valid: check.valid,
      sanitizedSql: check.sanitizedSql ?? null,
      reason: check.reason ?? "Query validated.",
    };
  },
  async execute(args, ctx) {
    const check = validateReadOnlySql(args.sql, args.maxRows);
    if (!check.valid || !check.sanitizedSql) {
      throw new Error(check.reason ?? "SQL query failed security guard.");
    }
    const rows = ctx.db.prepare(check.sanitizedSql).all() as Record<string, unknown>[];
    return {
      executedSql: check.sanitizedSql,
      rowCount: rows.length,
      rows,
    };
  },
};

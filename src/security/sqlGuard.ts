export interface SqlGuardResult {
  valid: boolean;
  sanitizedSql?: string;
  reason?: string;
}

const FORBIDDEN_SQL_KEYWORDS = [
  "INSERT",
  "UPDATE",
  "DELETE",
  "DROP",
  "ALTER",
  "CREATE",
  "REPLACE",
  "TRUNCATE",
  "ATTACH",
  "DETACH",
  "PRAGMA",
  "VACUUM",
  "REINDEX",
  "LOAD_EXTENSION",
  "SAVEPOINT",
  "RELEASE",
  "BEGIN",
  "COMMIT",
  "ROLLBACK",
];

function stripCommentsAndStrings(sql: string): string {
  // Replace single-quoted string literals so keywords inside quoted strings don't false-positive
  return sql
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/--[^\r\n]*/g, " ")
    .replace(/'(?:''|[^'])*'/g, "''");
}

export function validateReadOnlySql(rawSql: string, maxRows = 100): SqlGuardResult {
  const trimmed = rawSql.trim();
  if (!trimmed) {
    return { valid: false, reason: "SQL query must not be empty." };
  }

  // Strip trailing single semicolon for cleanliness, then forbid any remaining semicolons
  const withoutTrailingSemi = trimmed.replace(/;\s*$/, "");
  const inspectable = stripCommentsAndStrings(withoutTrailingSemi).trim();

  if (inspectable.includes(";")) {
    return { valid: false, reason: "Stacked SQL statements (semicolons) are forbidden." };
  }

  const upper = inspectable.toUpperCase();
  if (!upper.startsWith("SELECT ") && !upper.startsWith("WITH ")) {
    return {
      valid: false,
      reason: "Only read-only SELECT or WITH CTE queries are permitted.",
    };
  }

  for (const kw of FORBIDDEN_SQL_KEYWORDS) {
    const pattern = new RegExp(`\\b${kw}\\b`, "i");
    if (pattern.test(inspectable)) {
      return {
        valid: false,
        reason: `Forbidden SQL keyword '${kw}' detected in read-only query.`,
      };
    }
  }

  // Also preserve no comments in final executed SQL
  const commentFree = trimmed
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/--[^\r\n]*/g, " ")
    .replace(/;\s*$/, "")
    .trim();

  const hasLimit = /\bLIMIT\s+\d+/i.test(inspectable);
  const clampedLimit = Math.min(Math.max(1, maxRows), 100);
  const sanitizedSql = hasLimit
    ? `SELECT * FROM (${commentFree}) AS _guarded LIMIT ${clampedLimit}`
    : `${commentFree} LIMIT ${clampedLimit}`;

  return { valid: true, sanitizedSql };
}

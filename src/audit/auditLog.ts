import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { AgentRole, RiskTier } from "../security/rbac.js";

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return (
    "{" +
    keys
      .filter((k) => obj[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`)
      .join(",") +
    "}"
  );
}

export function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

export interface AuditAppendInput {
  principalId: string;
  role: AgentRole;
  toolName: string;
  riskTier: RiskTier;
  decision:
    | "allowed"
    | "denied"
    | "rate_limited"
    | "dry_run"
    | "approval_required"
    | "replayed"
    | "error";
  argsHash: string;
  latencyMs: number;
  dryRun: boolean;
  approvalId?: string | null;
  errorCode?: string | null;
}

export interface AuditRow {
  seq: number;
  event_id: string;
  timestamp: string;
  principal_id: string;
  role: string;
  tool_name: string;
  risk_tier: string;
  decision: string;
  args_hash: string;
  latency_ms: number;
  dry_run: number;
  approval_id: string | null;
  error_code: string | null;
  prev_hash: string;
  entry_hash: string;
}

export interface ChainVerificationResult {
  valid: boolean;
  totalEntries: number;
  latestHash: string;
  brokenAtSeq?: number;
  expectedHash?: string;
  actualHash?: string;
}

export class TamperEvidentAuditLog {
  constructor(
    private readonly db: DatabaseSync,
    private readonly hmacSecret: string
  ) {}

  private computeEntryHash(row: Omit<AuditRow, "seq" | "entry_hash">): string {
    const payload = canonicalJson({
      event_id: row.event_id,
      timestamp: row.timestamp,
      principal_id: row.principal_id,
      role: row.role,
      tool_name: row.tool_name,
      risk_tier: row.risk_tier,
      decision: row.decision,
      args_hash: row.args_hash,
      latency_ms: Number(row.latency_ms.toFixed(3)),
      dry_run: row.dry_run,
      approval_id: row.approval_id,
      error_code: row.error_code,
      prev_hash: row.prev_hash,
    });
    return crypto
      .createHmac("sha256", this.hmacSecret)
      .update(payload, "utf8")
      .digest("hex");
  }

  append(input: AuditAppendInput): AuditRow {
    const eventId = `evt_${crypto.randomUUID()}`;
    const timestamp = new Date().toISOString();
    const latencyMs = Number(input.latencyMs.toFixed(3));
    const dryRunInt = input.dryRun ? 1 : 0;
    const approvalId = input.approvalId ?? null;
    const errorCode = input.errorCode ?? null;

    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const last = this.db
        .prepare("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        .get() as { entry_hash: string } | undefined;
      const prevHash = last?.entry_hash ?? "GENESIS";

      const partial: Omit<AuditRow, "seq" | "entry_hash"> = {
        event_id: eventId,
        timestamp,
        principal_id: input.principalId,
        role: input.role,
        tool_name: input.toolName,
        risk_tier: input.riskTier,
        decision: input.decision,
        args_hash: input.argsHash,
        latency_ms: latencyMs,
        dry_run: dryRunInt,
        approval_id: approvalId,
        error_code: errorCode,
        prev_hash: prevHash,
      };
      const entryHash = this.computeEntryHash(partial);

      const info = this.db
        .prepare(
          `INSERT INTO audit_log (
            event_id, timestamp, principal_id, role, tool_name, risk_tier,
            decision, args_hash, latency_ms, dry_run, approval_id, error_code,
            prev_hash, entry_hash
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          partial.event_id,
          partial.timestamp,
          partial.principal_id,
          partial.role,
          partial.tool_name,
          partial.risk_tier,
          partial.decision,
          partial.args_hash,
          partial.latency_ms,
          partial.dry_run,
          partial.approval_id,
          partial.error_code,
          partial.prev_hash,
          entryHash
        );
      this.db.exec("COMMIT;");

      return {
        seq: Number(info.lastInsertRowid),
        ...partial,
        entry_hash: entryHash,
      };
    } catch (err) {
      this.db.exec("ROLLBACK;");
      throw err;
    }
  }

  verifyChainIntegrity(): ChainVerificationResult {
    const rows = this.db
      .prepare("SELECT * FROM audit_log ORDER BY seq ASC")
      .all() as unknown as AuditRow[];

    let expectedPrev = "GENESIS";
    for (const row of rows) {
      if (row.prev_hash !== expectedPrev) {
        return {
          valid: false,
          totalEntries: rows.length,
          latestHash: expectedPrev,
          brokenAtSeq: row.seq,
          expectedHash: expectedPrev,
          actualHash: row.prev_hash,
        };
      }
      const recomputed = this.computeEntryHash({
        event_id: row.event_id,
        timestamp: row.timestamp,
        principal_id: row.principal_id,
        role: row.role,
        tool_name: row.tool_name,
        risk_tier: row.risk_tier,
        decision: row.decision,
        args_hash: row.args_hash,
        latency_ms: Number(row.latency_ms),
        dry_run: Number(row.dry_run),
        approval_id: row.approval_id,
        error_code: row.error_code,
        prev_hash: row.prev_hash,
      });
      if (row.entry_hash !== recomputed) {
        return {
          valid: false,
          totalEntries: rows.length,
          latestHash: expectedPrev,
          brokenAtSeq: row.seq,
          expectedHash: recomputed,
          actualHash: row.entry_hash,
        };
      }
      expectedPrev = row.entry_hash;
    }

    return {
      valid: true,
      totalEntries: rows.length,
      latestHash: expectedPrev,
    };
  }

  listRecent(limit = 50): AuditRow[] {
    return this.db
      .prepare("SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?")
      .all(Math.min(Math.max(1, limit), 500)) as unknown as AuditRow[];
  }
}

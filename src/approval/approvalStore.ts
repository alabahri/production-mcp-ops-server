import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { canDecideApproval, type AgentRole } from "../security/rbac.js";

export type ApprovalStatus = "pending" | "approved" | "rejected" | "consumed" | "expired";

export interface ApprovalRecord {
  id: string;
  tool_name: string;
  args_hash: string;
  args_json: string;
  requested_by: string;
  status: ApprovalStatus;
  decided_by: string | null;
  decision_reason: string | null;
  expires_at: string;
  created_at: string;
  decided_at: string | null;
  consumed_at: string | null;
}

export class ApprovalError extends Error {
  constructor(
    public readonly code:
      | "APPROVAL_NOT_FOUND"
      | "APPROVAL_ROLE_FORBIDDEN"
      | "SELF_APPROVAL_FORBIDDEN"
      | "APPROVAL_NOT_PENDING"
      | "APPROVAL_EXPIRED"
      | "APPROVAL_NOT_APPROVED"
      | "APPROVAL_ARGS_MISMATCH"
      | "APPROVAL_TOOL_MISMATCH",
    message: string
  ) {
    super(message);
    this.name = "ApprovalError";
  }
}

export class ApprovalStore {
  constructor(
    private readonly db: DatabaseSync,
    private readonly nowFn: () => number = () => Date.now()
  ) {}

  createChallenge(
    toolName: string,
    argsHash: string,
    argsJson: string,
    requestedBy: string,
    ttlSeconds: number
  ): ApprovalRecord {
    const id = `apr_${crypto.randomUUID()}`;
    const now = this.nowFn();
    const createdAt = new Date(now).toISOString();
    const expiresAt = new Date(now + ttlSeconds * 1000).toISOString();

    this.db
      .prepare(
        `INSERT INTO approvals (
          id, tool_name, args_hash, args_json, requested_by, status, expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)`
      )
      .run(id, toolName, argsHash, argsJson, requestedBy, expiresAt, createdAt);

    return this.getById(id)!;
  }

  getById(id: string): ApprovalRecord | null {
    const row = this.db
      .prepare("SELECT * FROM approvals WHERE id = ? LIMIT 1")
      .get(id) as unknown as ApprovalRecord | undefined;
    return row ?? null;
  }

  decide(
    approvalId: string,
    decidedBy: string,
    approverRole: AgentRole,
    decision: "approved" | "rejected",
    reason?: string
  ): ApprovalRecord {
    if (!canDecideApproval(approverRole)) {
      throw new ApprovalError(
        "APPROVAL_ROLE_FORBIDDEN",
        `Role '${approverRole}' cannot decide approval requests.`
      );
    }

    const row = this.getById(approvalId);
    if (!row) {
      throw new ApprovalError("APPROVAL_NOT_FOUND", `Approval '${approvalId}' not found.`);
    }

    if (row.requested_by === decidedBy) {
      throw new ApprovalError(
        "SELF_APPROVAL_FORBIDDEN",
        "Four-eyes separation enforced: requester cannot approve their own challenge."
      );
    }

    if (row.status !== "pending") {
      throw new ApprovalError(
        "APPROVAL_NOT_PENDING",
        `Approval '${approvalId}' is already '${row.status}'.`
      );
    }

    if (Date.parse(row.expires_at) <= this.nowFn()) {
      this.db
        .prepare("UPDATE approvals SET status = 'expired' WHERE id = ?")
        .run(approvalId);
      throw new ApprovalError("APPROVAL_EXPIRED", `Approval '${approvalId}' has expired.`);
    }

    const decidedAt = new Date(this.nowFn()).toISOString();
    this.db
      .prepare(
        `UPDATE approvals
         SET status = ?, decided_by = ?, decision_reason = ?, decided_at = ?
         WHERE id = ?`
      )
      .run(decision, decidedBy, reason ?? null, decidedAt, approvalId);

    return this.getById(approvalId)!;
  }

  consume(approvalId: string, toolName: string, expectedArgsHash: string): ApprovalRecord {
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const row = this.getById(approvalId);
      if (!row) {
        throw new ApprovalError("APPROVAL_NOT_FOUND", `Approval '${approvalId}' not found.`);
      }
      if (row.tool_name !== toolName) {
        throw new ApprovalError(
          "APPROVAL_TOOL_MISMATCH",
          `Approval '${approvalId}' was issued for '${row.tool_name}', not '${toolName}'.`
        );
      }
      if (row.args_hash !== expectedArgsHash) {
        throw new ApprovalError(
          "APPROVAL_ARGS_MISMATCH",
          "Canonical argument hash mismatch: arguments changed after approval was granted."
        );
      }
      if (row.status !== "approved") {
        throw new ApprovalError(
          "APPROVAL_NOT_APPROVED",
          `Approval '${approvalId}' has status '${row.status}' and cannot be consumed.`
        );
      }
      if (Date.parse(row.expires_at) <= this.nowFn()) {
        this.db
          .prepare("UPDATE approvals SET status = 'expired' WHERE id = ?")
          .run(approvalId);
        throw new ApprovalError("APPROVAL_EXPIRED", `Approval '${approvalId}' has expired.`);
      }

      const consumedAt = new Date(this.nowFn()).toISOString();
      this.db
        .prepare("UPDATE approvals SET status = 'consumed', consumed_at = ? WHERE id = ?")
        .run(consumedAt, approvalId);

      this.db.exec("COMMIT;");
      return this.getById(approvalId)!;
    } catch (err) {
      this.db.exec("ROLLBACK;");
      throw err;
    }
  }
}

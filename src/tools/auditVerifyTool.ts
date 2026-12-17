import { z } from "zod";
import type { ChainVerificationResult } from "../audit/auditLog.js";
import { PolicyEnvelopeShape, type PolicyEnvelope, type ToolDefinition } from "../server/policyGateway.js";

export const AuditVerifyArgsShape = {
  includeRecent: z.number().int().min(0).max(50).default(5),
  ...PolicyEnvelopeShape,
};

export type AuditVerifyArgs = {
  includeRecent: number;
};

export interface AuditVerifyResult {
  integrity: ChainVerificationResult;
  recentEntries: Array<{
    seq: number;
    event_id: string;
    timestamp: string;
    tool_name: string;
    decision: string;
    entry_hash: string;
  }>;
}

export const auditVerifyTool: ToolDefinition<AuditVerifyArgs, AuditVerifyResult> = {
  name: "ops_verify_audit_chain",
  riskTier: "read",
  schema: z.object(AuditVerifyArgsShape) as z.ZodType<AuditVerifyArgs & Partial<PolicyEnvelope>>,
  describeDryRun(args) {
    return {
      action: "verify_hmac_sha256_audit_chain",
      includeRecent: args.includeRecent,
    };
  },
  async execute(args, ctx) {
    const integrity = ctx.auditLog.verifyChainIntegrity();
    const recent = args.includeRecent > 0 ? ctx.auditLog.listRecent(args.includeRecent) : [];
    return {
      integrity,
      recentEntries: recent.map((r) => ({
        seq: r.seq,
        event_id: r.event_id,
        timestamp: r.timestamp,
        tool_name: r.tool_name,
        decision: r.decision,
        entry_hash: r.entry_hash,
      })),
    };
  },
};

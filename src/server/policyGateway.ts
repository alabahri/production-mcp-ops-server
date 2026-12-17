import { performance } from "node:perf_hooks";
import type { DatabaseSync } from "node:sqlite";
import { z } from "zod";
import { ApprovalError, ApprovalStore } from "../approval/approvalStore.js";
import {
  canonicalJson,
  sha256Hex,
  type TamperEvidentAuditLog,
} from "../audit/auditLog.js";
import type { StderrLogger } from "../observability/logger.js";
import type { MetricsRegistry } from "../observability/metrics.js";
import { redactPiiDeep } from "../security/piiRedactor.js";
import type { SlidingWindowRateLimiter } from "../security/rateLimiter.js";
import { authorizeToolCall, type AgentRole, type RiskTier } from "../security/rbac.js";

export interface GatewayContext {
  db: DatabaseSync;
  auditLog: TamperEvidentAuditLog;
  approvals: ApprovalStore;
  rateLimiter: SlidingWindowRateLimiter;
  metrics: MetricsRegistry;
  logger: StderrLogger;
  approvalTtlSeconds: number;
}

export interface PolicyEnvelope {
  principalId: string;
  role: AgentRole;
  dryRun: boolean;
  idempotencyKey?: string;
  approvalId?: string;
  redactPii: boolean;
}

export const PolicyEnvelopeShape = {
  principalId: z.string().min(1).default("agent-default"),
  role: z.enum(["readonly_agent", "ops_agent", "senior_approver", "admin"]).default("ops_agent"),
  dryRun: z.boolean().default(false),
  idempotencyKey: z.string().min(1).max(128).optional(),
  approvalId: z.string().min(1).max(128).optional(),
  redactPii: z.boolean().default(true),
};

export interface ToolDefinition<TArgs extends Record<string, unknown>, TResult> {
  name: string;
  riskTier: RiskTier;
  schema: z.ZodType<TArgs & Partial<PolicyEnvelope>>;
  describeDryRun: (args: TArgs) => Record<string, unknown>;
  execute: (args: TArgs, ctx: GatewayContext) => Promise<TResult>;
}

export interface GatewayOutcome<TResult = unknown> {
  ok: boolean;
  status:
    | "EXECUTED"
    | "REPLAYED"
    | "DRY_RUN"
    | "APPROVAL_REQUIRED"
    | "DENIED"
    | "RATE_LIMITED"
    | "ERROR";
  toolName: string;
  riskTier: RiskTier;
  auditEventId: string;
  entryHash: string;
  data?: TResult;
  approval?: {
    approvalId: string;
    expiresAt: string;
    argsHash: string;
    preview: Record<string, unknown>;
  };
  error?: {
    code: string;
    message: string;
  };
}

function splitEnvelopeAndBusinessArgs<TArgs extends Record<string, unknown>>(
  validated: TArgs & Partial<PolicyEnvelope>
): { envelope: PolicyEnvelope; businessArgs: TArgs } {
  const {
    principalId = "agent-default",
    role = "ops_agent",
    dryRun = false,
    idempotencyKey,
    approvalId,
    redactPii = true,
    ...rest
  } = validated;

  return {
    envelope: {
      principalId,
      role,
      dryRun,
      idempotencyKey,
      approvalId,
      redactPii,
    },
    businessArgs: rest as unknown as TArgs,
  };
}

export class PolicyGateway {
  constructor(private readonly ctx: GatewayContext) {}

  async run<TArgs extends Record<string, unknown>, TResult>(
    tool: ToolDefinition<TArgs, TResult>,
    rawInput: unknown
  ): Promise<GatewayOutcome<TResult>> {
    const start = performance.now();

    const parsedResult = tool.schema.safeParse(rawInput ?? {});
    if (!parsedResult.success) {
      const latencyMs = performance.now() - start;
      const errMsg = parsedResult.error.issues
        .map((i) => `${i.path.join(".") || "input"}: ${i.message}`)
        .join("; ");
      const audit = this.ctx.auditLog.append({
        principalId: "unknown",
        role: "readonly_agent",
        toolName: tool.name,
        riskTier: tool.riskTier,
        decision: "error",
        argsHash: sha256Hex(canonicalJson(rawInput ?? {})),
        latencyMs,
        dryRun: false,
        errorCode: "VALIDATION_ERROR",
      });
      this.ctx.metrics.recordToolCall(tool.name, "error", latencyMs);
      return {
        ok: false,
        status: "ERROR",
        toolName: tool.name,
        riskTier: tool.riskTier,
        auditEventId: audit.event_id,
        entryHash: audit.entry_hash,
        error: { code: "VALIDATION_ERROR", message: errMsg },
      };
    }

    const { envelope, businessArgs } = splitEnvelopeAndBusinessArgs(parsedResult.data);
    const canonicalArgs = canonicalJson(businessArgs);
    const argsHash = sha256Hex(canonicalArgs);

    // 1. Sliding-window rate limiter
    const rl = this.ctx.rateLimiter.check(`${envelope.principalId}:${tool.name}`);
    if (!rl.allowed) {
      const latencyMs = performance.now() - start;
      this.ctx.metrics.recordRateLimitRejection();
      this.ctx.metrics.recordToolCall(tool.name, "rate_limited", latencyMs);
      const audit = this.ctx.auditLog.append({
        principalId: envelope.principalId,
        role: envelope.role,
        toolName: tool.name,
        riskTier: tool.riskTier,
        decision: "rate_limited",
        argsHash,
        latencyMs,
        dryRun: envelope.dryRun,
        errorCode: "RATE_LIMIT_EXCEEDED",
      });
      return {
        ok: false,
        status: "RATE_LIMITED",
        toolName: tool.name,
        riskTier: tool.riskTier,
        auditEventId: audit.event_id,
        entryHash: audit.entry_hash,
        error: {
          code: "RATE_LIMIT_EXCEEDED",
          message: `Rate limit exceeded for '${tool.name}'. Retry in ${rl.retryAfterMs}ms.`,
        },
      };
    }

    // 2. RBAC check
    const rbac = authorizeToolCall(envelope.role, tool.riskTier);
    if (!rbac.allowed) {
      const latencyMs = performance.now() - start;
      this.ctx.metrics.recordToolCall(tool.name, "denied", latencyMs);
      const audit = this.ctx.auditLog.append({
        principalId: envelope.principalId,
        role: envelope.role,
        toolName: tool.name,
        riskTier: tool.riskTier,
        decision: "denied",
        argsHash,
        latencyMs,
        dryRun: envelope.dryRun,
        errorCode: "RBAC_FORBIDDEN",
      });
      return {
        ok: false,
        status: "DENIED",
        toolName: tool.name,
        riskTier: tool.riskTier,
        auditEventId: audit.event_id,
        entryHash: audit.entry_hash,
        error: { code: "RBAC_FORBIDDEN", message: rbac.reason },
      };
    }

    // 3. Dry-run preview (never mutates state)
    if (envelope.dryRun) {
      const preview = tool.describeDryRun(businessArgs);
      const latencyMs = performance.now() - start;
      this.ctx.metrics.recordToolCall(tool.name, "dry_run", latencyMs);
      const audit = this.ctx.auditLog.append({
        principalId: envelope.principalId,
        role: envelope.role,
        toolName: tool.name,
        riskTier: tool.riskTier,
        decision: "dry_run",
        argsHash,
        latencyMs,
        dryRun: true,
      });
      return {
        ok: true,
        status: "DRY_RUN",
        toolName: tool.name,
        riskTier: tool.riskTier,
        auditEventId: audit.event_id,
        entryHash: audit.entry_hash,
        data: preview as unknown as TResult,
      };
    }

    // 4. Idempotency replay check (before approval consumption or execution)
    if (envelope.idempotencyKey) {
      const existing = this.ctx.db
        .prepare("SELECT tool_name, args_hash, response_json FROM idempotency_records WHERE key = ? LIMIT 1")
        .get(envelope.idempotencyKey) as
        | { tool_name: string; args_hash: string; response_json: string }
        | undefined;

      if (existing) {
        const latencyMs = performance.now() - start;
        if (existing.tool_name !== tool.name || existing.args_hash !== argsHash) {
          this.ctx.metrics.recordToolCall(tool.name, "error", latencyMs);
          const audit = this.ctx.auditLog.append({
            principalId: envelope.principalId,
            role: envelope.role,
            toolName: tool.name,
            riskTier: tool.riskTier,
            decision: "error",
            argsHash,
            latencyMs,
            dryRun: false,
            errorCode: "IDEMPOTENCY_CONFLICT",
          });
          return {
            ok: false,
            status: "ERROR",
            toolName: tool.name,
            riskTier: tool.riskTier,
            auditEventId: audit.event_id,
            entryHash: audit.entry_hash,
            error: {
              code: "IDEMPOTENCY_CONFLICT",
              message: `Idempotency key '${envelope.idempotencyKey}' already bound to different payload.`,
            },
          };
        }

        const cached = JSON.parse(existing.response_json) as TResult;
        const output = envelope.redactPii ? redactPiiDeep(cached) : cached;
        this.ctx.metrics.recordToolCall(tool.name, "replayed", latencyMs);
        const audit = this.ctx.auditLog.append({
          principalId: envelope.principalId,
          role: envelope.role,
          toolName: tool.name,
          riskTier: tool.riskTier,
          decision: "replayed",
          argsHash,
          latencyMs,
          dryRun: false,
        });
        return {
          ok: true,
          status: "REPLAYED",
          toolName: tool.name,
          riskTier: tool.riskTier,
          auditEventId: audit.event_id,
          entryHash: audit.entry_hash,
          data: output,
        };
      }
    }

    // 5. Two-phase HITL approval gate for write_critical tools
    let consumedApprovalId: string | null = null;
    if (rbac.requiresApproval) {
      if (!envelope.approvalId) {
        const preview = tool.describeDryRun(businessArgs);
        const challenge = this.ctx.approvals.createChallenge(
          tool.name,
          argsHash,
          canonicalArgs,
          envelope.principalId,
          this.ctx.approvalTtlSeconds
        );
        const latencyMs = performance.now() - start;
        this.ctx.metrics.recordApprovalCreated();
        this.ctx.metrics.recordToolCall(tool.name, "approval_required", latencyMs);
        const audit = this.ctx.auditLog.append({
          principalId: envelope.principalId,
          role: envelope.role,
          toolName: tool.name,
          riskTier: tool.riskTier,
          decision: "approval_required",
          argsHash,
          latencyMs,
          dryRun: false,
          approvalId: challenge.id,
        });
        return {
          ok: false,
          status: "APPROVAL_REQUIRED",
          toolName: tool.name,
          riskTier: tool.riskTier,
          auditEventId: audit.event_id,
          entryHash: audit.entry_hash,
          approval: {
            approvalId: challenge.id,
            expiresAt: challenge.expires_at,
            argsHash,
            preview,
          },
          error: {
            code: "APPROVAL_REQUIRED",
            message: `Critical action requires human approval. Approve challenge '${challenge.id}' and retry with identical arguments.`,
          },
        };
      }

      try {
        const consumed = this.ctx.approvals.consume(envelope.approvalId, tool.name, argsHash);
        consumedApprovalId = consumed.id;
      } catch (err) {
        const latencyMs = performance.now() - start;
        const code = err instanceof ApprovalError ? err.code : "APPROVAL_INVALID";
        const message = err instanceof Error ? err.message : "Approval validation failed.";
        this.ctx.metrics.recordToolCall(tool.name, "denied", latencyMs);
        const audit = this.ctx.auditLog.append({
          principalId: envelope.principalId,
          role: envelope.role,
          toolName: tool.name,
          riskTier: tool.riskTier,
          decision: "denied",
          argsHash,
          latencyMs,
          dryRun: false,
          approvalId: envelope.approvalId,
          errorCode: code,
        });
        return {
          ok: false,
          status: "DENIED",
          toolName: tool.name,
          riskTier: tool.riskTier,
          auditEventId: audit.event_id,
          entryHash: audit.entry_hash,
          error: { code, message },
        };
      }
    }

    // 6. Execute validated tool handler
    try {
      const rawResult = await tool.execute(businessArgs, this.ctx);
      if (envelope.idempotencyKey) {
        this.ctx.db
          .prepare(
            `INSERT OR IGNORE INTO idempotency_records (key, tool_name, args_hash, response_json, created_at)
             VALUES (?, ?, ?, ?, ?)`
          )
          .run(
            envelope.idempotencyKey,
            tool.name,
            argsHash,
            JSON.stringify(rawResult),
            new Date().toISOString()
          );
      }

      const finalData = envelope.redactPii ? redactPiiDeep(rawResult) : rawResult;
      const latencyMs = performance.now() - start;
      this.ctx.metrics.recordToolCall(tool.name, "allowed", latencyMs);
      const audit = this.ctx.auditLog.append({
        principalId: envelope.principalId,
        role: envelope.role,
        toolName: tool.name,
        riskTier: tool.riskTier,
        decision: "allowed",
        argsHash,
        latencyMs,
        dryRun: false,
        approvalId: consumedApprovalId,
      });
      this.ctx.logger.debug("Tool executed cleanly", {
        tool: tool.name,
        principal: envelope.principalId,
        latencyMs,
      });

      return {
        ok: true,
        status: "EXECUTED",
        toolName: tool.name,
        riskTier: tool.riskTier,
        auditEventId: audit.event_id,
        entryHash: audit.entry_hash,
        data: finalData,
      };
    } catch (err) {
      const latencyMs = performance.now() - start;
      const message = err instanceof Error ? err.message : "Tool execution failed.";
      this.ctx.metrics.recordToolCall(tool.name, "error", latencyMs);
      const audit = this.ctx.auditLog.append({
        principalId: envelope.principalId,
        role: envelope.role,
        toolName: tool.name,
        riskTier: tool.riskTier,
        decision: "error",
        argsHash,
        latencyMs,
        dryRun: false,
        approvalId: consumedApprovalId,
        errorCode: "EXECUTION_ERROR",
      });
      this.ctx.logger.error("Tool execution error", { tool: tool.name, message });
      return {
        ok: false,
        status: "ERROR",
        toolName: tool.name,
        riskTier: tool.riskTier,
        auditEventId: audit.event_id,
        entryHash: audit.entry_hash,
        error: { code: "EXECUTION_ERROR", message },
      };
    }
  }
}

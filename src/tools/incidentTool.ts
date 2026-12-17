import crypto from "node:crypto";
import { z } from "zod";
import { PolicyEnvelopeShape, type PolicyEnvelope, type ToolDefinition } from "../server/policyGateway.js";

export const IncidentArgsShape = {
  action: z.enum(["create", "update_status"]),
  incidentId: z.string().min(1).optional(),
  title: z.string().min(3).max(200).optional(),
  severity: z.enum(["sev1", "sev2", "sev3", "sev4"]).optional(),
  status: z.enum(["open", "investigating", "mitigated", "resolved"]).optional(),
  owner: z.string().min(1).max(100).optional(),
  summary: z.string().max(1000).optional(),
  ...PolicyEnvelopeShape,
};

export type IncidentArgs = {
  action: "create" | "update_status";
  incidentId?: string;
  title?: string;
  severity?: "sev1" | "sev2" | "sev3" | "sev4";
  status?: "open" | "investigating" | "mitigated" | "resolved";
  owner?: string;
  summary?: string;
};

export interface IncidentRecord {
  id: string;
  title: string;
  severity: string;
  status: string;
  owner: string;
  summary: string;
  created_at: string;
  updated_at: string;
}

export const incidentTool: ToolDefinition<IncidentArgs, { incident: IncidentRecord }> = {
  name: "ops_manage_incident",
  riskTier: "write_safe",
  schema: z.object(IncidentArgsShape) as z.ZodType<IncidentArgs & Partial<PolicyEnvelope>>,
  describeDryRun(args) {
    if (args.action === "create") {
      return {
        action: "create_incident",
        wouldInsert: {
          title: args.title ?? "(missing title)",
          severity: args.severity ?? "sev3",
          status: args.status ?? "open",
          owner: args.owner ?? "oncall-sre",
          summary: args.summary ?? "",
        },
      };
    }
    return {
      action: "update_incident_status",
      incidentId: args.incidentId ?? "(missing incidentId)",
      targetStatus: args.status ?? "(missing status)",
      summaryAppend: args.summary ?? null,
    };
  },
  async execute(args, ctx) {
    const now = new Date().toISOString();
    if (args.action === "create") {
      if (!args.title) {
        throw new Error("Field 'title' is required when action='create'.");
      }
      const id = `inc-${crypto.randomUUID().slice(0, 8)}`;
      const severity = args.severity ?? "sev3";
      const status = args.status ?? "open";
      const owner = args.owner ?? "oncall-sre";
      const summary = args.summary ?? "";
      ctx.db
        .prepare(
          `INSERT INTO incidents (id, title, severity, status, owner, summary, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(id, args.title, severity, status, owner, summary, now, now);

      const created = ctx.db
        .prepare("SELECT id, title, severity, status, owner, summary, created_at, updated_at FROM incidents WHERE id = ?")
        .get(id) as unknown as IncidentRecord;
      return { incident: created };
    }

    if (!args.incidentId || !args.status) {
      throw new Error("Fields 'incidentId' and 'status' are required when action='update_status'.");
    }
    const existing = ctx.db
      .prepare("SELECT id, summary FROM incidents WHERE id = ? LIMIT 1")
      .get(args.incidentId) as { id: string; summary: string } | undefined;
    if (!existing) {
      throw new Error(`Incident '${args.incidentId}' not found.`);
    }

    const nextSummary = args.summary
      ? `${existing.summary ? existing.summary + " | " : ""}${args.summary}`
      : existing.summary;
    ctx.db
      .prepare("UPDATE incidents SET status = ?, summary = ?, updated_at = ? WHERE id = ?")
      .run(args.status, nextSummary, now, args.incidentId);

    const updated = ctx.db
      .prepare("SELECT id, title, severity, status, owner, summary, created_at, updated_at FROM incidents WHERE id = ?")
      .get(args.incidentId) as unknown as IncidentRecord;
    return { incident: updated };
  },
};

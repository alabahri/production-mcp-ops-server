import http from "node:http";
import { ApprovalError, type ApprovalStore } from "../approval/approvalStore.js";
import type { TamperEvidentAuditLog } from "../audit/auditLog.js";
import type { StderrLogger } from "../observability/logger.js";
import type { MetricsRegistry } from "../observability/metrics.js";
import type { AgentRole } from "../security/rbac.js";

export interface HttpAdminDeps {
  approvals: ApprovalStore;
  auditLog: TamperEvidentAuditLog;
  metrics: MetricsRegistry;
  logger: StderrLogger;
}

function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > 65536) {
        reject(new Error("Request body exceeds 64KB limit."));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>);
      } catch {
        reject(new Error("Invalid JSON body."));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body));
}

export function createHttpAdminServer(deps: HttpAdminDeps): http.Server {
  return http.createServer(async (req, res) => {
    const method = req.method ?? "GET";
    const urlPath = (req.url ?? "/").split("?")[0] ?? "/";

    if (method === "GET" && urlPath === "/healthz") {
      return sendJson(res, 200, { status: "ok", service: "production-mcp-ops-server" });
    }

    if (method === "GET" && urlPath === "/metrics") {
      res.writeHead(200, { "Content-Type": "text/plain; version=0.0.4; charset=utf-8" });
      return res.end(deps.metrics.renderPrometheusText());
    }

    if (method === "GET" && urlPath === "/audit/verify") {
      const integrity = deps.auditLog.verifyChainIntegrity();
      return sendJson(res, integrity.valid ? 200 : 409, integrity);
    }

    const match = /^\/approvals\/([^/]+)\/decide$/.exec(urlPath);
    if (method === "POST" && match) {
      const approvalId = decodeURIComponent(match[1]!);
      try {
        const body = await readJsonBody(req);
        const decidedBy = String(body.decidedBy ?? "").trim();
        const role = String(body.role ?? "") as AgentRole;
        const decision = body.decision === "approved" || body.decision === "rejected"
          ? body.decision
          : null;
        const reason = typeof body.reason === "string" ? body.reason : undefined;

        if (!decidedBy || !decision) {
          return sendJson(res, 400, { error: "Fields 'decidedBy' and 'decision' ('approved'|'rejected') are required." });
        }

        const updated = deps.approvals.decide(approvalId, decidedBy, role, decision, reason);
        return sendJson(res, 200, { approval: updated });
      } catch (err) {
        if (err instanceof ApprovalError) {
          const statusMap: Record<string, number> = {
            APPROVAL_NOT_FOUND: 404,
            APPROVAL_ROLE_FORBIDDEN: 403,
            SELF_APPROVAL_FORBIDDEN: 403,
            APPROVAL_EXPIRED: 410,
            APPROVAL_NOT_PENDING: 409,
          };
          return sendJson(res, statusMap[err.code] ?? 400, { error: err.code, message: err.message });
        }
        const msg = err instanceof Error ? err.message : "Bad request";
        return sendJson(res, 400, { error: "BAD_REQUEST", message: msg });
      }
    }

    return sendJson(res, 404, { error: "NOT_FOUND" });
  });
}

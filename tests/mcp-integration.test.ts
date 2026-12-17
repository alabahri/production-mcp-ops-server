import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";
import { ApprovalStore } from "../src/approval/approvalStore.js";
import { TamperEvidentAuditLog } from "../src/audit/auditLog.js";
import { StderrLogger } from "../src/observability/logger.js";
import { MetricsRegistry } from "../src/observability/metrics.js";
import { SlidingWindowRateLimiter } from "../src/security/rateLimiter.js";
import { createMcpOpsServer } from "../src/server/mcpServer.js";
import { openDatabase } from "../src/storage/database.js";

function parseOutcome(res: { content: Array<{ type: string; text?: string }> }) {
  const first = res.content[0];
  return JSON.parse(first?.text ?? "{}") as Record<string, any>;
}

describe("MCP End-to-End Integration over InMemoryTransport", () => {
  it("lists tools, redacts PII, handles dry-run + idempotency, gates critical webhooks via HITL, and verifies audit chain", async () => {
    const db = openDatabase(":memory:");
    const auditLog = new TamperEvidentAuditLog(db, "integration-secret-123456");
    const approvals = new ApprovalStore(db);
    const rateLimiter = new SlidingWindowRateLimiter(100, 60_000);
    const metrics = new MetricsRegistry();
    const logger = new StderrLogger("error");

    const webhookCalls: Array<{ url: string; body: string }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      webhookCalls.push({ url: String(input), body: String(init?.body ?? "") });
      return new Response(JSON.stringify({ ok: true }), { status: 202 });
    };

    const { server } = createMcpOpsServer(
      {
        db,
        auditLog,
        approvals,
        rateLimiter,
        metrics,
        logger,
        approvalTtlSeconds: 600,
      },
      { allowedWebhookHosts: ["hooks.slack.com"], fetchFn: mockFetch }
    );

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "vitest-mcp-client", version: "1.0.0" });

    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    // 1. Discover registered tools
    const listed = await client.listTools();
    const names = listed.tools.map((t) => t.name).sort();
    expect(names).toEqual([
      "ops_dispatch_webhook",
      "ops_manage_incident",
      "ops_query_readonly",
      "ops_verify_audit_chain",
    ]);

    // 2. Read-only query redacts PII automatically
    const sqlRes = parseOutcome(
      (await client.callTool({
        name: "ops_query_readonly",
        arguments: {
          principalId: "agent-reader",
          role: "readonly_agent",
          sql: "SELECT id, company_name, contact_email, contact_phone, api_note FROM customers ORDER BY id",
        },
      })) as any
    );
    expect(sqlRes.ok).toBe(true);
    expect(sqlRes.data.rowCount).toBe(3);
    expect(sqlRes.data.rows[0].contact_email).toBe("s***@northstar.example.com");
    expect(sqlRes.data.rows[0].contact_phone).toBe("[REDACTED_PHONE:42]");
    expect(sqlRes.data.rows[0].api_note).toContain("[REDACTED_TOKEN]");

    // 3. Read-only role cannot invoke write_safe tool
    const rbacFail = parseOutcome(
      (await client.callTool({
        name: "ops_manage_incident",
        arguments: {
          principalId: "agent-reader",
          role: "readonly_agent",
          action: "create",
          title: "Unauthorized incident",
        },
      })) as any
    );
    expect(rbacFail.ok).toBe(false);
    expect(rbacFail.status).toBe("DENIED");

    // 4. Dry-run preview does not insert row
    const dryRes = parseOutcome(
      (await client.callTool({
        name: "ops_manage_incident",
        arguments: {
          principalId: "agent-ops",
          role: "ops_agent",
          dryRun: true,
          action: "create",
          title: "DB pool saturation",
          severity: "sev1",
        },
      })) as any
    );
    expect(dryRes.ok).toBe(true);
    expect(dryRes.status).toBe("DRY_RUN");

    // 5. Idempotent incident create + replay + conflict
    const incArgs = {
      principalId: "agent-ops",
      role: "ops_agent",
      idempotencyKey: "idem-inc-001",
      action: "create",
      title: "DB pool saturation",
      severity: "sev1",
    };
    const firstCreate = parseOutcome(
      (await client.callTool({ name: "ops_manage_incident", arguments: incArgs })) as any
    );
    expect(firstCreate.ok).toBe(true);
    expect(firstCreate.status).toBe("EXECUTED");

    const replayCreate = parseOutcome(
      (await client.callTool({ name: "ops_manage_incident", arguments: incArgs })) as any
    );
    expect(replayCreate.ok).toBe(true);
    expect(replayCreate.status).toBe("REPLAYED");
    expect(replayCreate.data.incident.id).toBe(firstCreate.data.incident.id);

    const conflictCreate = parseOutcome(
      (await client.callTool({
        name: "ops_manage_incident",
        arguments: { ...incArgs, title: "Different title" },
      })) as any
    );
    expect(conflictCreate.ok).toBe(false);
    expect(conflictCreate.error.code).toBe("IDEMPOTENCY_CONFLICT");

    // 6. Two-phase HITL webhook dispatch
    const webhookArgs = {
      principalId: "agent-ops",
      role: "ops_agent",
      targetUrl: "https://hooks.slack.com/services/T000/B000/ABC",
      eventType: "incident.escalated",
      payload: { incidentId: firstCreate.data.incident.id },
    };
    const phase1 = parseOutcome(
      (await client.callTool({ name: "ops_dispatch_webhook", arguments: webhookArgs })) as any
    );
    expect(phase1.ok).toBe(false);
    expect(phase1.status).toBe("APPROVAL_REQUIRED");
    expect(webhookCalls.length).toBe(0);

    // Approve as senior_approver
    approvals.decide(phase1.approval.approvalId, "lead-sre", "senior_approver", "approved");

    const phase2 = parseOutcome(
      (await client.callTool({
        name: "ops_dispatch_webhook",
        arguments: { ...webhookArgs, approvalId: phase1.approval.approvalId },
      })) as any
    );
    expect(phase2.ok).toBe(true);
    expect(phase2.status).toBe("EXECUTED");
    expect(phase2.data.httpStatus).toBe(202);
    expect(webhookCalls.length).toBe(1);

    // 7. Verify cryptographic audit chain integrity via MCP tool
    const verifyRes = parseOutcome(
      (await client.callTool({
        name: "ops_verify_audit_chain",
        arguments: { principalId: "auditor", role: "readonly_agent", includeRecent: 10 },
      })) as any
    );
    expect(verifyRes.ok).toBe(true);
    expect(verifyRes.data.integrity.valid).toBe(true);
    expect(verifyRes.data.integrity.totalEntries).toBeGreaterThanOrEqual(7);

    // Prometheus metrics text populated
    const prom = metrics.renderPrometheusText();
    expect(prom).toContain("mcp_tool_calls_total");
    expect(prom).toContain("mcp_approvals_created_total 1");

    await client.close();
    await server.close();
    db.close();
  });
});

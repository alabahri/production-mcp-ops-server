import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  PolicyGateway,
  type GatewayContext,
  type ToolDefinition,
} from "./policyGateway.js";
import { SqlQueryArgsShape, sqlQueryTool } from "../tools/sqlQueryTool.js";
import { IncidentArgsShape, incidentTool } from "../tools/incidentTool.js";
import {
  WebhookDispatchArgsShape,
  createWebhookDispatchTool,
} from "../tools/webhookDispatchTool.js";
import { AuditVerifyArgsShape, auditVerifyTool } from "../tools/auditVerifyTool.js";

export interface McpOpsServerOptions {
  allowedWebhookHosts?: string[];
  fetchFn?: typeof fetch;
}

function toMcpToolResult(outcome: { ok: boolean; [k: string]: unknown }) {
  return {
    isError: !outcome.ok,
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(outcome, null, 2),
      },
    ],
  };
}

export function createMcpOpsServer(
  ctx: GatewayContext,
  options: McpOpsServerOptions = {}
): { server: McpServer; gateway: PolicyGateway } {
  const gateway = new PolicyGateway(ctx);
  const webhookTool = createWebhookDispatchTool(
    options.allowedWebhookHosts ?? [],
    options.fetchFn ?? fetch
  );

  const server = new McpServer({
    name: "production-mcp-ops-server",
    version: "1.0.0",
  });

  function registerGuardedTool<TArgs extends Record<string, unknown>, TResult>(
    title: string,
    description: string,
    inputShape: Record<string, any>,
    readOnlyHint: boolean,
    destructiveHint: boolean,
    toolDef: ToolDefinition<TArgs, TResult>
  ) {
    server.registerTool(
      toolDef.name,
      {
        title,
        description,
        inputSchema: inputShape,
        annotations: {
          readOnlyHint,
          destructiveHint,
        },
      },
      async (args: Record<string, unknown>) => {
        const outcome = await gateway.run(toolDef, args);
        return toMcpToolResult(outcome as unknown as { ok: boolean; [k: string]: unknown });
      }
    );
  }

  registerGuardedTool(
    "Read-Only Operations SQL Query",
    "Execute a validated read-only SELECT/WITH SQL query (max 100 rows) with stacked-query blocking and automatic PII redaction.",
    SqlQueryArgsShape,
    true,
    false,
    sqlQueryTool
  );

  registerGuardedTool(
    "Manage Operations Incident",
    "Create or update operational incidents with RBAC enforcement, dry-run diff previews, and idempotency key support.",
    IncidentArgsShape,
    false,
    false,
    incidentTool
  );

  registerGuardedTool(
    "Dispatch Outbound Webhook (HITL Protected)",
    "Send a critical outbound webhook with SSRF blocking and mandatory two-phase human-in-the-loop approval bound to canonical argument hashes.",
    WebhookDispatchArgsShape,
    false,
    true,
    webhookTool
  );

  registerGuardedTool(
    "Verify Hash-Chained Audit Log",
    "Cryptographically verify the HMAC-SHA256 hash chain across all recorded MCP tool executions.",
    AuditVerifyArgsShape,
    true,
    false,
    auditVerifyTool
  );

  return { server, gateway };
}

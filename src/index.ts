import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { ApprovalStore } from "./approval/approvalStore.js";
import { TamperEvidentAuditLog } from "./audit/auditLog.js";
import { loadConfig } from "./config/env.js";
import { StderrLogger } from "./observability/logger.js";
import { MetricsRegistry } from "./observability/metrics.js";
import { SlidingWindowRateLimiter } from "./security/rateLimiter.js";
import { createHttpAdminServer } from "./server/httpAdminServer.js";
import { createMcpOpsServer } from "./server/mcpServer.js";
import { openDatabase } from "./storage/database.js";

async function main(): Promise<void> {
  const config = loadConfig();
  const logger = new StderrLogger(config.LOG_LEVEL);
  const db = openDatabase(config.DB_PATH);
  const auditLog = new TamperEvidentAuditLog(db, config.AUDIT_HMAC_SECRET);
  const approvals = new ApprovalStore(db);
  const rateLimiter = new SlidingWindowRateLimiter(
    config.RATE_LIMIT_MAX_REQUESTS,
    config.RATE_LIMIT_WINDOW_MS
  );
  const metrics = new MetricsRegistry();

  const { server } = createMcpOpsServer(
    {
      db,
      auditLog,
      approvals,
      rateLimiter,
      metrics,
      logger,
      approvalTtlSeconds: config.APPROVAL_TTL_SECONDS,
    },
    { allowedWebhookHosts: config.allowedWebhookHostsList }
  );

  let httpServer: ReturnType<typeof createHttpAdminServer> | null = null;
  if (config.MCP_TRANSPORT === "http" || config.MCP_TRANSPORT === "both") {
    httpServer = createHttpAdminServer({ approvals, auditLog, metrics, logger });
    await new Promise<void>((resolve) => {
      httpServer!.listen(config.HTTP_PORT, "0.0.0.0", () => {
        logger.info("HTTP admin & Prometheus metrics server listening", {
          port: config.HTTP_PORT,
        });
        resolve();
      });
    });
  }

  if (config.MCP_TRANSPORT === "stdio" || config.MCP_TRANSPORT === "both") {
    const transport = new StdioServerTransport();
    await server.connect(transport);
    logger.info("MCP ops server connected via stdio transport");
  }

  const shutdown = async (signal: string) => {
    logger.info("Shutting down gracefully", { signal });
    await server.close().catch(() => {});
    if (httpServer) {
      await new Promise<void>((resolve) => httpServer!.close(() => resolve()));
    }
    db.close();
    process.exit(0);
  };

  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
}

main().catch((err) => {
  process.stderr.write(
    JSON.stringify({
      ts: new Date().toISOString(),
      level: "error",
      msg: "Fatal startup error",
      error: err instanceof Error ? err.message : String(err),
    }) + "\n"
  );
  process.exit(1);
});

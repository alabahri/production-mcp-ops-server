import os from "node:os";
import path from "node:path";
import fs from "node:fs";
import { performance } from "node:perf_hooks";
import { ApprovalStore } from "../src/approval/approvalStore.js";
import { TamperEvidentAuditLog } from "../src/audit/auditLog.js";
import { StderrLogger } from "../src/observability/logger.js";
import { MetricsRegistry } from "../src/observability/metrics.js";
import { SlidingWindowRateLimiter } from "../src/security/rateLimiter.js";
import { PolicyGateway } from "../src/server/policyGateway.js";
import { openDatabase } from "../src/storage/database.js";
import { sqlQueryTool } from "../src/tools/sqlQueryTool.js";

function percentile(sorted: number[], p: number): number {
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx] ?? 0;
}

async function main() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-ops-bench-"));
  const dbPath = path.join(tmpDir, "bench.db");
  const db = openDatabase(dbPath);
  const auditLog = new TamperEvidentAuditLog(db, "bench-hmac-secret-123456");
  const approvals = new ApprovalStore(db);
  const rateLimiter = new SlidingWindowRateLimiter(1_000_000, 60_000);
  const metrics = new MetricsRegistry();
  const logger = new StderrLogger("error");

  const gateway = new PolicyGateway({
    db,
    auditLog,
    approvals,
    rateLimiter,
    metrics,
    logger,
    approvalTtlSeconds: 600,
  });

  const iterations = 3000;
  const latencies: number[] = [];

  // Warmup
  for (let i = 0; i < 100; i++) {
    await gateway.run(sqlQueryTool, {
      principalId: "bench-agent",
      role: "readonly_agent",
      sql: "SELECT id, company_name, plan_tier, mrr_usd FROM customers LIMIT 10",
    });
  }

  const t0 = performance.now();
  for (let i = 0; i < iterations; i++) {
    const start = performance.now();
    const res = await gateway.run(sqlQueryTool, {
      principalId: "bench-agent",
      role: "readonly_agent",
      sql: "SELECT id, company_name, contact_email, contact_phone FROM customers LIMIT 10",
    });
    if (!res.ok) throw new Error(`Benchmark call failed: ${JSON.stringify(res)}`);
    latencies.push(performance.now() - start);
  }
  const totalMs = performance.now() - t0;

  const integrity = auditLog.verifyChainIntegrity();
  if (!integrity.valid) throw new Error("Audit chain verification failed after benchmark!");

  latencies.sort((a, b) => a - b);
  const opsPerSec = (iterations / (totalMs / 1000)).toFixed(1);
  console.log("=== PolicyGateway End-to-End Benchmark (SQLite WAL + RBAC + SQL Guard + PII Redaction + HMAC-SHA256 Audit Chain) ===");
  console.log(`Runtime: Node ${process.version} | Platform: ${process.platform}/${process.arch}`);
  console.log(`Iterations: ${iterations} (+100 warmup) | Chain Entries Verified: ${integrity.totalEntries}`);
  console.log(`Total Time: ${totalMs.toFixed(1)} ms | Throughput: ${opsPerSec} ops/sec`);
  console.log(
    `Latency: p50=${percentile(latencies, 50).toFixed(3)}ms | p95=${percentile(latencies, 95).toFixed(3)}ms | p99=${percentile(latencies, 99).toFixed(3)}ms`
  );

  db.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

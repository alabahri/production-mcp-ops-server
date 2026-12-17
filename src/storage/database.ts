import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export function openDatabase(dbPath: string): DatabaseSync {
  if (dbPath !== ":memory:") {
    const dir = path.dirname(path.resolve(dbPath));
    fs.mkdirSync(dir, { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  if (dbPath !== ":memory:") {
    db.exec("PRAGMA journal_mode = WAL;");
  }
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec("PRAGMA busy_timeout = 5000;");

  db.exec(`
    CREATE TABLE IF NOT EXISTS incidents (
      id TEXT PRIMARY KEY,
      idempotency_key TEXT UNIQUE,
      title TEXT NOT NULL,
      severity TEXT NOT NULL CHECK (severity IN ('sev1', 'sev2', 'sev3', 'sev4')),
      status TEXT NOT NULL CHECK (status IN ('open', 'investigating', 'mitigated', 'resolved')),
      owner TEXT NOT NULL,
      summary TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS customers (
      id TEXT PRIMARY KEY,
      company_name TEXT NOT NULL,
      plan_tier TEXT NOT NULL,
      contact_email TEXT NOT NULL,
      contact_phone TEXT NOT NULL,
      mrr_usd INTEGER NOT NULL,
      api_note TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS approvals (
      id TEXT PRIMARY KEY,
      tool_name TEXT NOT NULL,
      args_hash TEXT NOT NULL,
      args_json TEXT NOT NULL,
      requested_by TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'consumed', 'expired')),
      decided_by TEXT,
      decision_reason TEXT,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      decided_at TEXT,
      consumed_at TEXT
    );

    CREATE TABLE IF NOT EXISTS audit_log (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      event_id TEXT NOT NULL UNIQUE,
      timestamp TEXT NOT NULL,
      principal_id TEXT NOT NULL,
      role TEXT NOT NULL,
      tool_name TEXT NOT NULL,
      risk_tier TEXT NOT NULL,
      decision TEXT NOT NULL,
      args_hash TEXT NOT NULL,
      latency_ms REAL NOT NULL,
      dry_run INTEGER NOT NULL,
      approval_id TEXT,
      error_code TEXT,
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS idempotency_records (
      key TEXT PRIMARY KEY,
      tool_name TEXT NOT NULL,
      args_hash TEXT NOT NULL,
      response_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);

  seedDemoData(db);
  return db;
}

function seedDemoData(db: DatabaseSync): void {
  const customerCount = db.prepare("SELECT COUNT(*) AS cnt FROM customers").get() as {
    cnt: number;
  };
  if (customerCount.cnt === 0) {
    const now = new Date().toISOString();
    const insertCustomer = db.prepare(`
      INSERT INTO customers (id, company_name, plan_tier, contact_email, contact_phone, mrr_usd, api_note, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    insertCustomer.run(
      "cust-001",
      "Northstar Logistics",
      "enterprise",
      "sre-lead@northstar.example.com",
      "+1-415-555-0142",
      4800,
      "Webhook endpoint verified; key prefix sk-live-demo-redacted-9988",
      now
    );
    insertCustomer.run(
      "cust-002",
      "Vanguard FinOps",
      "growth",
      "platform@vanguard-finops.example.com",
      "+1-212-555-0199",
      1250,
      "Quarterly SLA review scheduled",
      now
    );
    insertCustomer.run(
      "cust-003",
      "Helios Health AI",
      "enterprise",
      "ops@helios-ai.example.com",
      "+44-20-7946-0118",
      6200,
      "Strict PII redaction enabled",
      now
    );
  }

  const incidentCount = db.prepare("SELECT COUNT(*) AS cnt FROM incidents").get() as {
    cnt: number;
  };
  if (incidentCount.cnt === 0) {
    const now = new Date().toISOString();
    const insertIncident = db.prepare(`
      INSERT INTO incidents (id, idempotency_key, title, severity, status, owner, summary, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    insertIncident.run(
      "inc-1001",
      "seed-inc-1001",
      "Elevated webhook p95 latency in eu-west-1",
      "sev2",
      "investigating",
      "oncall-backend",
      "Redis consumer lag peaked at 1,400 messages; autoscaling worker pool.",
      now,
      now
    );
    insertIncident.run(
      "inc-1002",
      "seed-inc-1002",
      "Dead-letter queue spike on billing webhook",
      "sev3",
      "mitigated",
      "payments-sre",
      "Downstream endpoint returned transient 502s; replay completed.",
      now,
      now
    );
  }
}

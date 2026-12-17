# Production MCP Operations Gateway (`production-mcp-ops-server`)

[![CI](https://github.com/alabahri/production-mcp-ops-server/actions/workflows/ci.yml/badge.svg)](https://github.com/alabahri/production-mcp-ops-server/actions/workflows/ci.yml)
![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6?style=flat-square&logo=typescript&logoColor=white)
![MCP SDK](https://img.shields.io/badge/MCP_SDK-1.12+-111827?style=flat-square)
![Node.js 24](https://img.shields.io/badge/Node.js-24_WAL-339933?style=flat-square&logo=nodedotjs&logoColor=white)
![Vitest](https://img.shields.io/badge/Tests-11%2F11_Passing-10B981?style=flat-square)
![License: MIT](https://img.shields.io/badge/License-MIT-1E293B?style=flat-square)

An enterprise-grade **Model Context Protocol (MCP) Operations Gateway** built in strict TypeScript on Node 24 (`node:sqlite` WAL), designed to make autonomous AI agent tool-calling **auditable, idempotent, SSRF-safe, and human-approved** in production environments.

---

## Why Production AI Agents Fail Security Reviews

Wrapping internal APIs or databases in naive MCP tool handlers exposes organizations to:
- **Prompt-injected SSRF & destructive SQL** (`169.254.169.254`, `[::ffff:127.0.0.1]`, stacked `; DROP TABLE` statements).
- **TOCTOU argument swaps** where an agent requests approval for payload A and executes payload B.
- **Duplicate side effects** caused by LLM retry loops without idempotency keys.
- **Silent audit tampering** and **PII/API-token leaks** into model context windows.

This gateway enforces a deterministic **7-stage `PolicyGateway` pipeline** across every tool invocation before any handler executes.

---

## Measured Gateway Throughput & Latency

Captured directly from [`benchmarks/gateway-bench.ts`](benchmarks/gateway-bench.ts) (`npm run bench`) executing full end-to-end `PolicyGateway` calls (Zod schema validation + sliding-window rate limiter + RBAC + SQL AST/keyword guard + recursive PII redaction + disk-backed SQLite WAL `BEGIN IMMEDIATE` HMAC-SHA256 audit logging):

| Metric | Measured Value |
|---|---|
| **Environment** | Node `v24.11.1` · Windows x64 · Disk SQLite WAL |
| **Workload** | `3,000` iterations (`+100` warmup) · `3,100` verified chain entries |
| **Sustained Throughput** | **`617.8 ops/sec`** (`4,856.2 ms` total) |
| **Median Latency (`p50`)** | **`1.524 ms`** |
| **Tail Latency (`p95` / `p99`)** | **`2.125 ms`** / **`2.875 ms`** |
| **Post-Benchmark Chain Audit** | `valid: true` across all `3,100` sequential entries |

---

## Architecture & Two-Phase HITL Flow

![Architecture](docs/architecture.png)

```mermaid
sequenceDiagram
  autonumber
  participant Agent as MCP Client / AI Agent
  participant GW as PolicyGateway (RBAC + RateLimit + Guards)
  participant DB as SQLite WAL (Approvals + Audit Chain)
  participant Human as Senior Approver (HTTP /approvals)

  Agent->>GW: ops_dispatch_webhook(targetUrl, payload)
  GW->>DB: Store challenge (args_hash = SHA256(canonicalArgs), TTL=900s)
  GW-->>Agent: APPROVAL_REQUIRED (approvalId, preview, argsHash)
  Human->>DB: POST /approvals/{id}/decide {role: senior_approver, decision: approved}
  Note over DB: Enforces four-eyes rule (decidedBy !== requestedBy)
  Agent->>GW: ops_dispatch_webhook(targetUrl, payload, approvalId)
  GW->>DB: BEGIN IMMEDIATE -> verify tool + args_hash + mark consumed
  GW->>GW: SSRF Guard (IPv4/IPv6 + ::ffff hex + allowlist) -> Dispatch
  GW->>DB: Append HMAC-SHA256 hash-chained audit entry
  GW-->>Agent: EXECUTED (httpStatus, auditEventId, entryHash)
```

---

## Security & Reliability Controls Matrix

| Control | Implementation | File |
|---|---|---|
| **Role-Based Access Control** | `readonly_agent`, `ops_agent`, `senior_approver`, `admin` mapped to `read`, `write_safe`, `write_critical` | [`src/security/rbac.ts`](src/security/rbac.ts) |
| **Two-Phase HITL Approvals** | Canonical argument-hash binding, TTL expiration, four-eyes anti-self-approval, atomic single-consume | [`src/approval/approvalStore.ts`](src/approval/approvalStore.ts) |
| **SSRF Outbound Guard** | Blocks `localhost`, RFC1918, `169.254.0.0/16`, `::1`, `fc00::/7`, WHATWG-normalized IPv4-mapped IPv6 (`[::ffff:7f00:1]`), `64:ff9b::` NAT64, optional host allowlist | [`src/security/ssrfGuard.ts`](src/security/ssrfGuard.ts) |
| **Read-Only SQL Guard** | Strips SQL comments & literals, blocks stacked semicolons and 19 mutating/DDL/pragma keywords, enforces `SELECT`/`WITH`, caps `LIMIT <= 100` | [`src/security/sqlGuard.ts`](src/security/sqlGuard.ts) |
| **Deep PII & Secret Redaction** | Redacts emails, `sk-` / `gsk_` / `ghp_` / `Bearer` tokens, and phone numbers before returning tool output to LLM context | [`src/security/piiRedactor.ts`](src/security/piiRedactor.ts) |
| **Idempotency Keys** | Replay returns cached payload (`REPLAYED`); same key with mutated arguments throws `IDEMPOTENCY_CONFLICT` | [`src/server/policyGateway.ts`](src/server/policyGateway.ts) |
| **Tamper-Evident Audit Chain** | HMAC-SHA256 hash chain (`GENESIS` -> `seq N`); `ops_verify_audit_chain` detects out-of-band SQL edits at exact `brokenAtSeq` | [`src/audit/auditLog.ts`](src/audit/auditLog.ts) |
| **Observability & Pure Stdio** | Prometheus `/metrics`, `/healthz`, `/audit/verify` HTTP admin server + stderr-only structured JSON logs | [`src/observability/metrics.ts`](src/observability/metrics.ts) |

---

## Quick Start

### 1. Run Locally (Stdio + Tests + Benchmark)
```bash
git clone https://github.com/alabahri/production-mcp-ops-server.git
cd production-mcp-ops-server
npm install
npm run typecheck
npm test
npm run build
npm run bench
```

### 2. Docker Compose (HTTP Admin, `/metrics` & Approval Webhook Server)
```bash
docker compose up -d --build
curl http://localhost:3100/healthz
curl http://localhost:3100/metrics
curl http://localhost:3100/audit/verify
```

### 3. MCP Client Configuration (`claude_desktop_config.json` / Cursor)
```json
{
  "mcpServers": {
    "production-mcp-ops": {
      "command": "node",
      "args": ["/absolute/path/to/production-mcp-ops-server/dist/index.js"],
      "env": {
        "MCP_TRANSPORT": "both",
        "HTTP_PORT": "3100",
        "DB_PATH": "./data/mcp-ops.db",
        "ALLOWED_WEBHOOK_HOSTS": "hooks.slack.com"
      }
    }
  }
}
```

---

## Architecture Decision Record

See [ADR-001: Two-Phase HITL Approvals Bound to Canonical Argument Hashes & HMAC-Chained Audit Logging](docs/ADR-001-two-phase-hitl-and-hash-chained-audit.md).

---

## Author & License

Built by **Ala Bahri** · [GitHub](https://github.com/alabahri) · Released under the [MIT License](LICENSE).

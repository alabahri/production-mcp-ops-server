# ADR-001: Two-Phase HITL Approvals Bound to Canonical Argument Hashes & HMAC-Chained Audit Logging

- **Status:** Accepted
- **Date:** 2026-12-17
- **Author:** Ala Bahri

---

## Context

Enterprise Model Context Protocol (MCP) servers expose operational database queries, incident state mutations, and outbound HTTP webhooks directly to autonomous LLM agents. Standard MCP tool wrappers introduce three critical production failure modes:

1. **Prompt-Injected Privilege Escalation:** An agent convinced by untrusted ticket/customer text can invoke destructive actions (`ops_dispatch_webhook` toward internal cloud metadata `169.254.169.254`, or stacked `SELECT ...; DROP TABLE` queries).
2. **TOCTOU (Time-of-Check to Time-of-Use) Approval Bypass:** Naive human-in-the-loop (HITL) approvals issue a generic token (`"approve tool X"`), allowing an agent or buggy retry loop to mutate arguments between human review and execution.
3. **Mutable Audit Logs:** Standard `console.log` entries or plain SQL audit tables allow silent deletion or row-level tampering after an incident.

---

## Decision

We implement a unified `PolicyGateway` pipeline wrapping every registered MCP tool (`src/server/policyGateway.ts`):

1. **Canonical Argument-Hash Binding (`canonicalJson` + SHA-256):**
   - Control-plane envelope fields (`principalId`, `role`, `dryRun`, `idempotencyKey`, `approvalId`, `redactPii`) are separated from business arguments before hashing.
   - Phase 1 (`write_critical` without `approvalId`) stores `args_hash = sha256(canonicalJson(businessArgs))` in SQLite (`approvals`), returning `APPROVAL_REQUIRED` with an expiring challenge ID (`approvalId`) and mutation preview.
   - Approver review (`POST /approvals/:id/decide`) enforces **four-eyes separation** (`decidedBy !== requestedBy`) and role authorization (`senior_approver | admin`).
   - Phase 2 atomically verifies `tool_name`, `args_hash`, expiry, and `status === 'approved'` inside a SQLite `BEGIN IMMEDIATE` transaction before marking `status = 'consumed'`. Any argument swap fails immediately with `APPROVAL_ARGS_MISMATCH`.

2. **HMAC-SHA256 Hash-Chained Audit Ledger:**
   - Every tool decision (`allowed`, `denied`, `rate_limited`, `dry_run`, `approval_required`, `replayed`, `error`) appends a row inside `BEGIN IMMEDIATE` linking `prev_hash` (`"GENESIS"` on `seq = 1`) and `entry_hash = HMAC_SHA256(secret, canonicalJson(fields + prev_hash))`.
   - `ops_verify_audit_chain` (and `GET /audit/verify`) walks `seq ASC` and reports the exact `brokenAtSeq` if any row was modified, deleted, or inserted out of band.

3. **Zero-Stdout Contamination Rule:**
   - All server diagnostics route strictly to `stderr` (`StderrLogger`), reserving `stdout` exclusively for MCP JSON-RPC frames.

---

## Alternatives Considered & Tradeoffs

| Option | Rejected Reason |
|---|---|
| Stateless JWT approval tokens | Cannot easily prevent single-use replay without server-side revocation state (`consumed_at`). SQLite WAL provides atomic single-consume guarantees with `< 2ms` p95 overhead. |
| Regex-only SQL keyword checks | Vulnerable to comment-obfuscated bypasses (`/* */ DELETE`) and stacked semicolons. We strip SQL comments and string literals first, enforce `SELECT`/`WITH` prefixes, forbid semicolons, and wrap queries with an upper `LIMIT 100` ceiling. |
| External message broker for audit shipping | Adds operational setup burden for local/CI evaluation. Local WAL + HMAC chaining delivers immediate cryptographic verification with zero external dependencies, while keeping a clean `TamperEvidentAuditLog` boundary for future SIEM streaming. |

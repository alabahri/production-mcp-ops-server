import { describe, expect, it } from "vitest";
import { redactPiiDeep } from "../src/security/piiRedactor.js";
import { SlidingWindowRateLimiter } from "../src/security/rateLimiter.js";
import { authorizeToolCall } from "../src/security/rbac.js";
import { validateReadOnlySql } from "../src/security/sqlGuard.js";
import { validateOutboundWebhookUrl } from "../src/security/ssrfGuard.js";

describe("SQL Read-Only Guard", () => {
  it("allows valid SELECT and WITH queries and clamps LIMIT", () => {
    const res = validateReadOnlySql("SELECT id, company_name FROM customers;", 25);
    expect(res.valid).toBe(true);
    expect(res.sanitizedSql).toContain("LIMIT 25");

    const cte = validateReadOnlySql(
      "WITH open_inc AS (SELECT id, severity FROM incidents) SELECT * FROM open_inc LIMIT 500",
      10
    );
    expect(cte.valid).toBe(true);
    expect(cte.sanitizedSql).toContain("LIMIT 10");
  });

  it("blocks stacked queries, comment-bypassed mutations, PRAGMA, and DML", () => {
    expect(validateReadOnlySql("SELECT 1; DROP TABLE incidents;").valid).toBe(false);
    expect(validateReadOnlySql("/* trick */ DELETE FROM customers").valid).toBe(false);
    expect(validateReadOnlySql("UPDATE incidents SET status='resolved'").valid).toBe(false);
    expect(validateReadOnlySql("PRAGMA table_info(incidents)").valid).toBe(false);
    expect(validateReadOnlySql("SELECT * FROM customers WHERE id='1'; ATTACH DATABASE '/tmp/x' AS y").valid).toBe(false);
    expect(validateReadOnlySql("-- comment\nINSERT INTO incidents VALUES ('a','b','c','sev1','open','x','','','')").valid).toBe(false);
  });
});

describe("SSRF Outbound Guard", () => {
  it("allows public HTTPS targets", () => {
    const ok = validateOutboundWebhookUrl("https://hooks.slack.com/services/T000/B000/XYZ");
    expect(ok.valid).toBe(true);
  });

  it("blocks localhost, loopback, RFC1918 private networks, metadata IP, IPv6 ::1, and non-HTTP schemes", () => {
    const blocked = [
      "http://localhost:8080/hook",
      "http://127.0.0.1:3000/internal",
      "http://169.254.169.254/latest/meta-data/",
      "http://10.0.0.12/admin",
      "http://172.16.0.5/secret",
      "http://192.168.1.10/router",
      "http://[::1]:8080/loopback",
      "http://[::ffff:127.0.0.1]/mapped",
      "https://api.internal.local/v1",
      "https://user:pass@example.com/hook",
      "file:///etc/passwd",
    ];
    for (const url of blocked) {
      expect(validateOutboundWebhookUrl(url).valid, `Expected blocked: ${url}`).toBe(false);
    }
  });

  it("enforces host allowlist when configured", () => {
    expect(
      validateOutboundWebhookUrl("https://hooks.pagerduty.com/v2/enqueue", [
        "hooks.slack.com",
      ]).valid
    ).toBe(false);
    expect(
      validateOutboundWebhookUrl("https://hooks.slack.com/services/abc", [
        "hooks.slack.com",
      ]).valid
    ).toBe(true);
  });
});

describe("PII Redactor, RBAC & Sliding-Window Rate Limiter", () => {
  it("redacts emails, phones, and API tokens deeply", () => {
    const redacted = redactPiiDeep({
      contact_email: "sre-lead@northstar.example.com",
      contact_phone: "+1-415-555-0142",
      api_note: "Bearer abcdef1234567890 and key sk-live-secret123456",
      created_at: "2026-12-17T10:00:00.000Z",
    });

    expect(redacted.contact_email).toBe("s***@northstar.example.com");
    expect(redacted.contact_phone).toBe("[REDACTED_PHONE:42]");
    expect(redacted.api_note).not.toContain("abcdef1234567890");
    expect(redacted.api_note).not.toContain("sk-live-secret123456");
    expect(redacted.created_at).toBe("2026-12-17T10:00:00.000Z");
  });

  it("enforces role permissions and approval gating", () => {
    expect(authorizeToolCall("readonly_agent", "read").allowed).toBe(true);
    expect(authorizeToolCall("readonly_agent", "write_safe").allowed).toBe(false);
    expect(authorizeToolCall("ops_agent", "write_safe").requiresApproval).toBe(false);
    expect(authorizeToolCall("ops_agent", "write_critical").requiresApproval).toBe(true);
  });

  it("blocks bursts beyond sliding window and recovers after window passes", () => {
    let clock = 1_000_000;
    const limiter = new SlidingWindowRateLimiter(2, 1000, () => clock);

    expect(limiter.check("agent-1:tool").allowed).toBe(true);
    expect(limiter.check("agent-1:tool").allowed).toBe(true);
    const blocked = limiter.check("agent-1:tool");
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterMs).toBeGreaterThan(0);

    clock += 1001;
    expect(limiter.check("agent-1:tool").allowed).toBe(true);
  });
});

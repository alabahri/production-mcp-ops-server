import { describe, expect, it } from "vitest";
import { ApprovalError, ApprovalStore } from "../src/approval/approvalStore.js";
import { canonicalJson, sha256Hex, TamperEvidentAuditLog } from "../src/audit/auditLog.js";
import { openDatabase } from "../src/storage/database.js";

describe("Two-Phase HITL Approval Store & Cryptographic Audit Chain", () => {
  it("enforces four-eyes separation, argument-hash binding, expiry, and single consumption", () => {
    let now = 1_700_000_000_000;
    const db = openDatabase(":memory:");
    const approvals = new ApprovalStore(db, () => now);

    const args = { targetUrl: "https://hooks.slack.com/abc", eventType: "sev1", payload: { id: 1 }, timeoutMs: 5000 };
    const argsHash = sha256Hex(canonicalJson(args));
    const challenge = approvals.createChallenge(
      "ops_dispatch_webhook",
      argsHash,
      canonicalJson(args),
      "ops-agent-1",
      300
    );

    // Self-approval forbidden
    expect(() =>
      approvals.decide(challenge.id, "ops-agent-1", "senior_approver", "approved")
    ).toThrowError(ApprovalError);

    // Non-approver role forbidden
    expect(() =>
      approvals.decide(challenge.id, "other-ops", "ops_agent", "approved")
    ).toThrowError(ApprovalError);

    // Valid senior approver approves
    const approved = approvals.decide(
      challenge.id,
      "lead-sre-2",
      "senior_approver",
      "approved",
      "Verified target"
    );
    expect(approved.status).toBe("approved");

    // Argument tampering fails hash check
    const tamperedHash = sha256Hex(canonicalJson({ ...args, targetUrl: "https://evil.example.com" }));
    expect(() =>
      approvals.consume(challenge.id, "ops_dispatch_webhook", tamperedHash)
    ).toThrowError(/hash mismatch/i);

    // Valid single consumption succeeds
    const consumed = approvals.consume(challenge.id, "ops_dispatch_webhook", argsHash);
    expect(consumed.status).toBe("consumed");

    // Replay consumption fails
    expect(() =>
      approvals.consume(challenge.id, "ops_dispatch_webhook", argsHash)
    ).toThrowError(/consumed/i);

    // Expiry enforcement
    const expiredChallenge = approvals.createChallenge(
      "ops_dispatch_webhook",
      argsHash,
      canonicalJson(args),
      "ops-agent-1",
      60
    );
    now += 61_000;
    expect(() =>
      approvals.decide(expiredChallenge.id, "lead-sre-2", "senior_approver", "approved")
    ).toThrowError(/expired/i);

    db.close();
  });

  it("verifies HMAC-SHA256 hash chain and detects SQL row tampering at exact seq", () => {
    const db = openDatabase(":memory:");
    const audit = new TamperEvidentAuditLog(db, "test-hmac-secret-123456");

    audit.append({
      principalId: "agent-a",
      role: "ops_agent",
      toolName: "ops_query_readonly",
      riskTier: "read",
      decision: "allowed",
      argsHash: sha256Hex("q1"),
      latencyMs: 1.5,
      dryRun: false,
    });
    audit.append({
      principalId: "agent-a",
      role: "ops_agent",
      toolName: "ops_manage_incident",
      riskTier: "write_safe",
      decision: "allowed",
      argsHash: sha256Hex("q2"),
      latencyMs: 2.3,
      dryRun: false,
    });
    audit.append({
      principalId: "agent-b",
      role: "readonly_agent",
      toolName: "ops_manage_incident",
      riskTier: "write_safe",
      decision: "denied",
      argsHash: sha256Hex("q3"),
      latencyMs: 0.4,
      dryRun: false,
      errorCode: "RBAC_FORBIDDEN",
    });

    const clean = audit.verifyChainIntegrity();
    expect(clean.valid).toBe(true);
    expect(clean.totalEntries).toBe(3);

    // Simulate direct database tampering of row 2
    db.prepare("UPDATE audit_log SET decision = 'allowed' WHERE seq = 3").run();

    const tampered = audit.verifyChainIntegrity();
    expect(tampered.valid).toBe(false);
    expect(tampered.brokenAtSeq).toBe(3);

    db.close();
  });
});

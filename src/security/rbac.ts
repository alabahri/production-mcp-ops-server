export type AgentRole = "readonly_agent" | "ops_agent" | "senior_approver" | "admin";
export type RiskTier = "read" | "write_safe" | "write_critical";

export interface RbacDecision {
  allowed: boolean;
  requiresApproval: boolean;
  reason: string;
}

const ROLE_PERMISSIONS: Record<AgentRole, Record<RiskTier, boolean>> = {
  readonly_agent: {
    read: true,
    write_safe: false,
    write_critical: false,
  },
  ops_agent: {
    read: true,
    write_safe: true,
    write_critical: true,
  },
  senior_approver: {
    read: true,
    write_safe: true,
    write_critical: true,
  },
  admin: {
    read: true,
    write_safe: true,
    write_critical: true,
  },
};

export function authorizeToolCall(role: AgentRole, riskTier: RiskTier): RbacDecision {
  const perms = ROLE_PERMISSIONS[role];
  if (!perms || !perms[riskTier]) {
    return {
      allowed: false,
      requiresApproval: false,
      reason: `Role '${role}' is not permitted to invoke '${riskTier}' tools.`,
    };
  }

  return {
    allowed: true,
    requiresApproval: riskTier === "write_critical",
    reason:
      riskTier === "write_critical"
        ? "Permitted with mandatory two-phase human-in-the-loop approval."
        : "Permitted by role policy.",
  };
}

export function canDecideApproval(role: AgentRole): boolean {
  return role === "senior_approver" || role === "admin";
}

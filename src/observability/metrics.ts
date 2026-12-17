export class MetricsRegistry {
  private readonly toolCallCounts = new Map<string, number>();
  private readonly toolLatencySum = new Map<string, number>();
  private readonly toolLatencyCount = new Map<string, number>();
  private rateLimitRejections = 0;
  private approvalsCreated = 0;

  recordToolCall(toolName: string, decision: string, latencyMs: number): void {
    const key = `${toolName}|${decision}`;
    this.toolCallCounts.set(key, (this.toolCallCounts.get(key) ?? 0) + 1);
    this.toolLatencySum.set(toolName, (this.toolLatencySum.get(toolName) ?? 0) + latencyMs);
    this.toolLatencyCount.set(toolName, (this.toolLatencyCount.get(toolName) ?? 0) + 1);
  }

  recordRateLimitRejection(): void {
    this.rateLimitRejections += 1;
  }

  recordApprovalCreated(): void {
    this.approvalsCreated += 1;
  }

  renderPrometheusText(): string {
    const lines: string[] = [
      "# HELP mcp_tool_calls_total Total MCP tool invocations partitioned by tool and policy decision.",
      "# TYPE mcp_tool_calls_total counter",
    ];

    for (const [key, count] of this.toolCallCounts.entries()) {
      const [tool, decision] = key.split("|");
      lines.push(`mcp_tool_calls_total{tool="${tool}",decision="${decision}"} ${count}`);
    }

    lines.push(
      "# HELP mcp_tool_latency_ms_sum Cumulative execution latency in milliseconds per tool.",
      "# TYPE mcp_tool_latency_ms_sum counter"
    );
    for (const [tool, sum] of this.toolLatencySum.entries()) {
      lines.push(`mcp_tool_latency_ms_sum{tool="${tool}"} ${sum.toFixed(3)}`);
    }

    lines.push(
      "# HELP mcp_tool_latency_ms_count Observation count for latency tracking per tool.",
      "# TYPE mcp_tool_latency_ms_count counter"
    );
    for (const [tool, cnt] of this.toolLatencyCount.entries()) {
      lines.push(`mcp_tool_latency_ms_count{tool="${tool}"} ${cnt}`);
    }

    lines.push(
      "# HELP mcp_rate_limit_rejections_total Total tool calls rejected by sliding-window rate limiter.",
      "# TYPE mcp_rate_limit_rejections_total counter",
      `mcp_rate_limit_rejections_total ${this.rateLimitRejections}`,
      "# HELP mcp_approvals_created_total Total HITL approval challenges issued.",
      "# TYPE mcp_approvals_created_total counter",
      `mcp_approvals_created_total ${this.approvalsCreated}`
    );

    return lines.join("\n") + "\n";
  }
}

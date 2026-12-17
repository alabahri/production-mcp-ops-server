import { z } from "zod";
import { validateOutboundWebhookUrl } from "../security/ssrfGuard.js";
import { PolicyEnvelopeShape, type PolicyEnvelope, type ToolDefinition } from "../server/policyGateway.js";

export const WebhookDispatchArgsShape = {
  targetUrl: z.string().url(),
  eventType: z.string().min(1).max(120),
  payload: z.record(z.unknown()).default({}),
  timeoutMs: z.number().int().min(500).max(15000).default(5000),
  ...PolicyEnvelopeShape,
};

export type WebhookDispatchArgs = {
  targetUrl: string;
  eventType: string;
  payload: Record<string, unknown>;
  timeoutMs: number;
};

export interface WebhookDispatchResult {
  dispatched: boolean;
  targetUrl: string;
  httpStatus: number;
  eventType: string;
}

export function createWebhookDispatchTool(
  allowedHosts: string[] = [],
  fetchFn: typeof fetch = fetch
): ToolDefinition<WebhookDispatchArgs, WebhookDispatchResult> {
  return {
    name: "ops_dispatch_webhook",
    riskTier: "write_critical",
    schema: z.object(WebhookDispatchArgsShape) as z.ZodType<
      WebhookDispatchArgs & Partial<PolicyEnvelope>
    >,
    describeDryRun(args) {
      const ssrf = validateOutboundWebhookUrl(args.targetUrl, allowedHosts);
      return {
        action: "outbound_webhook_dispatch",
        ssrfValid: ssrf.valid,
        ssrfReason: ssrf.reason ?? "Public destination verified.",
        targetUrl: ssrf.normalizedUrl ?? args.targetUrl,
        eventType: args.eventType,
        payloadKeys: Object.keys(args.payload),
      };
    },
    async execute(args) {
      const ssrf = validateOutboundWebhookUrl(args.targetUrl, allowedHosts);
      if (!ssrf.valid || !ssrf.normalizedUrl) {
        throw new Error(`SSRF Guard rejected targetUrl: ${ssrf.reason}`);
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), args.timeoutMs);
      try {
        const res = await fetchFn(ssrf.normalizedUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-MCP-Event-Type": args.eventType,
          },
          body: JSON.stringify({
            eventType: args.eventType,
            dispatchedAt: new Date().toISOString(),
            payload: args.payload,
          }),
          signal: controller.signal,
        });

        if (!res.ok) {
          throw new Error(`Webhook target responded HTTP ${res.status}.`);
        }

        return {
          dispatched: true,
          targetUrl: ssrf.normalizedUrl,
          httpStatus: res.status,
          eventType: args.eventType,
        };
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

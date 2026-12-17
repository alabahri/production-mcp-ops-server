import { z } from "zod";

const envSchema = z.object({
  MCP_TRANSPORT: z.enum(["stdio", "http", "both"]).default("stdio"),
  HTTP_PORT: z.coerce.number().int().min(1).max(65535).default(3100),
  DB_PATH: z.string().min(1).default("./data/mcp-ops.db"),
  APPROVAL_TTL_SECONDS: z.coerce.number().int().min(10).max(86400).default(900),
  RATE_LIMIT_MAX_REQUESTS: z.coerce.number().int().min(1).max(100000).default(60),
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1000).max(3600000).default(60000),
  AUDIT_HMAC_SECRET: z
    .string()
    .min(16)
    .default("dev-only-audit-hmac-secret-change-in-production"),
  ALLOWED_WEBHOOK_HOSTS: z.string().default(""),
  LOG_LEVEL: z.enum(["debug", "info", "warn", "error"]).default("info"),
});

export type AppConfig = z.infer<typeof envSchema> & {
  allowedWebhookHostsList: string[];
};

export function loadConfig(rawEnv: Record<string, string | undefined> = process.env): AppConfig {
  const parsed = envSchema.parse(rawEnv);
  const allowedWebhookHostsList = parsed.ALLOWED_WEBHOOK_HOSTS.split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  return {
    ...parsed,
    allowedWebhookHostsList,
  };
}

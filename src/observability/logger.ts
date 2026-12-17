export type LogLevel = "debug" | "info" | "warn" | "error";

const LEVEL_RANK: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

export class StderrLogger {
  constructor(private readonly minLevel: LogLevel = "info") {}

  private write(level: LogLevel, message: string, meta?: Record<string, unknown>): void {
    if (LEVEL_RANK[level] < LEVEL_RANK[this.minLevel]) return;
    // Stdio MCP transport reserves stdout exclusively for JSON-RPC frames.
    const record = {
      ts: new Date().toISOString(),
      level,
      msg: message,
      ...(meta ? { meta } : {}),
    };
    process.stderr.write(JSON.stringify(record) + "\n");
  }

  debug(msg: string, meta?: Record<string, unknown>): void {
    this.write("debug", msg, meta);
  }
  info(msg: string, meta?: Record<string, unknown>): void {
    this.write("info", msg, meta);
  }
  warn(msg: string, meta?: Record<string, unknown>): void {
    this.write("warn", msg, meta);
  }
  error(msg: string, meta?: Record<string, unknown>): void {
    this.write("error", msg, meta);
  }
}

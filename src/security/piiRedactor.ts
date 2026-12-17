const EMAIL_RE = /\b([a-zA-Z0-9._%+-])([a-zA-Z0-9._%+-]*)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/g;
const SECRET_RE = /\b(sk-[a-zA-Z0-9_-]{8,}|gsk_[a-zA-Z0-9_-]{8,}|ghp_[a-zA-Z0-9]{8,}|Bearer\s+[a-zA-Z0-9._-]{10,})\b/gi;
const PHONE_RE = /(?:(?:\+\d{1,3}[-.\s]?)(?:\(?\d{2,4}\)?[-.\s]?){1,3}\d{3,4}|\(\d{2,4}\)[-.\s]?\d{3,4}[-.\s]?\d{3,4})\b/g;

export function redactString(input: string): string {
  return input
    .replace(SECRET_RE, "[REDACTED_TOKEN]")
    .replace(EMAIL_RE, (_m, first: string, _rest: string, domain: string) => `${first}***@${domain}`)
    .replace(PHONE_RE, (match) => {
      const digits = match.replace(/\D/g, "");
      if (digits.length < 7) return match;
      return `[REDACTED_PHONE:${digits.slice(-2)}]`;
    });
}

export function redactPiiDeep<T>(value: T): T {
  if (typeof value === "string") {
    return redactString(value) as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactPiiDeep(item)) as T;
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (/^(email|contact_email|phone|contact_phone|password|secret|token)$/i.test(k) && typeof v === "string") {
        out[k] = redactString(v);
      } else {
        out[k] = redactPiiDeep(v);
      }
    }
    return out as T;
  }
  return value;
}

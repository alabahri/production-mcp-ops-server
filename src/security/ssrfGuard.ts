import net from "node:net";

export interface SsrfValidationResult {
  valid: boolean;
  normalizedUrl?: string;
  reason?: string;
}

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata",
  "instance-data",
]);

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts as [number, number, number, number];
  if (a === 0) return true; // 0.0.0.0/8 "this network"
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

function isPrivateOrReservedIpv6(ip: string): boolean {
  const lower = ip.toLowerCase().replace(/^\[|\]$/g, "");
  if (lower === "::" || lower === "::1") return true;
  if (lower.startsWith("fe80:") || lower.startsWith("fe9") || lower.startsWith("fea") || lower.startsWith("feb")) {
    return true; // Link-local fe80::/10
  }
  if (lower.startsWith("fc") || lower.startsWith("fd")) return true; // ULA fc00::/7
  if (lower.startsWith("::ffff:")) {
    const tail = lower.slice("::ffff:".length);
    if (net.isIPv4(tail)) return isPrivateOrReservedIpv4(tail);
    // WHATWG URL normalizes ::ffff:127.0.0.1 to ::ffff:7f00:1
    const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(tail);
    if (hexMatch) {
      const hi = parseInt(hexMatch[1]!, 16);
      const lo = parseInt(hexMatch[2]!, 16);
      const decodedV4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      return isPrivateOrReservedIpv4(decodedV4);
    }
    return true;
  }
  if (lower.startsWith("64:ff9b::")) return true; // NAT64 well-known prefix
  return false;
}

export function validateOutboundWebhookUrl(
  rawUrl: string,
  allowedHosts: string[] = []
): SsrfValidationResult {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, reason: "Invalid URL syntax." };
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { valid: false, reason: `Disallowed URL protocol '${parsed.protocol}'. Only HTTP(S) is allowed.` };
  }

  if (parsed.username || parsed.password) {
    return { valid: false, reason: "Embedded credentials in URL are forbidden." };
  }

  const host = parsed.hostname.toLowerCase();
  if (!host) {
    return { valid: false, reason: "Missing hostname." };
  }

  if (
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    return { valid: false, reason: `Blocked internal hostname '${host}'.` };
  }

  const strippedHost = host.replace(/^\[|\]$/g, "");
  const ipKind = net.isIP(strippedHost);
  if (ipKind === 4 && isPrivateOrReservedIpv4(strippedHost)) {
    return { valid: false, reason: `Blocked private/reserved IPv4 address '${strippedHost}'.` };
  }
  if (ipKind === 6 && isPrivateOrReservedIpv6(strippedHost)) {
    return { valid: false, reason: `Blocked private/reserved IPv6 address '${strippedHost}'.` };
  }

  if (allowedHosts.length > 0) {
    const normalizedAllow = allowedHosts.map((h) => h.toLowerCase());
    if (!normalizedAllow.includes(host)) {
      return {
        valid: false,
        reason: `Host '${host}' is not in ALLOWED_WEBHOOK_HOSTS allowlist.`,
      };
    }
  }

  return { valid: true, normalizedUrl: parsed.toString() };
}

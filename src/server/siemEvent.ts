/**
 * Normalized SIEM event. Callers pass a peppered network hash, never a raw address.
 * normalizeSiemEvent drops anything that still looks like an IP or a secret.
 */

export const SIEM_CATEGORIES = [
  "http", "auth", "admin", "probe", "rate_limit", "billing", "recon", "error", "csp",
] as const;
export const SIEM_SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export const SIEM_SOURCES = ["worker", "auth", "admin", "billing", "recon", "do", "kv"] as const;

export type SiemCategory = (typeof SIEM_CATEGORIES)[number];
export type SiemSeverity = (typeof SIEM_SEVERITIES)[number];
export type SiemSource = (typeof SIEM_SOURCES)[number];

export type SiemEvent = {
  id: string;
  ts: number;
  source: SiemSource;
  category: SiemCategory;
  severity: SiemSeverity;
  action: string;
  outcome: string;
  status: number;
  method: string;
  path: string;
  latencyMs: number;
  network: string;
  account: string;
  country: string;
  asn: string;
  colo: string;
  ua: string;
  ray: string;
  detail: Record<string, string>;
};

export type SiemInput = Partial<SiemEvent> & {
  category: string;
  action: string;
};

const IPV4 = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const SECRET_VALUE = /(sk_live_|sk_test_|whsec_|rk_live_|BEGIN |AKIA|xox[baprs]-|eyJ[A-Za-z0-9_-]{20,})/;

export function looksLikeIp(value: string): boolean {
  if (value.length > 64) return false;
  if (IPV4.test(value)) return true;
  const colons = value.split(":").length - 1;
  return colons >= 2 && /^[0-9a-f:]+$/i.test(value);
}

export function siemPath(input: string): string {
  let path = input.split("?")[0]?.split("#")[0] ?? "/";
  try {
    path = decodeURIComponent(path);
  } catch {
    // Keep the raw path slice.
  }
  path = path.replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 180);
  if (!path.startsWith("/")) path = "/" + path;
  return path;
}

export function uaFamily(userAgent: string): string {
  const ua = userAgent.slice(0, 240);
  if (/bot|spider|crawler|headless/i.test(ua)) return "bot";
  if (/edg\//i.test(ua)) return "edge";
  if (/chrome|chromium|crios/i.test(ua)) return "chrome";
  if (/firefox|fxios/i.test(ua)) return "firefox";
  if (/safari/i.test(ua)) return "safari";
  if (/curl\//i.test(ua)) return "curl";
  if (/python-requests|go-http|wget|libwww/i.test(ua)) return "script";
  return ua ? "other" : "";
}

function token(value: unknown, max: number, pattern: RegExp): string {
  const text = typeof value === "string" || typeof value === "number" ? String(value).trim() : "";
  if (!text || text.length > max || !pattern.test(text)) return "";
  if (looksLikeIp(text) || SECRET_VALUE.test(text)) return "";
  return text;
}

function cleanDetail(input: unknown): Record<string, string> {
  if (!input || typeof input !== "object") return {};
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(input)) {
    if (Object.keys(out).length >= 8) break;
    if (!/^[a-z][a-z0-9_]{0,23}$/.test(key)) continue;
    const text = typeof value === "string" || typeof value === "number" || typeof value === "boolean"
      ? String(value).replace(/[\u0000-\u001f]/g, "").slice(0, 80)
      : "";
    if (!text || looksLikeIp(text) || SECRET_VALUE.test(text)) continue;
    out[key] = text;
  }
  return out;
}

function pick<T extends string>(value: unknown, allowed: readonly T[], fallback: T): T {
  return typeof value === "string" && (allowed as readonly string[]).includes(value) ? value as T : fallback;
}

export function normalizeSiemEvent(input: SiemInput, now = Date.now()): SiemEvent {
  const category = pick(input.category, SIEM_CATEGORIES, "http");
  const network = token(input.network, 64, /^[a-f0-9]{64}$/);
  const account = token(input.account, 64, /^[a-f0-9]{64}$/);
  const status = Number.isInteger(input.status) && (input.status as number) >= 0 && (input.status as number) <= 599
    ? input.status as number
    : 0;
  const latency = Number.isFinite(input.latencyMs) ? Math.max(0, Math.min(120_000, Math.floor(input.latencyMs as number))) : 0;
  const ts = Number.isFinite(input.ts) ? Math.floor(input.ts as number) : now;
  return {
    id: token(input.id, 80, /^[A-Za-z0-9-]{8,80}$/) || crypto.randomUUID(),
    ts,
    source: pick(input.source, SIEM_SOURCES, "worker"),
    category,
    severity: pick(input.severity, SIEM_SEVERITIES, status >= 500 ? "high" : status >= 400 ? "low" : "info"),
    action: token(input.action, 64, /^[a-z0-9_.:-]{1,64}$/i) || "request",
    outcome: token(input.outcome, 32, /^[a-z0-9_-]{1,32}$/i) || (status >= 400 ? "fail" : "ok"),
    status,
    method: token(input.method, 8, /^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$/) || "",
    path: siemPath(typeof input.path === "string" ? input.path : "/"),
    latencyMs: latency,
    network,
    account,
    country: token(input.country, 2, /^[A-Z]{2}$/),
    asn: token(input.asn, 12, /^[0-9]{1,10}$/),
    colo: token(input.colo, 4, /^[A-Z]{3}$/),
    ua: token(input.ua, 16, /^[a-z]{1,16}$/),
    ray: token(input.ray, 40, /^[0-9a-f]{8,32}-[A-Z]{3}$/i),
    detail: cleanDetail(input.detail),
  };
}

export function httpSeverity(status: number, category: SiemCategory): SiemSeverity {
  if (category === "probe") return "medium";
  if (category === "rate_limit") return "medium";
  if (status >= 500) return "high";
  if (status >= 400) return "low";
  return "info";
}

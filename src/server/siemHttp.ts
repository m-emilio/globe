import { classifyProbe } from "./blueTeamModel";
import { emitSiem, takeLimiterMark } from "./siemEmit";
import { httpSeverity, siemPath, uaFamily, type SiemCategory, type SiemInput } from "./siemEvent";
import { networkHash, readLogPepper } from "./pqcLogHash";

function cfText(request: Request, key: "country" | "colo" | "asn"): string {
  const cf = request.cf as Record<string, unknown> | undefined;
  const value = cf?.[key];
  return typeof value === "string" || typeof value === "number" ? String(value) : "";
}

export function requestNetwork(request: Request, env: object): string {
  const ip = request.headers.get("cf-connecting-ip")?.trim()
    || (typeof request.cf?.clientIp === "string" ? request.cf.clientIp.trim() : "");
  if (!ip || ip === "unknown" || ip.length > 64) return "";
  return networkHash(ip, readLogPepper(env as { LOG_HASH_PEPPER?: string }));
}

const SIEM_POLL_PATHS = new Set([
  "/api/admin/blue-team",
  "/api/admin/blue-team/overview",
  "/api/admin/blue-team/search",
  "/api/admin/blue-team/histogram",
  "/api/admin/blue-team/tail",
  "/api/admin/blue-team/event",
  "/api/admin/blue-team/alerts",
  "/api/admin/blue-team/cases",
  "/api/admin/blue-team/rules",
]);

/** Successful SIEM console reads must not become the next live-tail events. */
export function skipSiemAccessLog(request: Request, status: number): boolean {
  if (request.headers.get("x-globe-siem-skip") === "1") return true;
  if (status >= 400) return false;
  if (request.method !== "GET" && request.method !== "HEAD") return false;
  const path = siemPath(new URL(request.url).pathname);
  return SIEM_POLL_PATHS.has(path);
}

export function emitAccess(request: Request, env: object, response: Response, started: number): void {
  if (skipSiemAccessLog(request, response.status)) return;
  const url = new URL(request.url);
  const path = siemPath(url.pathname);
  const probe = classifyProbe(path);
  const status = response.status;
  const network = requestNetwork(request, env);
  const limiter = status === 429 || status === 503 ? takeLimiterMark(network) : "";
  let category: SiemCategory = "http";
  if (probe) category = "probe";
  else if (limiter || status === 429) category = "rate_limit";
  else if (status >= 500) category = "error";
  const input: SiemInput = {
    source: "worker",
    category,
    severity: httpSeverity(status, category),
    action: (request.method || "GET").toLowerCase(),
    outcome: status >= 500 ? "error" : status >= 400 ? "fail" : "ok",
    status,
    method: request.method,
    path,
    latencyMs: Date.now() - started,
    network,
    country: cfText(request, "country"),
    asn: cfText(request, "asn"),
    colo: cfText(request, "colo"),
    ua: uaFamily(request.headers.get("user-agent") ?? ""),
    ray: request.headers.get("cf-ray") ?? "",
    detail: {
      ...(probe ? { probe } : {}),
      ...(limiter ? { limiter: limiter.toLowerCase() } : {}),
    },
  };
  emitSiem(env, input);
}

export function emitCspReport(env: object, request: Request, body: string): void {
  let parsed: Record<string, unknown> = {};
  try {
    const json = JSON.parse(body) as unknown;
    const record = json && typeof json === "object" ? json as Record<string, unknown> : {};
    const nested = record["csp-report"];
    parsed = nested && typeof nested === "object" ? nested as Record<string, unknown> : record;
  } catch {
    return;
  }
  const blocked = typeof parsed["blocked-uri"] === "string" ? parsed["blocked-uri"] : "";
  const directive = typeof parsed["violated-directive"] === "string" ? parsed["violated-directive"] : "";
  let blockedPath = "";
  try {
    blockedPath = blocked.startsWith("/") ? siemPath(blocked) : new URL(blocked).pathname;
  } catch {
    blockedPath = "";
  }
  emitSiem(env, {
    source: "worker",
    category: "csp",
    severity: "low",
    action: "csp_report",
    outcome: "fail",
    status: 0,
    path: siemPath(new URL(request.url).pathname),
    network: requestNetwork(request, env),
    country: cfText(request, "country"),
    colo: cfText(request, "colo"),
    detail: {
      directive: directive.slice(0, 80),
      blocked: blockedPath,
    },
  });
}

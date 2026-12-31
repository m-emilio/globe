/**
 * Pure Blue Team rules. No I/O, no secret values, no raw network addresses.
 * Stored network ids are peppered SHAKE256 digests from pqcLogHash.networkHash.
 */
import type { ToolFinding } from "./purpleTeamTools";

export const BLUE_TEAM_PATH = "/admin/blue-team";
export const BLUE_TEAM_API = "/api/admin/blue-team";
export const WORKER_COMPATIBILITY_DATE = "2025-04-01";
export const DEFENSE_RETENTION_MS = 7 * 86_400_000;
export const DEFENSE_MAX_ROWS = 400;
export const DEFENSE_WINDOW_MS = 15 * 60_000;
export const HOLD_MINUTES = [15, 30, 60] as const;
export type HoldMinutes = (typeof HOLD_MINUTES)[number];

export const EXPECTED_BINDINGS = [
  "BILLING_KV",
  "ASSETS",
  "Globe",
  "MARKET_ORDERS",
  "PURPLE_TEAM_HOSTS",
  "PURPLE_TEAM_DIRECTORY",
] as const;

/** Present once the Workers Rate Limiting bindings from the sensitive-limit change are deployed. */
export const LIMITER_BINDINGS = ["AUTH_LIMITER", "ADMIN_LIMITER", "ELEVATE_LIMITER"] as const;

export const SECRET_NAMES = [
  "LOG_HASH_PEPPER",
  "ADMIN_FINGERPRINT_SECRET",
  "ADMIN_FINGERPRINTS",
  "ADMIN_FINGERPRINTS_EXTRA",
  "ADMIN_ACTION_SECRET",
  "STRIPE_SECRET_KEY",
  "STRIPE_WEBHOOK_SECRET",
  "STRIPE_REPORTS_PRICE_ID",
  "STRIPE_PUBLISHABLE_KEY",
  "SAM_API_KEY",
  "HIBP_API_KEY",
  "GITHUB_SEARCH_TOKEN",
  "COMTRADE_SUBSCRIPTION_KEY",
  "TRANSIT_PUBLICAPI_V4",
] as const;

export const PRIVILEGED_ACTIONS = [
  "elevate_ok",
  "elevate_failed",
  "delete_user",
  "admin_add",
  "admin_remove",
  "purple_team_drill",
  "recon_run",
] as const;

export const PROBE_LABEL = {
  env: "/.env",
  git: "/.git",
  sourcemap: "*.map",
  wordpress: "/wp-admin",
  phpmyadmin: "/phpmyadmin",
  actuator: "/actuator",
  "server-status": "/server-status",
} as const;

export type ProbeClass = keyof typeof PROBE_LABEL;
export type DefenseKind = "rate_limit" | "probe" | "limiter";
export type SecretState = "unset" | "set" | "malformed";

const DEFENSE_PATHS = new Set<string>([
  ...Object.values(PROBE_LABEL),
  "api-probe",
  "auth",
  "admin",
  "elevate",
  ...LIMITER_BINDINGS,
]);

export type DefenseSignal = {
  at: number;
  kind: string;
  status: number;
  path: string;
  network: string;
};

export type DefenseEvent = {
  at: number;
  kind: string;
  path: string;
  network: string;
  status: number;
};

export type DefenseGroup = {
  network: string;
  kind: string;
  path: string;
  count: number;
  lastAt: number;
  status: number;
};

const IPV4 = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

function isIp(value: string): boolean {
  if (value.length > 64) return false;
  if (IPV4.test(value)) return true;
  const colons = value.split(":").length - 1;
  return colons >= 2 && value.length >= 2 && /^[0-9a-f:]+$/i.test(value);
}

export function classifyProbe(pathname: string): ProbeClass | null {
  let path = pathname;
  try {
    path = decodeURIComponent(pathname);
  } catch {
    path = pathname;
  }
  path = path.toLowerCase().slice(0, 512);
  if (path === "/.env" || path.startsWith("/.env") || path.includes("/.env")) return "env";
  if (path === "/.git" || path.startsWith("/.git/") || path.includes("/.git")) return "git";
  if (path.endsWith(".map")) return "sourcemap";
  if (path.startsWith("/wp-admin") || path.startsWith("/wp-login") || path === "/xmlrpc.php" || path.startsWith("/wordpress")) {
    return "wordpress";
  }
  if (path === "/phpmyadmin" || path.startsWith("/phpmyadmin/") || path === "/pma" || path.startsWith("/pma/")) {
    return "phpmyadmin";
  }
  if (path === "/actuator" || path.startsWith("/actuator/")) return "actuator";
  if (path === "/server-status" || path.startsWith("/server-status/")) return "server-status";
  return null;
}

export function probeLabel(probe: ProbeClass | "api-probe"): string {
  return probe === "api-probe" ? "api-probe" : PROBE_LABEL[probe];
}

/**
 * Sensitive KV limiter keys are `auth:<action>:<ip>` or `admin:<ip>`.
 * The address is returned only so the caller can hash it and drop it.
 * Preview and feed keys are ignored.
 */
export function parseSensitiveLimitKey(key: string): { channel: "auth" | "admin" | "elevate"; ip: string } | null {
  if (key.startsWith("preview:") || key.startsWith("feed:") || key.startsWith("purple:canary:")) return null;
  if (key.startsWith("auth:")) {
    const rest = key.slice("auth:".length);
    const split = rest.indexOf(":");
    if (split <= 0) return null;
    const action = rest.slice(0, split);
    if (!["register", "challenge", "login", "adopt", "logout"].includes(action)) return null;
    const ip = rest.slice(split + 1);
    if (ip !== "unknown" && !isIp(ip)) return null;
    return { channel: "auth", ip: ip === "unknown" ? "" : ip };
  }
  if (key.startsWith("admin:elevate:") || key.startsWith("elev:")) return { channel: "elevate", ip: "" };
  if (key.startsWith("admin:") || key.startsWith("purple:")) {
    const rest = key.startsWith("admin:") ? key.slice("admin:".length) : "";
    if (rest && (rest === "unknown" || isIp(rest))) {
      return { channel: "admin", ip: rest === "unknown" ? "" : rest };
    }
    return { channel: "admin", ip: "" };
  }
  return null;
}

export function sanitizeDefenseSignal(input: DefenseSignal): DefenseSignal | null {
  if (input.kind !== "rate_limit" && input.kind !== "probe" && input.kind !== "limiter") return null;
  if (!DEFENSE_PATHS.has(input.path)) return null;
  if (!Number.isFinite(input.at)) return null;
  const status = [200, 401, 403, 404, 429, 503].includes(input.status) ? input.status : 0;
  const network = /^[a-f0-9]{64}$/.test(input.network) ? input.network : "";
  return { at: Math.floor(input.at), kind: input.kind, status, path: input.path, network };
}

export function shortHash(hash: string): string {
  return /^[a-f0-9]{64}$/.test(hash) ? hash.slice(0, 12) : "unavailable";
}

export function holdMinutes(value: unknown): HoldMinutes | null {
  return value === 15 || value === 30 || value === 60 ? value : null;
}

export function networkHashOk(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}

export function groupDefenseEvents(events: DefenseEvent[], now: number): DefenseGroup[] {
  const groups = new Map<string, DefenseGroup>();
  for (const event of events) {
    if (!Number.isFinite(event.at) || event.at > now + 60_000 || now - event.at > DEFENSE_RETENTION_MS) continue;
    const network = /^[a-f0-9]{64}$/.test(event.network) ? event.network : "";
    const bucket = Math.floor(event.at / DEFENSE_WINDOW_MS);
    const key = [network, event.kind, event.path, bucket].join("|");
    const existing = groups.get(key);
    if (!existing) {
      groups.set(key, {
        network, kind: event.kind, path: event.path, count: 1, lastAt: event.at, status: event.status,
      });
      continue;
    }
    existing.count += 1;
    if (event.at >= existing.lastAt) {
      existing.lastAt = event.at;
      existing.status = event.status;
    }
  }
  return [...groups.values()].sort((a, b) => b.lastAt - a.lastAt).slice(0, 40);
}

export function eventsFromLogins(attempts: { at: string; phase: string; result: string; networkHash: string }[]): DefenseEvent[] {
  const events: DefenseEvent[] = [];
  for (const row of attempts) {
    if (row.result !== "rejected") continue;
    const at = Date.parse(row.at);
    if (!Number.isFinite(at)) continue;
    events.push({
      at,
      kind: "auth_failure",
      path: row.phase === "register" || row.phase === "challenge" || row.phase === "login" ? row.phase : "login",
      network: row.networkHash,
      status: 401,
    });
  }
  return events;
}

export function eventsFromAudits(audits: { at: string; action: string; ok: boolean; networkHash: string }[]): DefenseEvent[] {
  const events: DefenseEvent[] = [];
  for (const row of audits) {
    if (row.action !== "elevate_ok" && row.action !== "elevate_failed") continue;
    const at = Date.parse(row.at);
    if (!Number.isFinite(at)) continue;
    events.push({
      at,
      kind: "elevate",
      path: row.action,
      network: row.networkHash,
      status: row.ok ? 200 : 403,
    });
  }
  return events;
}

export function isPrivilegedAudit(action: string): boolean {
  return (PRIVILEGED_ACTIONS as readonly string[]).includes(action);
}

export function secretState(name: string, value: unknown): SecretState {
  if (typeof value !== "string" || value.trim() === "") return "unset";
  if (name === "LOG_HASH_PEPPER" && !/^[a-f0-9]{64}$/.test(value.trim())) return "malformed";
  return "set";
}

export function bindingPresent(value: unknown): boolean {
  return value != null && value !== false;
}

export type BindingRow = { name: string; present: boolean; expected: boolean };
export type SecretRow = { name: string; state: SecretState };

export function bindingReport(env: object): BindingRow[] {
  const record = env as Record<string, unknown>;
  return [
    ...EXPECTED_BINDINGS.map((name) => ({ name, present: bindingPresent(record[name]), expected: true })),
    ...LIMITER_BINDINGS.map((name) => ({ name, present: bindingPresent(record[name]), expected: false })),
  ];
}

export function secretReport(env: object): SecretRow[] {
  const record = env as Record<string, unknown>;
  return SECRET_NAMES.map((name) => ({ name, state: secretState(name, record[name]) }));
}

export function cleanHost(host: string): string {
  const name = host.toLowerCase().replace(/:\d+$/, "").slice(0, 253);
  return /^[a-z0-9.-]+$/.test(name) ? name : "unknown";
}

export function hostExposure(host: string): ToolFinding {
  const name = cleanHost(host);
  if (name.endsWith(".workers.dev")) {
    return {
      check: "Hostname exposure",
      status: "review",
      evidence: "This request was served on " + name + ", a workers.dev hostname.",
      remediation: "A workers.dev route stays public while it is enabled. Serve operators on the custom hostname when that route is enough.",
    };
  }
  if (name.endsWith(".cloudflare.dev") || name.endsWith(".pages.dev") || name.includes(".preview.")) {
    return {
      check: "Hostname exposure",
      status: "review",
      evidence: "This request was served on a preview hostname (" + name + ").",
    };
  }
  return {
    check: "Hostname exposure",
    status: "pass",
    evidence: "This request was served on " + name + ". That hostname is not workers.dev or a preview host. This check does not see other routes.",
  };
}

export function compatibilityPosture(now: number): ToolFinding {
  const start = Date.parse(WORKER_COMPATIBILITY_DATE + "T00:00:00Z");
  if (!Number.isFinite(start)) {
    return { check: "Compatibility date", status: "unknown", evidence: "compatibility_date could not be read." };
  }
  const days = Math.floor((now - start) / 86_400_000);
  const old = days > 365;
  return {
    check: "Compatibility date",
    status: old ? "review" : "pass",
    evidence: "wrangler.json compatibility_date is " + WORKER_COMPATIBILITY_DATE + " (" + days + " days before this check).",
    remediation: old ? "Review the Workers compatibility changelog and move compatibility_date forward when the runtime changes are acceptable." : undefined,
  };
}

export function inventoryFindings(bindings: BindingRow[], secrets: SecretRow[]): ToolFinding[] {
  const missing = bindings.filter((row) => row.expected && !row.present).map((row) => row.name);
  const limiters = bindings.filter((row) => !row.expected);
  const pepper = secrets.find((row) => row.name === "LOG_HASH_PEPPER")?.state ?? "unset";
  return [
    {
      check: "Worker bindings",
      status: missing.length ? "review" : "pass",
      evidence: missing.length
        ? "Missing " + missing.join(", ") + "."
        : "Present: " + EXPECTED_BINDINGS.join(", ") + ".",
    },
    {
      check: "Rate limit bindings",
      status: limiters.every((row) => row.present) ? "pass" : "unknown",
      evidence: limiters.map((row) => row.name + " " + (row.present ? "bound" : "not bound")).join(" · ")
        + ". A missing binding means that limiter is not deployed yet. Denials are recorded when the binding calls noteLimiterDenial.",
    },
    {
      check: "Secret inventory",
      status: pepper === "set" ? "pass" : "review",
      evidence: secrets.map((row) => row.name + " " + row.state).join(" · ") + ". Values are not included.",
      remediation: pepper === "set" ? undefined : "Set LOG_HASH_PEPPER to 64 hex characters so network hashes can be grouped. Other names are listed only as set or unset.",
    },
  ];
}

export type LiveHeaderFlags = {
  csp: boolean;
  hsts: boolean;
  xfo: boolean;
  nosniff: boolean;
  disclosure: string[];
};

export function liveHeaderFlags(headers: Headers): LiveHeaderFlags {
  const hsts = headers.get("strict-transport-security") ?? "";
  const maxAge = Number(hsts.match(/\bmax-age\s*=\s*(\d+)/i)?.[1]);
  const disclosure = ["server", "x-powered-by", "x-aspnet-version"].filter((name) => headers.get(name));
  return {
    csp: Boolean(headers.get("content-security-policy")?.trim()),
    hsts: Number.isFinite(maxAge) && maxAge > 0,
    xfo: /^(deny|sameorigin)$/i.test(headers.get("x-frame-options")?.trim() ?? ""),
    nosniff: headers.get("x-content-type-options")?.trim().toLowerCase() === "nosniff",
    disclosure,
  };
}

export function versionHeaderFinding(live: LiveHeaderFlags | null): ToolFinding {
  if (!live) {
    return { check: "Version headers", status: "unknown", evidence: "HEAD / did not return, so version headers were not checked." };
  }
  return {
    check: "Version headers",
    status: live.disclosure.length ? "review" : "pass",
    evidence: live.disclosure.length
      ? "Present on HEAD /: " + live.disclosure.join(", ") + ". Values are not shown."
      : "Server, X-Powered-By, and X-AspNet-Version were absent on HEAD /.",
  };
}

/** How this Worker's own headers relate to a saved Red Team header finding. Not a claim about the scanned site. */
export function ownWorkerHeaderNote(findingId: string, live: LiveHeaderFlags | null): string | null {
  if (!live) return null;
  if (findingId === "headers-disclosure") {
    return live.disclosure.length
      ? "This Worker's own HEAD / sent " + live.disclosure.join(", ") + " (names only)."
      : "This Worker's own HEAD / did not send Server, X-Powered-By, or X-AspNet-Version.";
  }
  if (findingId !== "headers-missing" && findingId !== "headers-downgrade") return null;
  const missing = [
    !live.hsts ? "HSTS" : "",
    !live.csp ? "Content-Security-Policy" : "",
    !live.xfo ? "X-Frame-Options" : "",
    !live.nosniff ? "X-Content-Type-Options" : "",
  ].filter(Boolean);
  if (findingId === "headers-downgrade") {
    return live.hsts
      ? "This Worker's own response sends HSTS. That does not change the scanned site."
      : "This Worker's own response has no HSTS max-age.";
  }
  return missing.length
    ? "This Worker's own response is missing " + missing.join(", ") + "."
    : "This Worker's own response includes HSTS, Content-Security-Policy, X-Frame-Options, and nosniff.";
}

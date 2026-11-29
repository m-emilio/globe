import { parseReconAddress } from "../reconAddress";
import { readReconDns, type ReconResults } from "./purpleTeamRecon";
import { fetchBounded, LookupBudget } from "./redTeamRecon";

// Red Team Recon v3 offensive OSINT. Everything here is passive third-party lookups, or a single
// opt-in HTTPS request behind a checkbox. Nothing scans ports, brute-forces, or exploits. The direct
// requests (cloud buckets, portals, the site's own JS) only run when the matching box is ticked.
// For authorized assessments only.

export type OffenseEnv = {
  // Worker secrets, never hardcoded. Each feature degrades gracefully when its secret is absent.
  HIBP_API_KEY?: string;
  GITHUB_SEARCH_TOKEN?: string;
};

export type SourceState = "ok" | "unavailable" | "not-configured" | "empty";

export type BreachItem = { name: string; title: string; date: string | null; count: number | null; classes: string[]; sensitive: boolean; stealer: boolean };
export type BreachData = { state: SourceState; domain: BreachItem[]; worstClasses: string[]; keyed: boolean };

export type GithubHit = { repo: string; path: string; url: string; terms: string[] };
export type GithubData = { state: SourceState; totalCount: number; hits: GithubHit[]; keyed: boolean };

export type Lookalike = { domain: string; registered: boolean; hasMx: boolean; kind: string };
export type LookalikeData = { state: SourceState; checked: number; registered: Lookalike[]; mxReady: Lookalike[] };

export type BucketResult = { url: string; provider: "S3" | "GCS" | "Azure"; name: string; status: "public" | "exists-private" | "none" | "unavailable" };
export type BucketData = { state: SourceState; checked: number; results: BucketResult[] };

export type PortalResult = { host: string; httpStatus: number | null; product: string | null; riskyProduct: boolean; title: string | null; status: "ok" | "unreachable" };
export type PortalData = { state: SourceState; checked: number; results: PortalResult[] };

export type JsSecret = { kind: string; sample: string; source: string };
export type JsEndpoint = { kind: "internal-url" | "api-route"; value: string; source: string };
export type JsSecretsData = { state: SourceState; scripts: number; secrets: JsSecret[]; endpoints: JsEndpoint[] };

export type WaybackUrl = { url: string; timestamp: string; kind: string };
export type WaybackData = { state: SourceState; total: number; interesting: WaybackUrl[] };

export type EmailPatternData = { state: SourceState; format: string | null; confidence: "observed" | "guess"; samples: string[]; candidates: string[]; keyed: boolean };

export type OffenseData = {
  version: 3;
  breach?: BreachData;
  github?: GithubData;
  lookalikes?: LookalikeData;
  buckets?: BucketData;
  portals?: PortalData;
  jsSecrets?: JsSecretsData;
  wayback?: WaybackData;
  emailPattern?: EmailPatternData;
  configured: { hibp: boolean; github: boolean };
  requestedTargetProbes: boolean;
};

const nowIso = () => new Date().toISOString();

function baseLabel(domain: string): string {
  return domain.split(".")[0] ?? domain;
}

// ---------- 1. Leaked credential exposure: Have I Been Pwned ----------
// The public /breaches?domain= endpoint needs no key and lists breaches OF that site.
// A key (HIBP_API_KEY) additionally enables per-address lookups, which this tool does not perform
// without an explicit address, so the key only upgrades the notice, not the behaviour here.

export async function lookupBreaches(domain: string, env: OffenseEnv): Promise<BreachData> {
  const keyed = Boolean(env.HIBP_API_KEY);
  try {
    const response = await fetchBounded(`https://haveibeenpwned.com/api/v3/breaches?domain=${encodeURIComponent(domain)}`, 1_000_000, 5000,
      { headers: { accept: "application/json", "user-agent": "Globe-RedTeamRecon/3" } });
    if (response.text === null) return { state: "unavailable", domain: [], worstClasses: [], keyed };
    const body = JSON.parse(response.text);
    if (!Array.isArray(body)) return { state: "unavailable", domain: [], worstClasses: [], keyed };
    const items: BreachItem[] = body.slice(0, 40).map((row: Record<string, unknown>) => ({
      name: String(row.Name ?? "").slice(0, 80),
      title: String(row.Title ?? row.Name ?? "").slice(0, 120),
      date: typeof row.BreachDate === "string" ? row.BreachDate : null,
      count: typeof row.PwnCount === "number" ? row.PwnCount : null,
      classes: Array.isArray(row.DataClasses) ? row.DataClasses.filter((c: unknown): c is string => typeof c === "string").slice(0, 12) : [],
      sensitive: row.IsSensitive === true,
      stealer: row.IsStealerLog === true,
    }));
    const worstClasses = [...new Set(items.flatMap(item => item.classes))]
      .filter(cls => /password|credential|token|security question|auth/i.test(cls)).slice(0, 8);
    return { state: items.length ? "ok" : "empty", domain: items, worstClasses, keyed };
  } catch {
    return { state: "unavailable", domain: [], worstClasses: [], keyed };
  }
}

// ---------- 2. Secrets on public GitHub ----------
// GitHub code search needs an authenticated token for any useful result; unauthenticated calls are
// rate-limited to 403 almost immediately. Without GITHUB_SEARCH_TOKEN this degrades to "not configured".

const SECRET_TERMS = ["api_key", "apikey", "password", "secret", "token", "aws_access_key_id", "private_key"];

export async function lookupGithubLeaks(domain: string, env: OffenseEnv): Promise<GithubData> {
  const keyed = Boolean(env.GITHUB_SEARCH_TOKEN);
  const query = `"${domain}" (${SECRET_TERMS.slice(0, 4).join(" OR ")})`;
  const headers: Record<string, string> = { accept: "application/vnd.github.text-match+json", "user-agent": "Globe-RedTeamRecon/3" };
  if (keyed) headers.authorization = `Bearer ${env.GITHUB_SEARCH_TOKEN}`;
  try {
    const response = await fetchBounded(`https://api.github.com/search/code?q=${encodeURIComponent(query)}&per_page=10`, 1_000_000, 6000, { headers });
    if (response.status === 401 || response.status === 403) return { state: keyed ? "unavailable" : "not-configured", totalCount: 0, hits: [], keyed };
    if (response.text === null) return { state: "unavailable", totalCount: 0, hits: [], keyed };
    const body = JSON.parse(response.text) as { total_count?: number; items?: Record<string, unknown>[] };
    const hits: GithubHit[] = (body.items ?? []).slice(0, 10).map(item => {
      const fragments = Array.isArray(item.text_matches)
        ? (item.text_matches as { fragment?: string }[]).map(match => match.fragment ?? "").join(" ") : "";
      return {
        repo: String((item.repository as { full_name?: string } | undefined)?.full_name ?? "").slice(0, 120),
        path: String(item.path ?? "").slice(0, 160),
        url: typeof item.html_url === "string" ? item.html_url.slice(0, 300) : "",
        terms: SECRET_TERMS.filter(term => new RegExp(term.replace(/_/g, "[_ ]?"), "i").test(fragments)),
      };
    });
    return { state: hits.length ? "ok" : "empty", totalCount: body.total_count ?? hits.length, hits, keyed };
  } catch {
    return { state: "unavailable", totalCount: 0, hits: [], keyed };
  }
}

// ---------- 3. Phishing lookalike domains ----------

const HOMOGLYPHS: Record<string, string[]> = {
  o: ["0"], l: ["1", "i"], i: ["1", "l"], e: ["3"], a: ["4"], s: ["5", "z"], g: ["9"], b: ["6"], t: ["7"], m: ["rn"], w: ["vv"], n: ["m"],
};
const KEYBOARD: Record<string, string> = { q: "w", w: "e", e: "r", r: "t", t: "y", a: "s", s: "d", d: "f", c: "v", n: "m", o: "i", i: "u" };
const SUSPICIOUS_TLDS = ["com", "net", "org", "co", "io", "info", "online", "site", "xyz", "app"];

export function generateLookalikes(domain: string): { domain: string; kind: string }[] {
  const dot = domain.indexOf(".");
  const label = domain.slice(0, dot);
  const tld = domain.slice(dot + 1);
  const out = new Map<string, string>();
  const add = (candidate: string, kind: string) => {
    if (candidate && candidate !== domain && /^[a-z0-9.-]{1,253}$/.test(candidate) && !out.has(candidate)) out.set(candidate, kind);
  };
  // Omission
  for (let i = 0; i < label.length; i++) add(label.slice(0, i) + label.slice(i + 1) + "." + tld, "missing letter");
  // Repetition
  for (let i = 0; i < label.length; i++) add(label.slice(0, i + 1) + label[i] + label.slice(i + 1) + "." + tld, "doubled letter");
  // Transposition
  for (let i = 0; i < label.length - 1; i++) add(label.slice(0, i) + label[i + 1] + label[i] + label.slice(i + 2) + "." + tld, "swapped letters");
  // Homoglyph
  for (let i = 0; i < label.length; i++) for (const glyph of HOMOGLYPHS[label[i]] ?? []) add(label.slice(0, i) + glyph + label.slice(i + 1) + "." + tld, "homoglyph");
  // Adjacent-key typo
  for (let i = 0; i < label.length; i++) { const k = KEYBOARD[label[i]]; if (k) add(label.slice(0, i) + k + label.slice(i + 1) + "." + tld, "typo"); }
  // Hyphenation and common phishing affixes
  add(label + "-login." + tld, "affix"); add(label + "-secure." + tld, "affix"); add("secure-" + label + "." + tld, "affix");
  add(label + "-support." + tld, "affix"); add("login-" + label + "." + tld, "affix");
  // TLD swap
  for (const other of SUSPICIOUS_TLDS) if (other !== tld) add(label + "." + other, "other TLD");
  return [...out.entries()].map(([d, kind]) => ({ domain: d, kind }));
}

export async function lookupLookalikes(domain: string, budget: LookupBudget, cap = 24): Promise<LookalikeData> {
  const candidates = generateLookalikes(domain).slice(0, cap).filter(() => budget.take());
  if (!candidates.length) return { state: "empty", checked: 0, registered: [], mxReady: [] };
  const registered: Lookalike[] = [];
  for (let i = 0; i < candidates.length; i += 8) {
    await Promise.all(candidates.slice(i, i + 8).map(async ({ domain: candidate, kind }) => {
      try {
        const a = await readReconDns(candidate, "A", { timeoutMs: 3000 });
        const hasA = a.status === 0 && a.answer.some(ans => ans?.type === 1 || ans?.type === 5);
        if (!hasA) {
          const ns = await readReconDns(candidate, "NS", { timeoutMs: 2500 }).catch(() => null);
          if (!ns || ns.status !== 0 || !ns.answer.some(ans => ans?.type === 2)) return;
        }
        let hasMx = false;
        if (budget.take()) {
          const mx = await readReconDns(candidate, "MX", { timeoutMs: 2500 }).catch(() => null);
          hasMx = Boolean(mx && mx.status === 0 && mx.answer.some(ans => ans?.type === 15));
        }
        registered.push({ domain: candidate, registered: true, hasMx, kind });
      } catch {
        // skip
      }
    }));
  }
  registered.sort((a, b) => Number(b.hasMx) - Number(a.hasMx) || a.domain.localeCompare(b.domain));
  return { state: registered.length ? "ok" : "empty", checked: candidates.length, registered: registered.slice(0, 30), mxReady: registered.filter(item => item.hasMx) };
}

// ---------- 4. Exposed cloud storage (opt-in) ----------

const BUCKET_SUFFIXES = ["", "-backup", "-backups", "-assets", "-static", "-media", "-data", "-dev", "-prod", "-staging", "-logs", "-files", "-public", "-private", "-uploads"];

export function bucketNames(domain: string): string[] {
  const base = baseLabel(domain).replace(/[^a-z0-9-]/g, "");
  const names = new Set<string>();
  for (const suffix of BUCKET_SUFFIXES) {
    const name = base + suffix;
    if (/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(name)) names.add(name);
  }
  return [...names];
}

async function probeBucket(provider: BucketResult["provider"], name: string): Promise<BucketResult> {
  const url = provider === "S3" ? `https://${name}.s3.amazonaws.com/?max-keys=1`
    : provider === "GCS" ? `https://storage.googleapis.com/${name}/`
    : `https://${name}.blob.core.windows.net/?comp=list&maxresults=1`;
  try {
    const response = await fetchBounded(url, 8192, 3500, { headers: { accept: "*/*" } });
    const status = response.status === 200 ? "public" : response.status === 403 ? "exists-private" : response.status === 404 || response.status === 0 ? "none" : "exists-private";
    return { url: url.split("?")[0], provider, name, status };
  } catch {
    return { url: url.split("?")[0], provider, name, status: "unavailable" };
  }
}

export async function lookupBuckets(domain: string, budget: LookupBudget, cap = 18): Promise<BucketData> {
  const names = bucketNames(domain);
  const jobs: [BucketResult["provider"], string][] = [];
  for (const name of names) for (const provider of ["S3", "GCS", "Azure"] as const) jobs.push([provider, name]);
  const allowed = jobs.slice(0, cap).filter(() => budget.take());
  if (!allowed.length) return { state: "empty", checked: 0, results: [] };
  const results: BucketResult[] = [];
  for (let i = 0; i < allowed.length; i += 6) {
    results.push(...await Promise.all(allowed.slice(i, i + 6).map(([provider, name]) => probeBucket(provider, name))));
  }
  const found = results.filter(result => result.status === "public" || result.status === "exists-private");
  return { state: found.length ? "ok" : "empty", checked: allowed.length, results: found.slice(0, 20) };
}

// ---------- 5. Login / VPN / admin portal inventory (opt-in) ----------

const PORTAL_HOST = /(^|[.-])(login|signin|sso|vpn|admin|portal|remote|owa|webmail|citrix|gateway|access|connect|auth|mail|secure|idp|adfs)(\d*)([.-]|$)/;
const PRODUCT_SIGNATURES: [RegExp, string, boolean][] = [
  [/fortinet|fortigate|\/remote\/login|forticlient/i, "Fortinet FortiGate VPN", true],
  [/citrix|netscaler|_ctxs|vpn\/index\.html/i, "Citrix / NetScaler", true],
  [/pulse ?secure|/i /* placeholder */, "", false],
  [/pulsesecure|\/dana-na\//i, "Pulse Connect Secure / Ivanti", true],
  [/global ?protect|gp-auth|PanGlobalProtect/i, "Palo Alto GlobalProtect", true],
  [/okta|okta-sign-in/i, "Okta", false],
  [/microsoftonline|adfs|wsignin1\.0|fs\/ls/i, "Microsoft ADFS / Entra", false],
  [/owa\/auth|outlook web app|x-owa-version/i, "Microsoft Exchange OWA", true],
  [/sonicwall|sslvpn/i, "SonicWall SSL-VPN", true],
  [/big-?ip|f5 networks|\/my\.policy/i, "F5 BIG-IP", true],
  [/cisco|webvpn|anyconnect/i, "Cisco ASA / AnyConnect", true],
  [/vmware|horizon|\/portal\/webclient/i, "VMware Horizon", true],
  [/wp-login|wordpress/i, "WordPress login", false],
  [/grafana/i, "Grafana", false],
  [/kibana/i, "Kibana", false],
  [/jenkins/i, "Jenkins", true],
  [/gitlab/i, "GitLab", false],
  [/phpmyadmin/i, "phpMyAdmin", true],
];

function fingerprintPortal(headers: Headers, body: string): { product: string | null; risky: boolean; title: string | null } {
  const hay = body.slice(0, 20000) + " " + [...headers].map(([k, v]) => `${k}:${v}`).join(" ");
  for (const [pattern, product, risky] of PRODUCT_SIGNATURES) if (product && pattern.test(hay)) return { product, risky, title: titleOf(body) };
  return { product: null, risky: false, title: titleOf(body) };
}
function titleOf(body: string): string | null {
  const match = /<title[^>]*>([^<]{1,120})<\/title>/i.exec(body);
  return match ? match[1].trim().replace(/\s+/g, " ") : null;
}

export async function lookupPortals(hosts: string[], budget: LookupBudget, cap = 8): Promise<PortalData> {
  const candidates = hosts.filter(host => PORTAL_HOST.test(host)).slice(0, cap).filter(() => budget.take());
  if (!candidates.length) return { state: "empty", checked: 0, results: [] };
  const results: PortalResult[] = [];
  for (let i = 0; i < candidates.length; i += 4) {
    results.push(...await Promise.all(candidates.slice(i, i + 4).map(async host => {
      try {
        const response = await fetchBounded(`https://${host}/`, 60_000, 4500,
          { headers: { "user-agent": "Globe-RedTeamRecon/3 (authorized assessment)", accept: "text/html" } });
        if (response.text === null && response.status === 0) return { host, httpStatus: null, product: null, riskyProduct: false, title: null, status: "unreachable" as const };
        const print = fingerprintPortal(response.headers, response.text ?? "");
        return { host, httpStatus: response.status, product: print.product, riskyProduct: print.risky, title: print.title, status: "ok" as const };
      } catch {
        return { host, httpStatus: null, product: null, riskyProduct: false, title: null, status: "unreachable" as const };
      }
    })));
  }
  return { state: results.length ? "ok" : "empty", checked: candidates.length, results };
}

// ---------- 6. JS secrets and endpoints (opt-in) ----------

const SECRET_PATTERNS: [RegExp, string][] = [
  [/AKIA[0-9A-Z]{16}/g, "AWS access key id"],
  [/AIza[0-9A-Za-z_\-]{35}/g, "Google API key"],
  [/xox[baprs]-[0-9A-Za-z-]{10,48}/g, "Slack token"],
  [/sk_live_[0-9A-Za-z]{10,99}/g, "Stripe secret key"],
  [/pk_live_[0-9A-Za-z]{10,99}/g, "Stripe publishable key"],
  [/ghp_[0-9A-Za-z]{36}/g, "GitHub token"],
  [/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}/g, "JWT"],
  [/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, "Private key block"],
  [/(?:api[_-]?key|secret|access[_-]?token|client[_-]?secret)["'`\s:=]{1,4}["'`][0-9A-Za-z_\-]{16,64}["'`]/gi, "Hardcoded secret assignment"],
];
const INTERNAL_URL = /\bhttps?:\/\/(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|[a-z0-9.-]+\.(?:internal|local|corp|intranet|lan))(?::\d+)?[^\s"'`<>]*/gi;
const API_ROUTE = /["'`](\/(?:api|v\d|graphql|internal|admin|rest|rpc)\/[A-Za-z0-9_\-/.{}:]{1,60})["'`]/g;

function redact(value: string): string {
  const clean = value.replace(/\s+/g, "");
  return clean.length <= 10 ? clean.slice(0, 3) + "…" : clean.slice(0, 6) + "…" + clean.slice(-2) + ` (${clean.length} chars)`;
}

export function scanJs(text: string, source: string): { secrets: JsSecret[]; endpoints: JsEndpoint[] } {
  const secrets: JsSecret[] = [];
  const endpoints: JsEndpoint[] = [];
  for (const [pattern, kind] of SECRET_PATTERNS) {
    for (const match of text.matchAll(pattern)) { secrets.push({ kind, sample: redact(match[0]), source }); if (secrets.length >= 25) break; }
  }
  const seen = new Set<string>();
  for (const match of text.matchAll(INTERNAL_URL)) { const v = match[0].slice(0, 160); if (!seen.has(v)) { seen.add(v); endpoints.push({ kind: "internal-url", value: v, source }); } if (endpoints.length >= 40) break; }
  for (const match of text.matchAll(API_ROUTE)) { const v = match[1].slice(0, 120); if (!seen.has(v)) { seen.add(v); endpoints.push({ kind: "api-route", value: v, source }); } if (endpoints.length >= 60) break; }
  return { secrets, endpoints };
}

export async function lookupJsSecrets(domain: string, budget: LookupBudget, maxScripts = 4): Promise<JsSecretsData> {
  if (!budget.take()) return { state: "empty", scripts: 0, secrets: [], endpoints: [] };
  let home: Awaited<ReturnType<typeof fetchBounded>> | null = null;
  try {
    home = await fetchBounded(`https://${domain}/`, 600_000, 5000, { headers: { "user-agent": "Globe-RedTeamRecon/3 (authorized assessment)", accept: "text/html" } });
  } catch {
    return { state: "unavailable", scripts: 0, secrets: [], endpoints: [] };
  }
  if (!home.text) return { state: "unavailable", scripts: 0, secrets: [], endpoints: [] };
  const srcs = [...home.text.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map(match => match[1]);
  const inline = home.text.match(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]{0,200000}?)<\/script>/i);
  const scripts: { url: string; text: string }[] = [];
  if (inline) scripts.push({ url: "inline", text: inline[1] });
  const sameOrigin = (src: string) => {
    try { const u = new URL(src, `https://${domain}/`); return u.hostname === domain || u.hostname.endsWith("." + domain) ? u.toString() : null; } catch { return null; }
  };
  const urls = srcs.map(sameOrigin).filter((u): u is string => Boolean(u)).slice(0, maxScripts);
  for (const url of urls) {
    if (!budget.take()) break;
    try {
      const js = await fetchBounded(url, 2_000_000, 4500, { headers: { "user-agent": "Globe-RedTeamRecon/3 (authorized assessment)" } });
      if (js.text) scripts.push({ url: url.replace(`https://${domain}`, ""), text: js.text });
    } catch {
      // skip this script
    }
  }
  const secrets: JsSecret[] = [];
  const endpoints: JsEndpoint[] = [];
  for (const script of scripts) { const found = scanJs(script.text, script.url); secrets.push(...found.secrets); endpoints.push(...found.endpoints); }
  const dedupeSecret = [...new Map(secrets.map(s => [s.kind + s.sample, s])).values()].slice(0, 25);
  const dedupeEndpoint = [...new Map(endpoints.map(e => [e.value, e])).values()].slice(0, 40);
  return { state: scripts.length ? (dedupeSecret.length || dedupeEndpoint.length ? "ok" : "empty") : "unavailable", scripts: scripts.length, secrets: dedupeSecret, endpoints: dedupeEndpoint };
}

// ---------- 7. Wayback archived URLs ----------

const INTERESTING_URL = /\.(env|bak|old|sql|zip|tar|gz|config|conf|ini|log|json|yml|yaml|pem|key|cer|p12|xls|xlsx|csv|git|swp|db|dump)($|\?)|\/(backup|admin|login|config|\.git|\.env|wp-config|phpinfo|swagger|graphql|actuator|debug|internal|secret)/i;

function waybackKind(url: string): string {
  const match = /\.([a-z0-9]{1,6})($|\?)/i.exec(url);
  if (/\.git|\.env|wp-config|secret|backup|\.bak|\.sql|\.dump|\.db/i.test(url)) return "sensitive file";
  if (/swagger|graphql|actuator|\/api\//i.test(url)) return "API surface";
  if (/admin|login|internal|debug|phpinfo/i.test(url)) return "admin/debug path";
  return match ? match[1].toLowerCase() + " file" : "path";
}

export async function lookupWayback(domain: string, budget: LookupBudget, cap = 40): Promise<WaybackData> {
  if (!budget.take()) return { state: "empty", total: 0, interesting: [] };
  try {
    const url = `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}*&output=json&fl=original,timestamp&collapse=urlkey&limit=20000`;
    const response = await fetchBounded(url, 4_000_000, 7000, { headers: { accept: "application/json", "user-agent": "Globe-RedTeamRecon/3" } });
    if (response.text === null) return { state: "unavailable", total: 0, interesting: [] };
    const rows = JSON.parse(response.text);
    if (!Array.isArray(rows) || rows.length < 1) return { state: "empty", total: 0, interesting: [] };
    const data = rows.slice(1) as [string, string][];
    const interesting: WaybackUrl[] = [];
    const seen = new Set<string>();
    for (const [original, timestamp] of data) {
      if (typeof original !== "string" || !INTERESTING_URL.test(original)) continue;
      const trimmed = original.slice(0, 300);
      if (seen.has(trimmed)) continue;
      seen.add(trimmed);
      interesting.push({ url: trimmed, timestamp: typeof timestamp === "string" ? timestamp : "", kind: waybackKind(original) });
      if (interesting.length >= cap) break;
    }
    interesting.sort((a, b) => (a.kind === "sensitive file" ? 0 : 1) - (b.kind === "sensitive file" ? 0 : 1));
    return { state: interesting.length ? "ok" : "empty", total: data.length, interesting };
  } catch {
    return { state: "unavailable", total: 0, interesting: [] };
  }
}

// ---------- 8. Employee & email patterns ----------

const EMAIL_FORMATS = ["{first}.{last}", "{f}{last}", "{first}{l}", "{first}", "{last}", "{first}_{last}", "{f}.{last}"];

function inferFormat(emails: string[], domain: string): { format: string | null; samples: string[] } {
  const locals = [...new Set(emails.filter(email => email.toLowerCase().endsWith("@" + domain)).map(email => email.split("@")[0].toLowerCase()))].slice(0, 20);
  const counts = new Map<string, number>();
  for (const local of locals) {
    if (/^[a-z]+\.[a-z]+$/.test(local)) counts.set("{first}.{last}", (counts.get("{first}.{last}") ?? 0) + 1);
    else if (/^[a-z]\.[a-z]+$/.test(local)) counts.set("{f}.{last}", (counts.get("{f}.{last}") ?? 0) + 1);
    else if (/^[a-z]{2,}$/.test(local)) counts.set("{f}{last} or {first}", (counts.get("{f}{last} or {first}") ?? 0) + 1);
  }
  const best = [...counts.entries()].sort((a, b) => b[1] - a[1])[0];
  return { format: best ? best[0] : null, samples: locals.slice(0, 6).map(local => local + "@" + domain) };
}

export async function lookupEmailPattern(domain: string, env: OffenseEnv, budget: LookupBudget): Promise<EmailPatternData> {
  const keyed = Boolean(env.GITHUB_SEARCH_TOKEN);
  const candidates = EMAIL_FORMATS.map(format => format + "@" + domain);
  if (!keyed || !budget.take()) return { state: keyed ? "empty" : "not-configured", format: null, confidence: "guess", samples: [], candidates, keyed };
  try {
    const response = await fetchBounded(`https://api.github.com/search/commits?q=${encodeURIComponent(domain)}&per_page=30`, 1_000_000, 6000,
      { headers: { accept: "application/vnd.github.cloak-preview+json", "user-agent": "Globe-RedTeamRecon/3", authorization: `Bearer ${env.GITHUB_SEARCH_TOKEN}` } });
    if (response.text === null) return { state: "unavailable", format: null, confidence: "guess", samples: [], candidates, keyed };
    const body = JSON.parse(response.text) as { items?: { commit?: { author?: { email?: string } } }[] };
    const emails = (body.items ?? []).map(item => item.commit?.author?.email ?? "").filter(Boolean);
    const inferred = inferFormat(emails, domain);
    return { state: inferred.format ? "ok" : "empty", format: inferred.format, confidence: inferred.format ? "observed" : "guess", samples: inferred.samples, candidates, keyed };
  } catch {
    return { state: "unavailable", format: null, confidence: "guess", samples: [], candidates, keyed };
  }
}

// ---------- Orchestration ----------

export type OffenseOptions = {
  osint: boolean;       // passive third-party: breach, github, lookalikes, wayback, email pattern
  buckets: boolean;     // opt-in requests to cloud providers
  portals: boolean;     // opt-in requests to the target's portal subdomains
  jsscan: boolean;      // opt-in request to the target's own site and JS
  budget: number;
};

export async function runOffenseLookups(
  domain: string, results: ReconResults | undefined, env: OffenseEnv, options: OffenseOptions,
): Promise<OffenseData> {
  const budget = new LookupBudget(options.budget);
  const data: OffenseData = { version: 3, configured: { hibp: Boolean(env.HIBP_API_KEY), github: Boolean(env.GITHUB_SEARCH_TOKEN) }, requestedTargetProbes: options.buckets || options.portals || options.jsscan };
  const hosts = results?.certificates?.names.filter(name => !name.startsWith("*.")) ?? [];
  const jobs: Promise<void>[] = [];
  if (options.osint) {
    jobs.push((async () => { data.breach = await lookupBreaches(domain, env); })());
    jobs.push((async () => { data.github = await lookupGithubLeaks(domain, env); })());
    jobs.push((async () => { data.wayback = await lookupWayback(domain, budget); })());
    jobs.push((async () => { data.emailPattern = await lookupEmailPattern(domain, env, budget); })());
    jobs.push((async () => { data.lookalikes = await lookupLookalikes(domain, budget); })());
  }
  if (options.buckets) jobs.push((async () => { data.buckets = await lookupBuckets(domain, budget); })());
  if (options.portals) jobs.push((async () => { data.portals = await lookupPortals(hosts, budget); })());
  if (options.jsscan) jobs.push((async () => { data.jsSecrets = await lookupJsSecrets(domain, budget); })());
  await Promise.all(jobs);
  return data;
}

// Keep saved snapshots compact.
export function snapshotOffense(data: OffenseData | undefined): OffenseData | undefined {
  if (!data) return data;
  return {
    ...data,
    breach: data.breach ? { ...data.breach, domain: data.breach.domain.slice(0, 25) } : data.breach,
    github: data.github ? { ...data.github, hits: data.github.hits.slice(0, 10) } : data.github,
    wayback: data.wayback ? { ...data.wayback, interesting: data.wayback.interesting.slice(0, 30) } : data.wayback,
    jsSecrets: data.jsSecrets ? { ...data.jsSecrets, secrets: data.jsSecrets.secrets.slice(0, 25), endpoints: data.jsSecrets.endpoints.slice(0, 30) } : data.jsSecrets,
    lookalikes: data.lookalikes ? { ...data.lookalikes, registered: data.lookalikes.registered.slice(0, 30) } : data.lookalikes,
  };
}

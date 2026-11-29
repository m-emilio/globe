import { parseReconAddress } from "../reconAddress";
import { readBoundedText } from "./boundedBody";
import type { OffenseData } from "./redTeamOffense";
import { readReconDns, type DnsRecordGroup, type ReconResults } from "./purpleTeamRecon";

// Red Team Recon: an attacker's-eye view built only from public lookups (Cloudflare DNS, Certificate
// Transparency, Shodan InternetDB, FIRST EPSS, Shodan CVEDB, CISA KEV) plus optional, opt-in HTTPS
// requests to the target's home page, security.txt and robots.txt. Nothing here probes ports, guesses
// passwords, requests sensitive paths, or exploits anything. For authorized assessments only.

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export type RedFinding = {
  id: string;
  severity: Severity;
  category: string;
  title: string;
  evidence: string;
  action: string;
  technique?: string;
};

export type ExposureHost = {
  address: string;
  status: "ok" | "none" | "unavailable";
  ports: number[];
  vulns: string[];
  hostnames: string[];
  tags: string[];
  names?: string[];
};

export type TakeoverHint = {
  name: string;
  target: string;
  service: string | null;
  state: "dangling" | "delegated";
};

export type HeaderCheck =
  | { status: "ok"; httpStatus: number; missing: string[]; weak: string[]; disclosure: string[]; downgrade: boolean; tech?: string[] }
  | { status: "unreachable" };

export type CveIntel = { id: string; cvss: number | null; epss: number | null; kev: boolean | null; summary: string | null };

export type WellKnownCheck = {
  securityTxt: "present" | "expired" | "missing" | "unavailable";
  securityExpires: string | null;
  securityContact: boolean;
  robots: "present" | "missing" | "unavailable";
  sensitivePaths: string[];
};

export type RedExtras = {
  version?: 2;
  collectedAt?: string;
  exposure?: ExposureHost[] | null;
  takeover?: { checked: number; hints: TakeoverHint[]; skipped?: number } | null;
  headers?: HeaderCheck | null;
  wellKnown?: WellKnownCheck | null;
  cves?: CveIntel[] | null;
  offense?: OffenseData | null;
  limited?: boolean;
};

export type RedSummary = {
  worst: Severity | "none";
  counts: Record<Severity, number>;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  subdomains: number | null;
  addressesChecked: number | null;
  openPorts: number | null;
  cves: number | null;
  kev: number | null;
  takeoverCandidates: number | null;
};

export type TacticGroup = { tactic: string; techniques: { id: string; name: string; findings: RedFinding[] }[] };

export type AttackPath = { id: string; title: string; severity: Severity; steps: string[]; fix: string; findingIds: string[] };

export type RedAssessment = {
  findings: RedFinding[];
  summary: RedSummary;
  entryPoints: RedFinding[];
  tactics: TacticGroup[];
  mail: { provider: string | null; acceptsMail: boolean | null; hosts: string[] };
  tech: string[];
  attackPaths: AttackPath[];
};

const rank = (severity: Severity) => SEVERITIES.indexOf(severity);
const worstOf = (...values: Severity[]) => values.reduce((a, b) => (rank(b) < rank(a) ? b : a));

// ---------- MITRE ATT&CK mapping ----------

export const ATTACK_TECHNIQUES: Record<string, { name: string; tactic: string }> = {
  T1566: { name: "Phishing", tactic: "Initial Access" },
  T1190: { name: "Exploit Public-Facing Application", tactic: "Initial Access" },
  T1133: { name: "External Remote Services", tactic: "Initial Access" },
  T1189: { name: "Drive-by Compromise", tactic: "Initial Access" },
  T1557: { name: "Adversary-in-the-Middle", tactic: "Credential Access" },
  "T1584.001": { name: "Compromise Infrastructure: Domains", tactic: "Resource Development" },
  "T1584.002": { name: "Compromise Infrastructure: DNS Server", tactic: "Resource Development" },
  "T1588.004": { name: "Obtain Capabilities: Digital Certificates", tactic: "Resource Development" },
  "T1596.003": { name: "Search Open Technical Databases: Digital Certificates", tactic: "Reconnaissance" },
  "T1592.002": { name: "Gather Victim Host Information: Software", tactic: "Reconnaissance" },
  T1594: { name: "Search Victim-Owned Websites", tactic: "Reconnaissance" },
  T1590: { name: "Gather Victim Network Information", tactic: "Reconnaissance" },
  T1592: { name: "Gather Victim Host Information", tactic: "Reconnaissance" },
  T1596: { name: "Search Open Technical Databases", tactic: "Reconnaissance" },
  "T1593.003": { name: "Search Open Websites/Domains: Code Repositories", tactic: "Reconnaissance" },
  "T1589.001": { name: "Gather Victim Identity Information: Credentials", tactic: "Reconnaissance" },
  "T1589.002": { name: "Gather Victim Identity Information: Email Addresses", tactic: "Reconnaissance" },
  "T1583.001": { name: "Acquire Infrastructure: Domains", tactic: "Resource Development" },
  "T1552.001": { name: "Unsecured Credentials: Credentials In Files", tactic: "Credential Access" },
  T1530: { name: "Data from Cloud Storage", tactic: "Collection" },
};
const TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "Credential Access", "Collection"];

export function attackUrl(id: string): string | null {
  return /^T\d{4}(?:\.\d{3})?$/.test(id) ? `https://attack.mitre.org/techniques/${id.replace(".", "/")}/` : null;
}

// ---------- Request budget ----------

// Workers limit subrequests per request; the base recon already uses some. Every red lookup asks the
// budget first and is skipped (and reported as limited) when it runs out.
export class LookupBudget {
  limited = false;
  constructor(public left: number) {}
  take(count = 1): boolean {
    if (this.left >= count) {
      this.left -= count;
      return true;
    }
    this.limited = true;
    return false;
  }
}

export async function fetchBounded(url: string, maxBytes: number, timeoutMs: number, init: RequestInit = {}) {
  const ctl = new AbortController();
  const timeout = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const response = await fetch(url, { redirect: "manual", ...init, signal: ctl.signal });
    if (!response.ok) {
      await response.body?.cancel();
      return { status: response.status, text: null as string | null, headers: response.headers };
    }
    return { status: response.status, text: await readBoundedText(response.body, maxBytes), headers: response.headers };
  } finally {
    clearTimeout(timeout);
  }
}

// ---------- Shodan InternetDB (passive, no key) ----------

async function lookupInternetDb(address: string): Promise<ExposureHost> {
  const empty = { address, ports: [], vulns: [], hostnames: [], tags: [] };
  try {
    const response = await fetchBounded("https://internetdb.shodan.io/" + encodeURIComponent(address), 262_144, 3500,
      { headers: { accept: "application/json" } });
    if (response.status === 404) return { ...empty, status: "none" };
    if (response.text === null) return { ...empty, status: "unavailable" };
    const body = JSON.parse(response.text) as Record<string, unknown>;
    const list = (value: unknown) => (Array.isArray(value) ? value : []);
    return {
      address,
      status: "ok",
      ports: [...new Set(list(body.ports).filter((port): port is number => Number.isInteger(port) && port > 0 && port < 65536))]
        .sort((a, b) => a - b).slice(0, 60),
      vulns: [...new Set(list(body.vulns).filter((id): id is string => typeof id === "string" && /^CVE-\d{4}-\d{4,7}$/i.test(id))
        .map(id => id.toUpperCase()))].slice(0, 40),
      hostnames: [...new Set(list(body.hostnames).filter((name): name is string => typeof name === "string")
        .map(name => name.toLowerCase().slice(0, 253)))].slice(0, 8),
      tags: list(body.tags).filter((tag): tag is string => typeof tag === "string" && /^[a-z0-9-]{1,32}$/.test(tag)).slice(0, 12),
    };
  } catch {
    return { ...empty, status: "unavailable" };
  }
}

export function exposureTargets(dns: DnsRecordGroup[]): string[] {
  const values = ["A", "AAAA"].flatMap(label => dns.find(group => group.label === label)?.values ?? []);
  const addresses = values.flatMap(value => {
    const address = parseReconAddress(value);
    return address?.isPublic ? [address.value] : [];
  });
  return [...new Set(addresses)].slice(0, 3);
}

export async function lookupExposure(addresses: string[]): Promise<ExposureHost[]> {
  return Promise.all(addresses.slice(0, 8).map(lookupInternetDb));
}

// ---------- Subdomains: takeover hints and addresses (DNS only) ----------

const TAKEOVER_SERVICES: [RegExp, string][] = [
  [/\.github\.io$/, "GitHub Pages"],
  [/\.herokuapp\.com$|\.herokudns\.com$/, "Heroku"],
  [/\.s3(?:[.-][a-z0-9-]+)*\.amazonaws\.com$|\.s3-website[.-][a-z0-9.-]+\.amazonaws\.com$/, "Amazon S3"],
  [/\.elasticbeanstalk\.com$/, "AWS Elastic Beanstalk"],
  [/\.azurewebsites\.net$|\.cloudapp\.net$|\.cloudapp\.azure\.com$|\.trafficmanager\.net$|\.blob\.core\.windows\.net$|\.azureedge\.net$/, "Microsoft Azure"],
  [/\.surge\.sh$/, "Surge"],
  [/\.bitbucket\.io$/, "Bitbucket Pages"],
  [/\.pantheonsite\.io$/, "Pantheon"],
  [/\.readme\.io$/, "Readme"],
  [/\.ghost\.io$/, "Ghost"],
  [/\.helpjuice\.com$|\.helpscoutdocs\.com$|\.zendesk\.com$|\.uservoice\.com$/, "Help-desk platform"],
  [/\.statuspage\.io$/, "Statuspage"],
  [/\.wordpress\.com$|\.tumblr\.com$/, "Blog platform"],
  [/\.myshopify\.com$/, "Shopify"],
  [/\.cargocollective\.com$/, "Cargo"],
  [/\.unbouncepages\.com$/, "Unbounce"],
  [/\.fly\.dev$/, "Fly.io"],
  [/\.webflow\.io$|proxy\.webflow\.com$/, "Webflow"],
  [/\.strikinglydns\.com$/, "Strikingly"],
];

function takeoverService(target: string): string | null {
  return TAKEOVER_SERVICES.find(([pattern]) => pattern.test(target))?.[1] ?? null;
}

const HIGH_VALUE_HOST = /(^|[.-])(admin|vpn|jenkins|gitlab|git|sso|rdp|remote|owa|webmail|phpmyadmin|grafana|kibana|jira|confluence|bastion|citrix|ssh|ftp|sftp|db|sql|intranet|internal|portal)(\d*)([.-]|$)/;
const PRE_PROD_HOST = /(^|[.-])(dev|stage|staging|test|uat|qa|beta|old|backup|demo|sandbox|preprod|preview)(\d*)([.-]|$)/;

// Interesting names first, so a small budget still covers the likely entry points.
export function pickSubdomains(domain: string, names: string[], cap: number): string[] {
  const label = (name: string) => name.slice(0, -(domain.length + 1));
  const candidates = names.filter(name => !name.startsWith("*.") && name !== domain && name !== "www." + domain && name.endsWith("." + domain));
  const score = (name: string) => HIGH_VALUE_HOST.test(label(name)) ? 0 : PRE_PROD_HOST.test(label(name)) ? 1 : 2;
  return [...candidates].sort((a, b) => score(a) - score(b) || a.localeCompare(b)).slice(0, Math.max(0, cap));
}

export async function lookupSubdomains(domain: string, names: string[], cap: number): Promise<{
  checked: number; skipped: number; hints: TakeoverHint[]; addresses: Map<string, string[]>;
}> {
  const all = pickSubdomains(domain, names, 1000);
  const candidates = all.slice(0, cap);
  const hints: TakeoverHint[] = [];
  const addresses = new Map<string, string[]>();
  for (let index = 0; index < candidates.length; index += 8) {
    await Promise.all(candidates.slice(index, index + 8).map(async name => {
      try {
        const response = await readReconDns(name, "A", { timeoutMs: 3000 });
        for (const answer of response.answer) {
          if (answer?.type !== 1 || typeof answer.data !== "string") continue;
          const address = parseReconAddress(answer.data);
          if (address?.isPublic) addresses.set(address.value, [...(addresses.get(address.value) ?? []), name]);
        }
        const targets = response.answer.flatMap(answer =>
          answer?.type === 5 && typeof answer.data === "string" ? [answer.data.toLowerCase().replace(/\.$/, "").slice(0, 253)] : []);
        const target = targets.at(-1);
        if (!target) return;
        const service = takeoverService(target);
        if (response.status === 3) hints.push({ name, target, service, state: "dangling" });
        else if (service) hints.push({ name, target, service, state: "delegated" });
      } catch {
        // An unavailable lookup is simply not reported.
      }
    }));
  }
  hints.sort((a, b) => a.name.localeCompare(b.name));
  return { checked: candidates.length, skipped: all.length - candidates.length, hints, addresses };
}

export async function lookupTakeoverHints(domain: string, names: string[]) {
  const { checked, hints } = await lookupSubdomains(domain, names, 12);
  return { checked, hints };
}

// ---------- CVE intelligence: FIRST EPSS, Shodan CVEDB, CISA KEV (with mirror) ----------

const KEV_SOURCES = [
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
  "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
];

async function readEpss(ids: string[]): Promise<Map<string, number> | null> {
  try {
    const response = await fetchBounded("https://api.first.org/data/v1/epss?cve=" + ids.join(","), 262_144, 3500,
      { headers: { accept: "application/json" } });
    if (!response.text) return null;
    const body = JSON.parse(response.text) as { data?: { cve?: unknown; epss?: unknown }[] };
    const scores = new Map<string, number>();
    for (const row of Array.isArray(body.data) ? body.data : []) {
      const score = Number(row.epss);
      if (typeof row.cve === "string" && Number.isFinite(score)) scores.set(row.cve.toUpperCase(), Math.min(1, Math.max(0, score)));
    }
    return scores;
  } catch {
    return null;
  }
}

async function readCvedb(id: string): Promise<Partial<CveIntel> | null> {
  try {
    const response = await fetchBounded("https://cvedb.shodan.io/cve/" + encodeURIComponent(id), 131_072, 3500,
      { headers: { accept: "application/json" } });
    if (!response.text) return null;
    const body = JSON.parse(response.text) as Record<string, unknown>;
    const number = (value: unknown) => (typeof value === "number" && Number.isFinite(value) ? value : null);
    return {
      cvss: number(body.cvss_v3) ?? number(body.cvss),
      epss: number(body.epss),
      kev: typeof body.kev === "boolean" ? body.kev : null,
      summary: typeof body.summary === "string" ? body.summary.slice(0, 220) : null,
    };
  } catch {
    return null;
  }
}

async function readKev(ids: string[]): Promise<Set<string> | null> {
  for (const source of KEV_SOURCES) {
    try {
      const response = await fetchBounded(source, 4_000_000, 4500, { headers: { accept: "application/json" } });
      if (!response.text || !response.text.includes("vulnerabilities")) continue;
      const text = response.text;
      return new Set(ids.filter(id => new RegExp(`"cveID"\\s*:\\s*"${id}"`).test(text)));
    } catch {
      // Try the mirror.
    }
  }
  return null;
}

export function rankCves(intel: CveIntel[]): CveIntel[] {
  return [...intel].sort((a, b) =>
    Number(b.kev === true) - Number(a.kev === true) || (b.epss ?? -1) - (a.epss ?? -1) || (b.cvss ?? -1) - (a.cvss ?? -1) || a.id.localeCompare(b.id));
}

export async function lookupCveIntel(ids: string[], budget: LookupBudget): Promise<CveIntel[] | null> {
  const unique = [...new Set(ids)].slice(0, 40);
  if (!unique.length) return [];
  const intel = new Map<string, CveIntel>(unique.map(id => [id, { id, cvss: null, epss: null, kev: null, summary: null }]));
  const epss = budget.take() ? await readEpss(unique) : null;
  for (const [id, score] of epss ?? []) if (intel.has(id)) intel.get(id)!.epss = score;
  const top = rankCves([...intel.values()]).slice(0, Math.min(5, Math.max(0, budget.left - 1)));
  if (top.length < Math.min(5, unique.length)) budget.limited = true;
  budget.take(top.length);
  const details = await Promise.all(top.map(item => readCvedb(item.id)));
  details.forEach((detail, index) => {
    if (!detail) return;
    const item = intel.get(top[index].id)!;
    item.cvss = detail.cvss ?? null;
    item.epss = item.epss ?? detail.epss ?? null;
    item.kev = detail.kev ?? null;
    item.summary = detail.summary ?? null;
  });
  if ([...intel.values()].some(item => item.kev === null) && budget.take()) {
    const kev = await readKev(unique);
    if (kev) for (const item of intel.values()) if (item.kev === null) item.kev = kev.has(item.id);
  }
  if (!epss && details.every(detail => !detail)) return null;
  return rankCves([...intel.values()]);
}

// ---------- Opt-in requests to the target ----------

const TECH_HEADERS: [string, RegExp, string][] = [
  ["cf-ray", /./, "Cloudflare"],
  ["x-amz-cf-id", /./, "Amazon CloudFront"],
  ["x-vercel-id", /./, "Vercel"],
  ["x-nf-request-id", /./, "Netlify"],
  ["x-github-request-id", /./, "GitHub"],
  ["x-served-by", /cache-/i, "Fastly"],
  ["x-akamai-transformed", /./, "Akamai"],
  ["x-azure-ref", /./, "Azure Front Door"],
  ["x-shopify-stage", /./, "Shopify"],
  ["x-wix-request-id", /./, "Wix"],
  ["x-drupal-cache", /./, "Drupal"],
  ["x-generator", /drupal/i, "Drupal"],
  ["x-generator", /wordpress/i, "WordPress"],
  ["x-aspnet-version", /./, "ASP.NET"],
  ["x-powered-by", /php/i, "PHP"],
  ["x-powered-by", /asp\.net/i, "ASP.NET"],
  ["x-powered-by", /express/i, "Express (Node.js)"],
  ["x-powered-by", /next\.js/i, "Next.js"],
  ["server", /nginx/i, "nginx"],
  ["server", /apache/i, "Apache httpd"],
  ["server", /microsoft-iis/i, "Microsoft IIS"],
  ["server", /cloudflare/i, "Cloudflare"],
  ["server", /gws|google/i, "Google Frontend"],
  ["server", /litespeed/i, "LiteSpeed"],
  ["server", /openresty/i, "OpenResty"],
  ["server", /caddy/i, "Caddy"],
  ["server", /awselb|amazons3/i, "Amazon Web Services"],
];
const COOKIE_TECH: [RegExp, string][] = [
  [/(^|[\s,;])PHPSESSID=/i, "PHP"], [/(^|[\s,;])JSESSIONID=/i, "Java servlet"], [/ASP\.NET_SessionId=/i, "ASP.NET"],
  [/laravel_session=/i, "Laravel"], [/wordpress_|wp-settings-/i, "WordPress"], [/_shopify_/i, "Shopify"], [/csrftoken=/i, "Django"],
];

export function fingerprintHeaders(headers: Headers): string[] {
  const found = new Set<string>();
  for (const [name, pattern, tech] of TECH_HEADERS) {
    const value = headers.get(name);
    if (value && pattern.test(value)) found.add(tech);
  }
  const cookies = headers.get("set-cookie") ?? "";
  for (const [pattern, tech] of COOKIE_TECH) if (pattern.test(cookies)) found.add(tech);
  return [...found].slice(0, 12);
}

export async function inspectWebHeaders(domain: string): Promise<HeaderCheck> {
  const ctl = new AbortController();
  const timeout = setTimeout(() => ctl.abort(), 4500);
  try {
    const response = await fetch("https://" + domain + "/", {
      redirect: "manual", signal: ctl.signal, headers: { "user-agent": "Globe-RedTeamRecon/2 (authorized assessment)" },
    });
    await response.body?.cancel();
    const get = (name: string) => (response.headers.get(name) ?? "").slice(0, 300);
    const redirected = response.status >= 300 && response.status < 400;
    const downgrade = redirected && /^http:\/\//i.test(get("location"));
    const missing: string[] = [];
    const weak: string[] = [];
    const hsts = get("strict-transport-security");
    if (!hsts) missing.push("Strict-Transport-Security");
    else {
      const age = Number(/max-age\s*=\s*"?(\d+)/i.exec(hsts)?.[1] ?? 0);
      if (age < 15_552_000) weak.push("Strict-Transport-Security max-age is under 180 days");
    }
    const csp = get("content-security-policy");
    if (!csp) missing.push("Content-Security-Policy");
    else if (/'unsafe-inline'|'unsafe-eval'/i.test(csp) && /script-src|default-src/i.test(csp)) {
      weak.push("Content-Security-Policy allows unsafe script sources");
    }
    if (!get("x-frame-options") && !/frame-ancestors/i.test(csp)) missing.push("X-Frame-Options or frame-ancestors");
    if (!/nosniff/i.test(get("x-content-type-options"))) missing.push("X-Content-Type-Options");
    if (!get("referrer-policy")) missing.push("Referrer-Policy");
    if (!get("permissions-policy")) missing.push("Permissions-Policy");
    const disclosure = [["server", get("server")], ["x-powered-by", get("x-powered-by")], ["x-aspnet-version", get("x-aspnet-version")]]
      .filter(([, value]) => /\d/.test(value)).map(([name, value]) => `${name}: ${value.slice(0, 80)}`);
    return { status: "ok", httpStatus: response.status, missing, weak, disclosure, downgrade, tech: fingerprintHeaders(response.headers) };
  } catch {
    return { status: "unreachable" };
  } finally {
    clearTimeout(timeout);
  }
}

const SENSITIVE_PATH = /(admin|backup|\.git|\.env|\.svn|wp-admin|phpmyadmin|config|private|internal|staging|secret|dump|\.sql|\.bak|debug|console|actuator|server-status|cgi-bin|login|dashboard|old|test|tmp)/i;

export function parseRobots(text: string): string[] {
  const paths = text.split(/\r?\n/).flatMap(line => {
    const match = /^\s*disallow\s*:\s*(\S+)/i.exec(line);
    return match && match[1] !== "/" ? [match[1].slice(0, 120)] : [];
  });
  return [...new Set(paths.filter(path => SENSITIVE_PATH.test(path)))].slice(0, 15);
}

export function parseSecurityTxt(text: string, now = Date.now()): Pick<WellKnownCheck, "securityTxt" | "securityExpires" | "securityContact"> {
  const contact = /^\s*contact\s*:/im.test(text);
  const expires = /^\s*expires\s*:\s*(\S+)/im.exec(text)?.[1] ?? null;
  const time = expires ? Date.parse(expires) : NaN;
  return {
    securityTxt: Number.isFinite(time) && time < now ? "expired" : "present",
    securityExpires: expires && Number.isFinite(time) ? new Date(time).toISOString().slice(0, 10) : null,
    securityContact: contact,
  };
}

// Reads only the two public, well-known files. It never requests the paths robots.txt lists.
export async function inspectWellKnown(domain: string): Promise<WellKnownCheck> {
  const init = { headers: { "user-agent": "Globe-RedTeamRecon/2 (authorized assessment)", accept: "text/plain" } };
  const [security, robots] = await Promise.all([
    fetchBounded(`https://${domain}/.well-known/security.txt`, 32_768, 4000, init).catch(() => null),
    fetchBounded(`https://${domain}/robots.txt`, 65_536, 4000, init).catch(() => null),
  ]);
  const plain = (response: typeof security) => response?.text && !/^\s*</.test(response.text) &&
    !/text\/html/i.test(response.headers.get("content-type") ?? "") ? response.text : null;
  const securityText = plain(security);
  const robotsText = plain(robots);
  const securityResult = securityText && /^\s*contact\s*:/im.test(securityText) ? parseSecurityTxt(securityText)
    : { securityTxt: security === null ? "unavailable" as const : "missing" as const, securityExpires: null, securityContact: false };
  return {
    ...securityResult,
    robots: robotsText !== null ? "present" : robots === null ? "unavailable" : "missing",
    sensitivePaths: robotsText ? parseRobots(robotsText) : [],
  };
}

// ---------- Orchestration ----------

export type RedLookupOptions = { headers: boolean; wellKnown: boolean; budget: number; ipOnly?: string };

export async function runRedLookups(domain: string, results: ReconResults | undefined, options: RedLookupOptions): Promise<RedExtras> {
  const budget = new LookupBudget(options.budget);
  const extras: RedExtras = { version: 2, collectedAt: new Date().toISOString() };
  const apex = options.ipOnly ? [options.ipOnly] : results ? exposureTargets(results.dns) : [];
  const apexAllowed = apex.filter(() => budget.take());
  const headersPromise = options.headers && budget.take() ? inspectWebHeaders(domain) : undefined;
  const wellKnownPromise = options.wellKnown && budget.take(2) ? inspectWellKnown(domain) : undefined;
  const available = results?.certificates ? pickSubdomains(domain, results.certificates.names, 1000).length : 0;
  const subCap = Math.min(20, available, Math.max(0, budget.left - 5));
  budget.take(subCap);
  const [apexHosts, subdomains, headers, wellKnown] = await Promise.all([
    lookupExposure(apexAllowed),
    results?.certificates ? lookupSubdomains(domain, results.certificates.names, subCap) : Promise.resolve(null),
    headersPromise ?? Promise.resolve(undefined),
    wellKnownPromise ?? Promise.resolve(undefined),
  ]);
  if (subdomains && subdomains.skipped > 0) budget.limited = true;
  const extraAddresses = [...(subdomains?.addresses.keys() ?? [])].filter(address => !apexAllowed.includes(address));
  const extraAllowed = extraAddresses.slice(0, Math.min(5, Math.max(0, budget.left - 2)));
  if (extraAllowed.length < extraAddresses.length) budget.limited = true;
  budget.take(extraAllowed.length);
  const extraHosts = await lookupExposure(extraAllowed);
  const exposure = [...apexHosts, ...extraHosts].map(host => ({
    ...host, ...(subdomains?.addresses.get(host.address) ? { names: subdomains.addresses.get(host.address)!.slice(0, 6) } : {}),
  }));
  extras.exposure = exposure;
  if (subdomains) extras.takeover = { checked: subdomains.checked, hints: subdomains.hints, skipped: subdomains.skipped };
  else if (!options.ipOnly) extras.takeover = null;
  if (headers) extras.headers = headers;
  if (wellKnown) extras.wellKnown = wellKnown;
  const cveIds = exposure.flatMap(host => host.vulns);
  if (cveIds.length) extras.cves = await lookupCveIntel(cveIds, budget);
  extras.limited = budget.limited;
  return extras;
}

// Keeps saved snapshots small and well-formed.
export function snapshotExtras(extras: RedExtras): RedExtras {
  return {
    ...extras,
    exposure: extras.exposure?.slice(0, 8).map(host => ({ ...host, ports: host.ports.slice(0, 40), vulns: host.vulns.slice(0, 40) })) ?? extras.exposure,
    takeover: extras.takeover ? { ...extras.takeover, hints: extras.takeover.hints.slice(0, 25) } : extras.takeover,
    cves: extras.cves?.slice(0, 40) ?? extras.cves,
  };
}

// ---------- Findings ----------

const quoted = (value: string) => value.trim().replace(/"\s*"/g, "").replace(/^"|"$/g, "");

type SpfState = "none" | "multiple" | "open" | "neutral" | "soft" | "hard" | "noall" | "redirect";
type DmarcState = "none" | "multiple" | "monitor" | "quarantine" | "reject";

function spfState(values: string[]): SpfState {
  const records = values.map(quoted).filter(value => /^v=spf1(?:\s|$)/i.test(value));
  if (!records.length) return "none";
  if (records.length > 1) return "multiple";
  const all = /(?:^|\s)([+\-~?]?)all(?:\s|$)/i.exec(records[0]);
  if (!all) return /(?:^|\s)redirect=/i.test(records[0]) ? "redirect" : "noall";
  return ({ "": "open", "+": "open", "?": "neutral", "~": "soft", "-": "hard" } as Record<string, SpfState>)[all[1]];
}

function dmarcPolicy(values: string[]): { state: DmarcState; pct: number; subdomain: string | null } {
  const records = values.map(quoted).filter(value => /^v=dmarc1(?:[\s;]|$)/i.test(value));
  if (!records.length) return { state: "none", pct: 100, subdomain: null };
  if (records.length > 1) return { state: "multiple", pct: 100, subdomain: null };
  const tags = new Map(records[0].split(";").flatMap(part => {
    const [key, ...rest] = part.trim().split("=");
    return key && rest.length ? [[key.trim().toLowerCase(), rest.join("=").trim().toLowerCase()] as [string, string]] : [];
  }));
  const policy = tags.get("p");
  const state: DmarcState = policy === "reject" ? "reject" : policy === "quarantine" ? "quarantine" : "monitor";
  const pct = Number(tags.get("pct") ?? 100);
  return { state, pct: Number.isFinite(pct) ? Math.min(100, Math.max(0, pct)) : 100, subdomain: tags.get("sp") ?? null };
}

const MAIL_PROVIDERS: [RegExp, string][] = [
  [/(^|\.)(google|googlemail)\.com$|\.smtp\.goog$/, "Google Workspace"],
  [/\.mail\.protection\.outlook\.com$|\.outlook\.com$/, "Microsoft 365"],
  [/\.protonmail\.ch$|\.proton\.me$/, "Proton Mail"],
  [/\.zoho\.(com|eu|in)$/, "Zoho Mail"],
  [/\.messagingengine\.com$/, "Fastmail"],
  [/\.mimecast\.com$/, "Mimecast"],
  [/\.pphosted\.com$|\.ppe-hosted\.com$/, "Proofpoint"],
  [/\.barracudanetworks\.com$/, "Barracuda"],
  [/\.mx\.cloudflare\.net$/, "Cloudflare Email Routing"],
  [/\.icloud\.com$|\.me\.com$/, "iCloud Mail"],
  [/\.yahoodns\.net$/, "Yahoo Mail"],
  [/inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$/, "Amazon SES"],
  [/\.privateemail\.com$/, "Namecheap Private Email"],
  [/\.secureserver\.net$/, "GoDaddy"],
  [/\.emailsrvr\.com$/, "Rackspace"],
];

export function mailProfile(dns: DnsRecordGroup[] | undefined): RedAssessment["mail"] {
  const values = dns?.find(group => group.label === "MX")?.values;
  if (!values) return { provider: null, acceptsMail: null, hosts: [] };
  const hosts = values.flatMap(value => {
    const host = value.trim().split(/\s+/).at(-1)?.toLowerCase().replace(/\.$/, "") ?? "";
    return [host];
  });
  if (!hosts.length) return { provider: null, acceptsMail: false, hosts: [] };
  if (hosts.every(host => host === "")) return { provider: "Null MX (accepts no mail)", acceptsMail: false, hosts: [] };
  const real = hosts.filter(Boolean).slice(0, 6);
  const provider = MAIL_PROVIDERS.find(([pattern]) => real.some(host => pattern.test(host)))?.[1] ?? "Self-hosted or other provider";
  return { provider, acceptsMail: true, hosts: real };
}

function emailFinding(dns: DnsRecordGroup[]): RedFinding[] {
  const spfGroup = dns.find(group => group.label === "SPF");
  const dmarcGroup = dns.find(group => group.label === "DMARC");
  if (!spfGroup?.values || !dmarcGroup?.values) return [];
  const spf = spfState(spfGroup.values);
  const dmarc = dmarcPolicy(dmarcGroup.values);
  const spfWeak = spf === "none" || spf === "open" || spf === "neutral" || spf === "noall" || spf === "multiple";
  const spfText = ({
    none: "no SPF record", multiple: "more than one SPF record (invalid, receivers may ignore it)", open: "SPF ends in +all (anyone may send)",
    neutral: "SPF ends in ?all (no protection)", soft: "SPF ends in ~all (soft fail)", hard: "SPF ends in -all (hard fail)",
    noall: "SPF has no all mechanism", redirect: "SPF redirects to another domain's policy",
  } as Record<SpfState, string>)[spf];
  const dmarcText = ({
    none: "no DMARC record", multiple: "more than one DMARC record (invalid)", monitor: "DMARC p=none (monitor only)",
    quarantine: "DMARC p=quarantine", reject: "DMARC p=reject",
  } as Record<DmarcState, string>)[dmarc.state];
  let severity: Severity;
  if (spf === "open") severity = "critical";
  else if (dmarc.state === "none" || dmarc.state === "multiple") severity = spfWeak ? "critical" : "high";
  else if (dmarc.state === "monitor") severity = spfWeak ? "high" : "medium";
  else if (dmarc.state === "quarantine") severity = "low";
  else severity = dmarc.pct < 100 ? "low" : dmarc.subdomain === "none" ? "medium" : "info";
  const notes = [
    dmarc.pct < 100 && (dmarc.state === "quarantine" || dmarc.state === "reject") ? `Policy applies to only ${dmarc.pct}% of mail.` : "",
    dmarc.subdomain === "none" && dmarc.state !== "none" ? "Subdomain policy sp=none leaves subdomains spoofable." : "",
  ].filter(Boolean).join(" ");
  const strong = severity === "info";
  return [{
    id: "email-spoofing",
    severity,
    category: "Email / phishing",
    title: strong ? "Email spoofing path is closed" : "Email spoofing attack path",
    evidence: `${spfText[0].toUpperCase()}${spfText.slice(1)}; ${dmarcText}. ${notes}`.trim(),
    action: strong ? "Keep SPF -all and DMARC p=reject; review rua reports."
      : "Publish SPF ending in -all, sign mail with DKIM, and move DMARC to p=quarantine then p=reject (also set sp=reject).",
    technique: "T1566",
  }];
}

function certificateFindings(results: ReconResults, observedAt: string, domain: string): RedFinding[] {
  const certificates = results.certificates;
  if (!certificates) return [];
  const findings: RedFinding[] = [];
  const hosts = certificates.names.filter(name => !name.startsWith("*."));
  const labelOf = (name: string) => name === domain ? "" : name.slice(0, -(domain.length + 1));
  const valuable = hosts.filter(name => labelOf(name) && HIGH_VALUE_HOST.test(labelOf(name)));
  const preProd = hosts.filter(name => labelOf(name) && !valuable.includes(name) && PRE_PROD_HOST.test(labelOf(name)));
  if (valuable.length || preProd.length) {
    findings.push({
      id: "interesting-hosts",
      severity: valuable.length ? "medium" : "low",
      category: "Subdomain exposure",
      title: valuable.length ? "Admin, remote-access or internal-looking hostnames are public"
        : "Staging, test or legacy hostnames are public",
      evidence: [...valuable, ...preProd].slice(0, 12).join(", ") + ([...valuable, ...preProd].length > 12 ? ", …" : "") +
        " appear in public certificate logs, so an attacker finds them without touching the target.",
      action: "Confirm each is intended to be internet-facing, patched, behind SSO or an allowlist, and covered by monitoring.",
      technique: "T1596.003",
    });
  }
  if (certificates.names.some(name => name.startsWith("*."))) {
    findings.push({
      id: "wildcard-cert", severity: "info", category: "TLS / PKI", title: "Wildcard certificate in use",
      evidence: "A wildcard certificate covers every subdomain, so new hostnames never show up in certificate logs.",
      action: "Inventory subdomains from DNS zone data rather than relying on certificate logs.", technique: "T1596.003",
    });
  }
  const newest = certificates.records[0];
  const days = newest?.expires ? (Date.parse(newest.expires) - Date.parse(observedAt.slice(0, 10))) / 86_400_000 : NaN;
  if (Number.isFinite(days) && days < 0) {
    findings.push({
      id: "cert-expired", severity: "medium", category: "TLS / PKI", title: "Newest logged certificate is expired",
      evidence: `Latest logged certificate expired on ${newest.expires}. Clients may see TLS errors, and users trained to click through warnings are easy to intercept.`,
      action: "Renew and deploy a valid certificate, then automate renewal.", technique: "T1557",
    });
  } else if (Number.isFinite(days) && days <= 30) {
    findings.push({
      id: "cert-expiring", severity: "low", category: "TLS / PKI", title: "Certificate expires within 30 days",
      evidence: `Latest logged certificate expires on ${newest.expires}.`, action: "Confirm automatic renewal is working.", technique: "T1557",
    });
  }
  return findings;
}

const RISKY_PORTS: Record<number, [string, Severity]> = {
  21: ["FTP", "medium"], 23: ["Telnet", "high"], 135: ["MS RPC", "high"], 139: ["NetBIOS", "high"], 445: ["SMB", "high"],
  1433: ["MS SQL", "high"], 2375: ["Docker API", "high"], 3306: ["MySQL", "high"], 3389: ["RDP", "high"], 5432: ["PostgreSQL", "high"],
  5900: ["VNC", "high"], 5984: ["CouchDB", "high"], 6379: ["Redis", "high"], 9200: ["Elasticsearch", "high"], 11211: ["Memcached", "high"],
  27017: ["MongoDB", "high"], 22: ["SSH", "low"], 25: ["SMTP", "info"], 5985: ["WinRM", "high"], 10250: ["Kubelet API", "high"],
};

export function cveSeverity(item: CveIntel | undefined): Severity {
  if (!item) return "medium";
  if (item.kev) return "critical";
  if ((item.epss ?? 0) >= 0.5 || ((item.cvss ?? 0) >= 9 && (item.epss ?? 0) >= 0.05)) return "critical";
  if ((item.epss ?? 0) >= 0.05 || (item.cvss ?? 0) >= 7) return "high";
  return "medium";
}

function describeCve(item: CveIntel): string {
  return [item.id, item.kev ? "CISA KEV" : "", item.epss !== null ? `EPSS ${(item.epss * 100).toFixed(1)}%` : "",
    item.cvss !== null ? `CVSS ${item.cvss.toFixed(1)}` : ""].filter(Boolean).join(" · ");
}

function exposureFindings(hosts: ExposureHost[], cves: CveIntel[] | null | undefined): RedFinding[] {
  const findings: RedFinding[] = [];
  const intel = new Map((cves ?? []).map(item => [item.id, item]));
  const cveGroups = new Map<string, { finding: RedFinding; addresses: string[]; tail: string }>();
  for (const host of hosts) {
    if (host.status !== "ok") continue;
    const cdn = host.tags.includes("cdn");
    const where = host.names?.length ? ` (${host.names.slice(0, 3).join(", ")})` : "";
    const labelled = host.ports.map(port => (RISKY_PORTS[port] ? `${port} ${RISKY_PORTS[port][0]}` : String(port)));
    const risky = host.ports.filter(port => RISKY_PORTS[port] && RISKY_PORTS[port][1] !== "info");
    if (host.ports.length) {
      const severity = cdn ? "info" : risky.length ? worstOf(...risky.map(port => RISKY_PORTS[port][1])) : "info";
      findings.push({
        id: "ports-" + host.address,
        severity,
        category: "Exposed service",
        title: `${host.address}${where}: ${host.ports.length} open port${host.ports.length === 1 ? "" : "s"} seen by Shodan`,
        evidence: `Ports ${labelled.join(", ")}.${cdn ? " This address is a CDN edge, so ports describe the CDN rather than the origin server." : ""}`,
        action: risky.length && !cdn ? "Close or firewall administrative and database ports; require VPN or an IP allowlist."
          : "Confirm each listed service is intended to be public.",
        technique: risky.some(port => [3389, 5900, 5985, 22, 23].includes(port)) ? "T1133" : "T1190",
      });
    }
    const signature = host.vulns.join(",");
    const sameCves = host.vulns.length ? cveGroups.get(signature) : undefined;
    if (sameCves) {
      // Another address of the same server (often its IPv6) reports the same CVEs: one finding, not two.
      sameCves.addresses.push(host.address);
      sameCves.finding.title = sameCves.addresses.join(" + ") + sameCves.tail;
    } else if (host.vulns.length) {
      const ranked = rankCves(host.vulns.map(id => intel.get(id) ?? { id, cvss: null, epss: null, kev: null, summary: null }));
      const severity = worstOf(...ranked.map(item => cveSeverity(intel.get(item.id))), host.vulns.length >= 10 ? "high" : "medium");
      const kev = ranked.filter(item => item.kev).length;
      findings.push({
        id: "cves-" + host.address,
        severity,
        category: "Known CVEs",
        title: `${host.address}${where}: ${host.vulns.length} CVE${host.vulns.length === 1 ? "" : "s"} reported${kev ? `, ${kev} known exploited` : ""}`,
        evidence: `Top: ${ranked.slice(0, 5).map(describeCve).join("; ")}${ranked.length > 5 ? "; …" : ""}. Shodan infers CVEs from service banners, so confirm each against the real software version.`,
        action: kev ? "Patch the known-exploited CVEs first (CISA KEV), then the highest EPSS scores." : "Patch or upgrade the exposed software, starting with the highest EPSS scores.",
        technique: "T1190",
      });
      const finding = findings[findings.length - 1];
      cveGroups.set(signature, { finding, addresses: [host.address], tail: finding.title.slice(host.address.length) });
    }
    const badTags = host.tags.filter(tag => ["compromised", "malware"].includes(tag));
    if (badTags.length) {
      findings.push({
        id: "tags-bad-" + host.address, severity: "high", category: "Reputation", title: `${host.address} is tagged ${badTags.join(", ")}`,
        evidence: "Shodan InternetDB labels this address with threat-related tags.", action: "Investigate the host for compromise.", technique: "T1590",
      });
    }
    const weakTags = host.tags.filter(tag => ["eol-os", "eol-product", "self-signed"].includes(tag));
    if (weakTags.length) {
      findings.push({
        id: "tags-weak-" + host.address, severity: weakTags.some(tag => tag.startsWith("eol")) ? "medium" : "low", category: "Exposed service",
        title: `${host.address}: ${weakTags.join(", ").replace(/-/g, " ")}`,
        evidence: "Shodan tags indicate end-of-life software or a self-signed certificate on a public service.",
        action: "Upgrade unsupported software and use a certificate from a trusted CA.", technique: "T1190",
      });
    }
  }
  return findings;
}

function takeoverFindings(result: { checked: number; hints: TakeoverHint[] }): RedFinding[] {
  const findings: RedFinding[] = [];
  for (const hint of result.hints.filter(item => item.state === "dangling")) {
    findings.push({
      id: "takeover-" + hint.name,
      severity: hint.service ? "high" : "medium",
      category: "Subdomain takeover",
      title: `Dangling CNAME on ${hint.name}`,
      evidence: `${hint.name} is a CNAME to ${hint.target}${hint.service ? ` (${hint.service})` : ""}, and that name no longer resolves${
        hint.service ? ", so an attacker may be able to claim the resource and serve content on your domain" : ""}.`,
      action: "Delete the CNAME, or recreate the resource at the provider. Then audit DNS for other stale records.",
      technique: "T1584.001",
    });
  }
  const delegated = result.hints.filter(item => item.state === "delegated");
  if (delegated.length) {
    findings.push({
      id: "takeover-delegated", severity: "info", category: "Subdomain takeover",
      title: `${delegated.length} subdomain${delegated.length === 1 ? "" : "s"} delegated to third-party hosting`,
      evidence: delegated.slice(0, 8).map(item => `${item.name} → ${item.service}`).join("; ") + (delegated.length > 8 ? "; …" : ""),
      action: "Confirm the provider account and resource behind each name still exist.", technique: "T1584.001",
    });
  }
  return findings;
}

function headerFindings(check: HeaderCheck): RedFinding[] {
  if (check.status === "unreachable") {
    return [{
      id: "headers-unreachable", severity: "medium", category: "TLS / PKI", title: "HTTPS site could not be fetched",
      evidence: "One HTTPS request from Globe failed or timed out. The cause may be no HTTPS service, an invalid or expired certificate, or a blocked request.",
      action: "Verify the HTTPS endpoint, certificate chain, and expiry from another network.", technique: "T1557",
    }];
  }
  const findings: RedFinding[] = [];
  const gaps = [...check.missing, ...check.weak];
  if (gaps.length) {
    const important = check.missing.some(name => name.startsWith("Strict-Transport") || name.startsWith("Content-Security")) ||
      check.weak.some(text => text.startsWith("Content-Security"));
    findings.push({
      id: "headers-missing", severity: important ? "medium" : "low", category: "Web hardening",
      title: "Web security header gaps", evidence: gaps.join("; ") + ".",
      action: "Add HSTS (with includeSubDomains), a strict Content-Security-Policy, frame-ancestors, nosniff, and Referrer-Policy.",
      technique: "T1189",
    });
  }
  if (check.downgrade) {
    findings.push({
      id: "headers-downgrade", severity: "medium", category: "Web hardening", title: "HTTPS redirects to plain HTTP",
      evidence: "The HTTPS response redirected to an http:// URL, which lets a network attacker intercept traffic.",
      action: "Redirect only to https:// URLs and enable HSTS.", technique: "T1557",
    });
  }
  if (check.disclosure.length) {
    findings.push({
      id: "headers-disclosure", severity: "low", category: "Web hardening", title: "Server software version disclosed",
      evidence: check.disclosure.join("; "), action: "Remove version details from Server, X-Powered-By and X-AspNet-Version headers.", technique: "T1592.002",
    });
  }
  return findings;
}

function wellKnownFindings(check: WellKnownCheck): RedFinding[] {
  const findings: RedFinding[] = [];
  if (check.securityTxt === "missing") {
    findings.push({
      id: "securitytxt-missing", severity: "info", category: "Disclosure", title: "No security.txt",
      evidence: "/.well-known/security.txt was not found, so researchers have no published way to report a vulnerability.",
      action: "Publish security.txt with Contact and Expires fields (RFC 9116).", technique: "T1594",
    });
  } else if (check.securityTxt === "expired") {
    findings.push({
      id: "securitytxt-expired", severity: "low", category: "Disclosure", title: "security.txt has expired",
      evidence: `The Expires field (${check.securityExpires ?? "unknown"}) is in the past, so reporters may treat the contact as stale.`,
      action: "Update the Expires date and confirm the contact still works.", technique: "T1594",
    });
  }
  if (check.sensitivePaths.length) {
    findings.push({
      id: "robots-sensitive", severity: "low", category: "Content discovery", title: "robots.txt advertises sensitive-looking paths",
      evidence: `Disallow entries include ${check.sensitivePaths.slice(0, 10).join(", ")}${check.sensitivePaths.length > 10 ? ", …" : ""}. robots.txt is public, so these paths are a map for attackers. Globe did not request them.`,
      action: "Protect these paths with authentication instead of hiding them in robots.txt.", technique: "T1594",
    });
  }
  return findings;
}

export function riskScore(findings: RedFinding[]): { score: number; grade: RedSummary["grade"] } {
  const weights: Record<Severity, number> = { critical: 30, high: 15, medium: 6, low: 2, info: 0 };
  const score = Math.max(0, 100 - findings.reduce((total, item) => total + weights[item.severity], 0));
  const grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "F";
  return { score, grade };
}

function groupTactics(findings: RedFinding[]): TacticGroup[] {
  const groups = new Map<string, Map<string, RedFinding[]>>();
  for (const finding of findings) {
    const technique = finding.technique && ATTACK_TECHNIQUES[finding.technique];
    if (!technique || finding.severity === "info") continue;
    const tactic = groups.get(technique.tactic) ?? new Map<string, RedFinding[]>();
    tactic.set(finding.technique!, [...(tactic.get(finding.technique!) ?? []), finding]);
    groups.set(technique.tactic, tactic);
  }
  return TACTIC_ORDER.filter(tactic => groups.has(tactic)).map(tactic => ({
    tactic,
    techniques: [...groups.get(tactic)!.entries()].map(([id, items]) => ({ id, name: ATTACK_TECHNIQUES[id].name, findings: items })),
  }));
}


// ---------- Offensive OSINT findings (v3) ----------

function offenseFindings(offense: OffenseData): RedFinding[] {
  const findings: RedFinding[] = [];
  const breach = offense.breach;
  if (breach?.state === "ok" && breach.domain.length) {
    const credBreaches = breach.domain.filter(item => item.classes.some(cls => /password|credential|auth|security question/i.test(cls)));
    const stealer = breach.domain.filter(item => item.stealer);
    const total = breach.domain.reduce((sum, item) => sum + (item.count ?? 0), 0);
    findings.push({
      id: "breach-domain",
      severity: stealer.length ? "high" : credBreaches.length ? "high" : "medium",
      category: "Leaked credentials",
      title: `${breach.domain.length} known breach${breach.domain.length === 1 ? "" : "es"} involving this domain`,
      evidence: `Have I Been Pwned lists ${breach.domain.slice(0, 5).map(item => `${item.title}${item.date ? " (" + item.date.slice(0, 4) + ")" : ""}`).join(", ")}${breach.domain.length > 5 ? ", …" : ""}. ${
        total ? `About ${total.toLocaleString("en-US")} accounts across them. ` : ""}${credBreaches.length ? "Some exposed passwords or credentials. " : ""}${stealer.length ? "Includes stealer-log data (live credentials). " : ""}`.trim(),
      action: "Force password resets for affected users, require MFA, and watch for credential stuffing against your login and VPN portals.",
      technique: "T1589.001",
    });
  }
  const github = offense.github;
  if (github?.state === "ok" && github.hits.length) {
    findings.push({
      id: "github-leak",
      severity: github.hits.some(hit => hit.terms.some(term => /key|secret|token|password/i.test(term))) ? "high" : "medium",
      category: "Source-code exposure",
      title: `${github.totalCount} public GitHub code match${github.totalCount === 1 ? "" : "es"} mention this domain near secret keywords`,
      evidence: `Top: ${github.hits.slice(0, 4).map(hit => `${hit.repo}/${hit.path}`).join("; ")}${github.hits.length > 4 ? "; …" : ""}. Review each for real secrets before assuming a leak.`,
      action: "Review these files; if a real secret is present, revoke and rotate it, then add secret scanning to your repos.",
      technique: "T1593.003",
    });
  }
  const lookalikes = offense.lookalikes;
  if (lookalikes?.state === "ok" && lookalikes.registered.length) {
    const mx = lookalikes.mxReady;
    findings.push({
      id: "lookalike-domains",
      severity: mx.length ? "high" : "low",
      category: "Phishing infrastructure",
      title: `${lookalikes.registered.length} lookalike domain${lookalikes.registered.length === 1 ? "" : "s"} registered${mx.length ? `, ${mx.length} able to send mail` : ""}`,
      evidence: `${(mx.length ? mx : lookalikes.registered).slice(0, 6).map(item => `${item.domain} (${item.kind}${item.hasMx ? ", has MX" : ""})`).join(", ")}${lookalikes.registered.length > 6 ? ", …" : ""}. A registered lookalike with MX is ready to send convincing phishing as your brand.`,
      action: "Monitor and, where you can, defensively register or report these. Enforce DMARC p=reject so spoofing of your real domain fails.",
      technique: "T1583.001",
    });
  }
  const buckets = offense.buckets;
  if (buckets?.state === "ok") {
    const open = buckets.results.filter(result => result.status === "public");
    if (open.length) findings.push({
      id: "bucket-public", severity: "critical", category: "Exposed cloud storage",
      title: `${open.length} public cloud storage bucket${open.length === 1 ? "" : "s"} readable`,
      evidence: `${open.slice(0, 5).map(result => `${result.provider} ${result.name}`).join(", ")} returned a public listing. Anyone can read the contents.`,
      action: "Make these buckets private immediately and review what was exposed and who accessed it.", technique: "T1530",
    });
    const priv = buckets.results.filter(result => result.status === "exists-private");
    if (priv.length) findings.push({
      id: "bucket-exists", severity: "info", category: "Exposed cloud storage",
      title: `${priv.length} predictable bucket name${priv.length === 1 ? "" : "s"} exist but are private`,
      evidence: `${priv.slice(0, 6).map(result => `${result.provider} ${result.name}`).join(", ")} exist but deny listing. Confirmed they belong to you and are locked down.`,
      action: "Confirm ownership and that object-level permissions are also restricted.", technique: "T1530",
    });
  }
  const portals = offense.portals;
  if (portals?.state === "ok" && portals.results.length) {
    const reachable = portals.results.filter(result => result.status === "ok");
    const risky = reachable.filter(result => result.riskyProduct);
    if (risky.length) findings.push({
      id: "portal-risky", severity: "high", category: "Remote access",
      title: `${risky.length} internet-facing remote-access portal${risky.length === 1 ? "" : "s"} on commonly-exploited products`,
      evidence: `${risky.slice(0, 5).map(result => `${result.host} (${result.product})`).join(", ")}. VPN and gateway products like these appear often in CISA KEV; cross-check the exact version.`,
      action: "Patch to the latest version, restrict access by IP or SSO, enforce MFA, and check CISA KEV for the product.",
      technique: "T1133",
    });
    const other = reachable.filter(result => !result.riskyProduct && result.product);
    if (other.length) findings.push({
      id: "portal-login", severity: "low", category: "Remote access",
      title: `${other.length} login portal${other.length === 1 ? "" : "s"} identified`,
      evidence: `${other.slice(0, 6).map(result => `${result.host}${result.product ? " (" + result.product + ")" : ""}`).join(", ")}. Public login pages are prime targets for credential stuffing.`,
      action: "Require MFA, rate-limit logins, and monitor for password spraying.", technique: "T1133",
    });
  }
  const js = offense.jsSecrets;
  if (js?.state === "ok") {
    if (js.secrets.length) findings.push({
      id: "js-secrets", severity: "critical", category: "Secrets in code",
      title: `${js.secrets.length} possible secret${js.secrets.length === 1 ? "" : "s"} in public JavaScript`,
      evidence: `${js.secrets.slice(0, 5).map(secret => `${secret.kind} (${secret.sample}) in ${secret.source}`).join("; ")}. Values are redacted here; verify before rotating.`,
      action: "Remove secrets from client-side code, rotate any that are real, and move them server-side.", technique: "T1552.001",
    });
    if (js.endpoints.length) findings.push({
      id: "js-endpoints", severity: "low", category: "Attack surface",
      title: `${js.endpoints.length} internal URL${js.endpoints.length === 1 ? "" : "s"} or API route${js.endpoints.length === 1 ? "" : "s"} in public JavaScript`,
      evidence: `${js.endpoints.slice(0, 6).map(endpoint => endpoint.value).join(", ")}${js.endpoints.length > 6 ? ", …" : ""}. These reveal internal systems and API shape.`,
      action: "Confirm these endpoints enforce authentication and are not meant to be internal-only.", technique: "T1592",
    });
  }
  const wayback = offense.wayback;
  if (wayback?.state === "ok" && wayback.interesting.length) {
    const sensitive = wayback.interesting.filter(url => url.kind === "sensitive file");
    findings.push({
      id: "wayback-urls",
      severity: sensitive.length ? "medium" : "low",
      category: "Archived exposure",
      title: `${wayback.interesting.length} sensitive-looking URL${wayback.interesting.length === 1 ? "" : "s"} in the Wayback Machine`,
      evidence: `${wayback.interesting.slice(0, 6).map(url => url.url).join(", ")}${wayback.interesting.length > 6 ? ", …" : ""}. Archived by archive.org; Globe did not request them from your site.`,
      action: "Check whether these paths still exist and are protected; remove any backup, config, or secret files.",
      technique: "T1596",
    });
  }
  const email = offense.emailPattern;
  if (email?.state === "ok" && email.format) {
    findings.push({
      id: "email-pattern", severity: "info", category: "OSINT",
      title: `Company email format looks like ${email.format}`,
      evidence: `Inferred from public commit authors${email.samples.length ? ": " + email.samples.slice(0, 3).join(", ") : ""}. This lets an attacker guess staff addresses for phishing.`,
      action: "Nothing to fix directly; make sure anti-phishing training and DMARC are in place.", technique: "T1589.002",
    });
  }
  return findings;
}

// ---------- Attack path chaining ----------

export function buildAttackPaths(findings: RedFinding[]): AttackPath[] {
  const by = (id: string) => findings.find(finding => finding.id === id || finding.id.startsWith(id));
  const has = (id: string) => Boolean(by(id));
  const paths: AttackPath[] = [];
  const push = (id: string, title: string, steps: string[], fix: string, ids: string[]) => {
    const present = ids.map(by).filter((finding): finding is RedFinding => Boolean(finding));
    if (present.length < 2) return;
    paths.push({ id, title, severity: worstOf(...present.map(finding => finding.severity)), steps, findingIds: present.map(finding => finding.id), fix });
  };
  // Phishing chain: weak email auth + a lookalike domain ready to send
  if (by("email-spoofing") && by("email-spoofing")!.severity !== "info") {
    push("chain-phishing", "Email-based initial access", [
      "Weak SPF/DMARC lets mail be spoofed as your domain, or a registered lookalike sends on a similar name.",
      has("lookalike-domains") ? "Send phishing from the lookalike domain, which passes its own SPF." : "Spoof a trusted internal sender.",
      has("email-pattern") ? "Address it to real staff using the guessed email format." : "Target published or guessed staff addresses.",
      has("breach-domain") ? "Reuse passwords from prior breaches for anyone who clicks." : "Harvest credentials from the landing page.",
    ], "Move DMARC to p=reject, enforce MFA, train staff, and watch for lookalike domains.",
      ["email-spoofing", "lookalike-domains", "email-pattern", "breach-domain"]);
  }
  // Credential stuffing: breach creds + exposed portal
  push("chain-cred-stuffing", "Credential stuffing into remote access", [
    "Collect leaked credentials exposed in known breaches of this domain.",
    "Replay them against the discovered login, VPN, or admin portal.",
    "A reused password without MFA grants an authenticated foothold.",
  ], "Force resets for breached accounts, enforce MFA everywhere, and rate-limit and monitor the portals.",
    ["breach-domain", "portal-risky"]);
  push("chain-cred-stuffing-login", "Credential stuffing into a login portal", [
    "Collect leaked credentials from known breaches.",
    "Replay them against the public login portal.",
    "Reused passwords without MFA grant access.",
  ], "Force resets, enforce MFA, and rate-limit logins.", ["breach-domain", "portal-login"]);
  // Exploit remote access product with a known CVE
  push("chain-vpn-exploit", "Exploit an internet-facing remote-access appliance", [
    "A VPN or gateway on a commonly-exploited product is internet-facing.",
    "An exposed service reports CVEs, some known-exploited.",
    "Exploiting the appliance gives network access without credentials.",
  ], "Patch the appliance now (check CISA KEV), restrict access, and enforce MFA.", ["portal-risky", "cves-"]);
  // Secret-to-pivot: leaked secret (JS or GitHub) + cloud storage / API
  push("chain-secret-pivot", "Leaked key to data access", [
    "A secret is exposed in public JavaScript or GitHub code.",
    has("bucket-public") ? "Use it, or the open bucket, to read stored data." : "Use it against the API routes seen in the JavaScript.",
    "Pivot further with whatever the key authorizes.",
  ], "Rotate every exposed secret, lock down storage, and keep secrets server-side.",
    ["js-secrets", "github-leak", "bucket-public", "js-endpoints"]);
  // Subdomain takeover to phishing
  push("chain-takeover-phishing", "Subdomain takeover for trusted phishing", [
    "A dangling CNAME lets an attacker claim a subdomain of your domain.",
    "Content hosted there is trusted as yours and bypasses many filters.",
    has("email-spoofing") ? "Combined with weak email auth, phishing looks fully legitimate." : "Use it to phish staff or customers.",
  ], "Remove dangling DNS records and tighten DMARC.", ["takeover-", "email-spoofing"]);
  // Archived secrets
  push("chain-archived-secrets", "Recover secrets from archived files", [
    "The Wayback Machine has archived sensitive-looking files for this domain.",
    "Retrieve .env, .bak or config copies from the archive, not the live site.",
    "Use any recovered credentials against live systems.",
  ], "Remove backup/config files from the web root and rotate anything they contained.", ["wayback-urls", "js-endpoints"]);
  const order = ["critical", "high", "medium", "low", "info"];
  paths.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  return paths;
}

export function assessRed(
  subject: string,
  results: ReconResults | undefined,
  extras: RedExtras,
  observedAt = new Date().toISOString(),
): RedAssessment {
  const findings: RedFinding[] = [];
  if (results) {
    findings.push(...emailFinding(results.dns));
    for (const finding of results.purpleFindings ?? []) {
      if (finding.status !== "low") continue;
      const detail = ({
        CAA: ["No CAA record: any public CA may issue certificates", "low", "Publish CAA records naming only the CAs you use."],
        DNSSEC: ["DNSSEC is not enabled", "low", "Sign the zone and publish the DS record at the registrar."],
        DKIM: ["No DKIM key found at checked selectors", "info", "Confirm DKIM signing and check the real selector."],
      } as const)[finding.control];
      findings.push({
        id: "purple-" + finding.control.toLowerCase(), severity: detail[1], category: finding.control === "DKIM" ? "Email / phishing" : "DNS / PKI",
        title: detail[0], evidence: finding.red, action: detail[2], technique: finding.technique,
      });
    }
    findings.push(...certificateFindings(results, observedAt, subject));
  }
  if (extras.takeover) findings.push(...takeoverFindings(extras.takeover));
  if (extras.exposure) findings.push(...exposureFindings(extras.exposure, extras.cves));
  if (extras.headers) findings.push(...headerFindings(extras.headers));
  if (extras.wellKnown) findings.push(...wellKnownFindings(extras.wellKnown));
  if (extras.offense) findings.push(...offenseFindings(extras.offense));
  findings.sort((a, b) => rank(a.severity) - rank(b.severity));
  const counts = Object.fromEntries(SEVERITIES.map(level => [level, findings.filter(item => item.severity === level).length])) as Record<Severity, number>;
  const okHosts = extras.exposure?.filter(host => host.status === "ok") ?? [];
  const { score, grade } = riskScore(findings);
  return {
    findings,
    entryPoints: findings.filter(item => item.severity !== "info").slice(0, 8),
    tactics: groupTactics(findings),
    mail: mailProfile(results?.dns),
    tech: extras.headers?.status === "ok" ? extras.headers.tech ?? [] : [],
    attackPaths: buildAttackPaths(findings),
    summary: {
      worst: findings.find(item => item.severity !== "info")?.severity ?? "none",
      counts,
      score,
      grade,
      subdomains: results?.certificates ? results.certificates.nameCount : null,
      addressesChecked: extras.exposure ? extras.exposure.length : null,
      openPorts: extras.exposure ? okHosts.reduce((total, host) => total + host.ports.length, 0) : null,
      cves: extras.exposure ? new Set(okHosts.flatMap(host => host.vulns)).size : null,
      kev: extras.cves ? extras.cves.filter(item => item.kev).length : null,
      takeoverCandidates: extras.takeover ? extras.takeover.hints.filter(item => item.state === "dangling").length : null,
    },
  };
}

// ---------- Change tracking ----------

export type RedChanges = {
  since: string;
  scoreBefore: number;
  scoreAfter: number;
  newFindings: RedFinding[];
  resolved: RedFinding[];
  worse: { finding: RedFinding; before: Severity }[];
  better: { finding: RedFinding; before: Severity }[];
  newPorts: string[];
  closedPorts: string[];
  newCves: string[];
  newSubdomains: string[];
  removedSubdomains: string[];
  comparableExposure: boolean;
  optionalDiffer: boolean;
};

const portSet = (extras: RedExtras) => new Set((extras.exposure ?? []).filter(host => host.status === "ok")
  .flatMap(host => host.ports.map(port => `${host.address}:${port}`)));
const cveSet = (extras: RedExtras) => new Set((extras.exposure ?? []).flatMap(host => host.vulns));

export function compareRed(
  current: { assessment: RedAssessment; extras: RedExtras; results?: ReconResults },
  previous: { assessment: RedAssessment; extras: RedExtras; results?: ReconResults; at: string },
): RedChanges {
  const before = new Map(previous.assessment.findings.map(item => [item.id, item]));
  const after = new Map(current.assessment.findings.map(item => [item.id, item]));
  const comparableExposure = Boolean(previous.extras.exposure && current.extras.exposure);
  const portsBefore = portSet(previous.extras);
  const portsAfter = portSet(current.extras);
  const cvesBefore = cveSet(previous.extras);
  const namesBefore = new Set(previous.results?.certificates?.names ?? []);
  const namesAfter = new Set(current.results?.certificates?.names ?? []);
  const namesComparable = Boolean(previous.results?.certificates && current.results?.certificates);
  // Findings that depend on lookups not run in one of the two results are not reported as new or resolved.
  const comparable = (finding: RedFinding, other: RedExtras) => {
    if (/^(ports|cves|tags-bad|tags-weak)-/.test(finding.id)) return Boolean(other.exposure);
    if (/^takeover-/.test(finding.id)) return Boolean(other.takeover);
    if (/^headers-/.test(finding.id)) return Boolean(other.headers);
    if (/^(securitytxt|robots)-/.test(finding.id)) return Boolean(other.wellKnown);
    return true;
  };
  const worse: RedChanges["worse"] = [];
  const better: RedChanges["better"] = [];
  for (const [id, finding] of after) {
    const old = before.get(id);
    if (old && rank(finding.severity) < rank(old.severity)) worse.push({ finding, before: old.severity });
    if (old && rank(finding.severity) > rank(old.severity)) better.push({ finding, before: old.severity });
  }
  return {
    since: previous.at,
    scoreBefore: previous.assessment.summary.score,
    scoreAfter: current.assessment.summary.score,
    newFindings: [...after.values()].filter(item => !before.has(item.id) && item.severity !== "info" && comparable(item, previous.extras)),
    resolved: [...before.values()].filter(item => !after.has(item.id) && item.severity !== "info" && comparable(item, current.extras)),
    worse,
    better,
    newPorts: comparableExposure ? [...portsAfter].filter(port => !portsBefore.has(port)).slice(0, 30) : [],
    closedPorts: comparableExposure ? [...portsBefore].filter(port => !portsAfter.has(port)).slice(0, 30) : [],
    newCves: comparableExposure ? [...cveSet(current.extras)].filter(id => !cvesBefore.has(id)).slice(0, 30) : [],
    newSubdomains: namesComparable ? [...namesAfter].filter(name => !namesBefore.has(name)).slice(0, 30) : [],
    removedSubdomains: namesComparable ? [...namesBefore].filter(name => !namesAfter.has(name)).slice(0, 30) : [],
    comparableExposure,
    optionalDiffer: Boolean(previous.extras.headers) !== Boolean(current.extras.headers) ||
      Boolean(previous.extras.wellKnown) !== Boolean(current.extras.wellKnown),
  };
}

// ---------- Export ----------

const cell = (value: string) => value.replace(/[\r\n|]+/g, " ").replace(/</g, "&lt;");

export function redReportMarkdown(
  subject: string, assessment: RedAssessment, results: ReconResults | undefined, extras: RedExtras, at: string, changes?: RedChanges | null,
): string {
  const { summary } = assessment;
  const lines = [
    `# Red Team Recon report: ${cell(subject)}`,
    "",
    `Generated ${at} by Globe. Passive public lookups only. Use for authorized assessments of systems you own or have permission to test.`,
    "",
    "## Summary",
    "",
    `- Risk grade: ${summary.grade} (${summary.score}/100)`,
    `- Highest severity: ${summary.worst}`,
    ...SEVERITIES.map(level => `- ${level}: ${summary.counts[level]}`),
    `- Subdomains in certificate logs: ${summary.subdomains ?? "n/a"}`,
    `- Addresses checked in Shodan InternetDB: ${summary.addressesChecked ?? "not checked"}`,
    `- Open ports: ${summary.openPorts ?? "not checked"}`,
    `- CVEs: ${summary.cves ?? "not checked"}${summary.kev ? ` (${summary.kev} in CISA KEV)` : ""}`,
    `- Takeover candidates: ${summary.takeoverCandidates ?? "not checked"}`,
    `- Mail provider: ${cell(assessment.mail.provider ?? "unknown")}`,
    ...(assessment.tech.length ? [`- Web technology: ${cell(assessment.tech.join(", "))}`] : []),
    "",
    "## Findings",
    "",
    assessment.findings.length ? "| Severity | Category | Finding | Evidence | Fix | ATT&CK |\n|---|---|---|---|---|---|" : "No findings.",
    ...assessment.findings.map(item => `| ${item.severity} | ${cell(item.category)} | ${cell(item.title)} | ${cell(item.evidence)} | ${cell(item.action)} | ${
      item.technique && ATTACK_TECHNIQUES[item.technique] ? `${item.technique} ${ATTACK_TECHNIQUES[item.technique].name}` : ""} |`),
  ];
  if (assessment.attackPaths.length) {
    lines.push("", "## Attack paths", "", ...assessment.attackPaths.flatMap(path => [
      `### [${path.severity}] ${cell(path.title)}`, "", ...path.steps.map((step, index) => `${index + 1}. ${cell(step)}`), `- Fix: ${cell(path.fix)}`, "",
    ]));
  }
  if (assessment.tactics.length) {
    lines.push("", "## MITRE ATT&CK mapping", "", ...assessment.tactics.flatMap(group => [
      `- ${group.tactic}`, ...group.techniques.map(technique => `  - ${technique.id} ${technique.name}: ${technique.findings.length} finding${technique.findings.length === 1 ? "" : "s"}`),
    ]));
  }
  if (changes) {
    lines.push("", `## Changes since ${changes.since}`, "", `- Score ${changes.scoreBefore} → ${changes.scoreAfter}`,
      ...changes.newFindings.map(item => `- New: [${item.severity}] ${cell(item.title)}`),
      ...changes.resolved.map(item => `- Resolved: [${item.severity}] ${cell(item.title)}`),
      ...changes.worse.map(item => `- Worse: ${cell(item.finding.title)} (${item.before} → ${item.finding.severity})`),
      ...changes.better.map(item => `- Better: ${cell(item.finding.title)} (${item.before} → ${item.finding.severity})`),
      ...(changes.newPorts.length ? [`- New open ports: ${changes.newPorts.join(", ")}`] : []),
      ...(changes.closedPorts.length ? [`- Closed ports: ${changes.closedPorts.join(", ")}`] : []),
      ...(changes.newCves.length ? [`- New CVEs: ${changes.newCves.join(", ")}`] : []),
      ...(changes.newSubdomains.length ? [`- New subdomains: ${changes.newSubdomains.map(cell).join(", ")}`] : []));
  }
  const off = extras.offense;
  if (off?.breach?.state === "ok" && off.breach.domain.length) {
    lines.push("", "## Breaches (Have I Been Pwned)", "", ...off.breach.domain.map(item => `- ${cell(item.title)}${item.date ? ` (${item.date})` : ""}${item.count ? ` · ~${item.count.toLocaleString("en-US")} accounts` : ""}${item.classes.length ? ` · ${cell(item.classes.join(", "))}` : ""}`));
  }
  if (off?.lookalikes?.state === "ok" && off.lookalikes.registered.length) {
    lines.push("", "## Registered lookalike domains", "", ...off.lookalikes.registered.map(item => `- ${cell(item.domain)} (${cell(item.kind)})${item.hasMx ? " · has MX" : ""}`));
  }
  if (off?.buckets?.state === "ok" && off.buckets.results.length) {
    lines.push("", "## Cloud storage", "", ...off.buckets.results.map(item => `- ${item.provider} ${cell(item.name)} · ${item.status}`));
  }
  if (off?.portals?.state === "ok" && off.portals.results.length) {
    lines.push("", "## Portals", "", ...off.portals.results.map(item => `- ${cell(item.host)} · ${item.product ? cell(item.product) : "unidentified"}${item.riskyProduct ? " (commonly exploited)" : ""}${item.httpStatus ? ` · HTTP ${item.httpStatus}` : " · unreachable"}`));
  }
  if (off?.jsSecrets?.state === "ok") {
    if (off.jsSecrets.secrets.length) lines.push("", "## Secrets in JavaScript (redacted)", "", ...off.jsSecrets.secrets.map(item => `- ${cell(item.kind)}: ${cell(item.sample)} in ${cell(item.source)}`));
    if (off.jsSecrets.endpoints.length) lines.push("", "## Endpoints in JavaScript", "", ...off.jsSecrets.endpoints.map(item => `- ${cell(item.value)} (${item.kind})`));
  }
  if (off?.wayback?.state === "ok" && off.wayback.interesting.length) {
    lines.push("", "## Wayback URLs", "", ...off.wayback.interesting.map(item => `- ${cell(item.url)} (${cell(item.kind)})`));
  }
  if (off?.github?.state === "ok" && off.github.hits.length) {
    lines.push("", "## GitHub code matches", "", ...off.github.hits.map(item => `- ${cell(item.repo)}/${cell(item.path)}`));
  }
  if (off?.emailPattern?.state === "ok" && off.emailPattern.format) {
    lines.push("", "## Email format", "", `- Likely: ${cell(off.emailPattern.format)}`, ...off.emailPattern.samples.map(sample => `- ${cell(sample)}`));
  }
  if (extras.cves?.length) {
    lines.push("", "## CVE priority (EPSS, CVSS, CISA KEV)", "", ...extras.cves.map(item => `- ${describeCve(item)}${item.summary ? `: ${cell(item.summary)}` : ""}`));
  }
  if (results?.certificates?.names.length) {
    lines.push("", "## Subdomains seen in certificate logs", "", ...results.certificates.names.map(name => `- ${cell(name)}`));
  }
  if (extras.exposure?.length) {
    lines.push("", "## Exposure (Shodan InternetDB)", "", ...extras.exposure.map(host =>
      `- ${cell(host.address)}${host.names?.length ? ` (${host.names.map(cell).join(", ")})` : ""}: ${host.status === "ok"
        ? `ports ${host.ports.join(", ") || "none"}; CVEs ${host.vulns.join(", ") || "none"}` : host.status === "none" ? "no data" : "lookup unavailable"}`));
  }
  return lines.join("\n") + "\n";
}

export function redReportJson(
  subject: string, assessment: RedAssessment, results: ReconResults | undefined, extras: RedExtras, at: string, changes?: RedChanges | null,
): string {
  return JSON.stringify({
    tool: "Globe Red Team Recon",
    version: 2,
    notice: "Passive public lookups only. Authorized assessments only.",
    subject,
    generatedAt: at,
    summary: assessment.summary,
    findings: assessment.findings.map(item => ({ ...item, attack: item.technique ? ATTACK_TECHNIQUES[item.technique] ?? null : null })),
    attack: assessment.tactics.map(group => ({ tactic: group.tactic, techniques: group.techniques.map(t => ({ id: t.id, name: t.name, findings: t.findings.map(f => f.id) })) })),
    attackPaths: assessment.attackPaths,
    offense: extras.offense ?? null,
    mail: assessment.mail,
    tech: assessment.tech,
    changes: changes ?? null,
    subdomains: results?.certificates?.names ?? [],
    exposure: extras.exposure ?? null,
    cves: extras.cves ?? null,
    takeover: extras.takeover ?? null,
    headers: extras.headers ?? null,
    wellKnown: extras.wellKnown ?? null,
    limited: extras.limited ?? false,
  }, null, 2) + "\n";
}

export function redReportResponse(
  format: "md" | "json", subject: string, assessment: RedAssessment, results: ReconResults | undefined, extras: RedExtras,
  applySecurityHeaders: (headers: Headers) => void, changes?: RedChanges | null,
): Response {
  const at = new Date().toISOString();
  const safe = subject.replace(/[^a-z0-9.-]/gi, "_").slice(0, 80);
  const headers = new Headers({
    "content-type": format === "md" ? "text/markdown; charset=utf-8" : "application/json; charset=utf-8",
    "content-disposition": `attachment; filename="red-team-recon-${safe}.${format}"`,
    "cache-control": "private, no-store",
    "x-content-type-options": "nosniff",
    "content-security-policy": "default-src 'none'; sandbox",
  });
  applySecurityHeaders(headers);
  return new Response(
    format === "md" ? redReportMarkdown(subject, assessment, results, extras, at, changes) : redReportJson(subject, assessment, results, extras, at, changes),
    { headers },
  );
}

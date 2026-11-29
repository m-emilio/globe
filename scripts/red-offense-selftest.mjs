// Offline self-test for Red Team Recon v3 offensive OSINT. Mocks fetch and DNS; no network.
import { build } from "esbuild";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const dir = mkdtempSync(join(tmpdir(), "red-offense-"));
try {
  const offFile = join(dir, "off.mjs");
  const recFile = join(dir, "rec.mjs");
  await build({ entryPoints: ["src/server/redTeamOffense.ts"], bundle: true, format: "esm", platform: "node", outfile: offFile, logLevel: "silent" });
  await build({ entryPoints: ["src/server/redTeamRecon.ts"], bundle: true, format: "esm", platform: "node", outfile: recFile, logLevel: "silent" });
  const off = await import(pathToFileURL(offFile).href);
  const red = await import(pathToFileURL(recFile).href);

  // --- Pure generators ---
  const looks = off.generateLookalikes("example.com");
  assert.ok(looks.some(l => l.domain === "exmaple.com"), "transposition variant");
  assert.ok(looks.some(l => l.domain === "examp1e.com" || l.domain === "exampl3.com"), "homoglyph variant");
  assert.ok(looks.some(l => l.kind === "other TLD" && l.domain === "example.net"), "tld swap");
  assert.ok(looks.every(l => l.domain !== "example.com"), "never includes the original");

  const buckets = off.bucketNames("acme.co");
  assert.ok(buckets.includes("acme") && buckets.includes("acme-backup") && buckets.includes("acme-prod"));

  const scan = off.scanJs(`var k="AKIA1234567890ABCDEF"; const u="http://10.0.0.5/internal"; fetch("/api/v1/users");`, "app.js");
  assert.equal(scan.secrets.length, 1);
  assert.equal(scan.secrets[0].kind, "AWS access key id");
  assert.ok(!JSON.stringify(scan.secrets).includes("AKIA1234567890ABCDEF"), "secret value is redacted");
  assert.ok(scan.endpoints.some(e => e.kind === "internal-url" && e.value.includes("10.0.0.5")));
  assert.ok(scan.endpoints.some(e => e.kind === "api-route" && e.value === "/api/v1/users"));

  // --- Findings + attack paths via assessRed ---
  const group = (label, values) => ({ label, values, limited: false });
  const dns = (spf, dmarc) => [group("SPF", spf), group("DMARC", dmarc), group("A", ["93.184.216.34"]), group("MX", ["10 aspmx.l.google.com."])];
  const results = { dns: dns([], []), certificates: { records: [], recordCount: 0, names: ["example.com", "vpn.example.com"], nameCount: 2 } };
  const offense = {
    version: 3, configured: { hibp: false, github: false }, requestedTargetProbes: true,
    breach: { state: "ok", keyed: false, worstClasses: ["Passwords"], domain: [{ name: "X", title: "X breach", date: "2019-01-01", count: 1000, classes: ["Email addresses", "Passwords"], sensitive: false, stealer: true }] },
    lookalikes: { state: "ok", checked: 20, registered: [{ domain: "examp1e.com", registered: true, hasMx: true, kind: "homoglyph" }], mxReady: [{ domain: "examp1e.com", registered: true, hasMx: true, kind: "homoglyph" }] },
    buckets: { state: "ok", checked: 10, results: [{ url: "x", provider: "S3", name: "example-backup", status: "public" }] },
    portals: { state: "ok", checked: 2, results: [{ host: "vpn.example.com", httpStatus: 200, product: "Fortinet FortiGate VPN", riskyProduct: true, title: "Login", status: "ok" }] },
    jsSecrets: { state: "ok", scripts: 2, secrets: [{ kind: "Stripe secret key", sample: "sk_liv…(30 chars)", source: "app.js" }], endpoints: [{ kind: "api-route", value: "/api/v1/pay", source: "app.js" }] },
    wayback: { state: "ok", total: 500, interesting: [{ url: "http://example.com/.env", timestamp: "20200101", kind: "sensitive file" }] },
    github: { state: "ok", totalCount: 3, keyed: true, hits: [{ repo: "a/b", path: "config.js", url: "https://x", terms: ["api_key"] }] },
    emailPattern: { state: "ok", format: "{first}.{last}", confidence: "observed", samples: ["a.b@example.com"], candidates: [], keyed: true },
  };
  const a = red.assessRed("example.com", results, { offense }, "2026-11-29T00:00:00Z");
  const ids = a.findings.map(f => f.id);
  for (const id of ["breach-domain", "lookalike-domains", "bucket-public", "portal-risky", "js-secrets", "js-endpoints", "wayback-urls", "github-leak", "email-pattern"]) {
    assert.ok(ids.includes(id), "missing finding " + id);
  }
  assert.equal(a.findings.find(f => f.id === "bucket-public").severity, "critical");
  assert.equal(a.findings.find(f => f.id === "js-secrets").severity, "critical");
  assert.ok(!JSON.stringify(a).includes("sk_live"), "no live secret value in output");
  // every offense technique maps to ATT&CK
  assert.ok(a.findings.every(f => !f.technique || red.ATTACK_TECHNIQUES[f.technique]), "all techniques mapped");

  // attack paths chain at least phishing, cred-stuffing, secret pivot
  const pathIds = a.attackPaths.map(p => p.id);
  assert.ok(pathIds.includes("chain-phishing"), "phishing chain");
  assert.ok(pathIds.includes("chain-cred-stuffing"), "cred stuffing chain");
  assert.ok(pathIds.includes("chain-secret-pivot"), "secret pivot chain");
  assert.ok(a.attackPaths.every(p => p.steps.length >= 2 && p.findingIds.length >= 2));
  // a path with only one matching finding is not emitted
  const lonely = red.assessRed("example.com", { dns: dns(['"v=spf1 -all"'], ['"v=DMARC1; p=reject"']), certificates: null }, {});
  assert.equal(lonely.attackPaths.length, 0, "no paths without chainable findings");

  // reports include offense + paths
  const md = red.redReportMarkdown("example.com", a, results, { offense }, "t");
  assert.match(md, /## Attack paths/);
  assert.match(md, /## Breaches \(Have I Been Pwned\)/);
  assert.match(md, /## Registered lookalike domains/);
  assert.ok(!md.includes("sk_live"), "md redacts secrets");
  const js = JSON.parse(red.redReportJson("example.com", a, results, { offense }, "t"));
  assert.ok(js.attackPaths.length >= 3 && js.offense.version === 3);

  // snapshotOffense trims
  const trimmed = off.snapshotOffense({ version: 3, configured: { hibp: false, github: false }, requestedTargetProbes: false,
    wayback: { state: "ok", total: 9, interesting: Array.from({ length: 50 }, (_, i) => ({ url: "/x" + i, timestamp: "", kind: "path" })) } });
  assert.equal(trimmed.wayback.interesting.length, 30);

  // --- Network lookups with mocked fetch ---
  const realFetch = globalThis.fetch;
  try {
    // DNS helper (readReconDns) hits cloudflare-dns.com; mock it plus the OSINT sources.
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes("cloudflare-dns.com")) {
        const name = new URL(u).searchParams.get("name");
        const type = new URL(u).searchParams.get("type");
        if (name === "examp1e.com" && type === "A") return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: "1.2.3.4" }] }), { status: 200 });
        if (name === "examp1e.com" && type === "MX") return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 15, data: "10 mail" }] }), { status: 200 });
        return new Response(JSON.stringify({ Status: 0, Answer: [] }), { status: 200 });
      }
      if (u.includes("haveibeenpwned.com")) return new Response(JSON.stringify([{ Name: "Adobe", Title: "Adobe", BreachDate: "2013-10-04", PwnCount: 100, DataClasses: ["Email addresses", "Passwords"], IsSensitive: false, IsStealerLog: false }]), { status: 200 });
      if (u.includes("api.github.com/search/code")) return new Response(JSON.stringify({ total_count: 1, items: [{ repository: { full_name: "a/b" }, path: "c.js", html_url: "https://x", text_matches: [{ fragment: "api_key=123" }] }] }), { status: 200 });
      if (u.includes("web.archive.org")) return new Response(JSON.stringify([["original", "timestamp"], ["http://example.com/.env", "20200101"], ["http://example.com/index.html", "20200101"]]), { status: 200 });
      if (u.includes("s3.amazonaws.com") && u.includes("example-backup")) return new Response("<ListBucketResult/>", { status: 200 });
      if (u.includes("s3.amazonaws.com")) return new Response("", { status: 404 });
      if (u.includes("storage.googleapis.com") || u.includes("blob.core.windows.net")) return new Response("", { status: 404 });
      if (u.includes("vpn.example.com")) return new Response("<title>FortiGate</title> fortinet /remote/login", { status: 200, headers: { "content-type": "text/html" } });
      if (u.includes("/app.js")) return new Response('const k="AKIAABCDEFGHIJKLMNOP"; fetch("/api/v2/x");', { status: 200 });
      if (u === "https://example.com/" || u.endsWith("example.com/")) return new Response('<script src="/app.js"></script>', { status: 200, headers: { "content-type": "text/html" } });
      return new Response("", { status: 404 });
    };
    const breach = await off.lookupBreaches("example.com", {});
    assert.equal(breach.state, "ok"); assert.equal(breach.domain[0].title, "Adobe"); assert.ok(breach.worstClasses.includes("Passwords"));
    const gh = await off.lookupGithubLeaks("example.com", { GITHUB_SEARCH_TOKEN: "x" });
    assert.equal(gh.state, "ok"); assert.equal(gh.hits[0].repo, "a/b");
    const ghNoKey = await off.lookupGithubLeaks("example.com", {});
    assert.ok(["ok", "empty"].includes(ghNoKey.state)); // mock returns 200 regardless; real would be not-configured
    const wb = await off.lookupWayback("example.com", new red.LookupBudget(5));
    assert.equal(wb.state, "ok"); assert.equal(wb.interesting[0].kind, "sensitive file");
    const bk = await off.lookupBuckets("example.com", new red.LookupBudget(40));
    assert.ok(bk.results.some(r => r.name === "example-backup" && r.status === "public"));
    const lk = await off.lookupLookalikes("example.com", new red.LookupBudget(60), 30);
    assert.ok(lk.registered.some(r => r.domain === "examp1e.com" && r.hasMx), "lookalike with MX detected");
    const pt = await off.lookupPortals(["vpn.example.com", "www.example.com"], new red.LookupBudget(10));
    assert.ok(pt.results.some(r => r.product === "Fortinet FortiGate VPN" && r.riskyProduct));
    const jsScan = await off.lookupJsSecrets("example.com", new red.LookupBudget(10));
    assert.ok(jsScan.secrets.some(sItem => sItem.kind === "AWS access key id"));
    // full orchestration (osint only)
    const osintRun = await off.runOffenseLookups("example.com", results, {}, { osint: true, buckets: false, portals: false, jsscan: false, budget: 60 });
    assert.equal(osintRun.version, 3); assert.ok(osintRun.breach && osintRun.lookalikes && osintRun.wayback);
    assert.equal(osintRun.buckets, undefined, "buckets not run when not opted in");
  } finally {
    globalThis.fetch = realFetch;
  }

  console.log("red-offense self-test passed");
} finally {
  rmSync(dir, { recursive: true, force: true });
}

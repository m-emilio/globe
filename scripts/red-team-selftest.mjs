// Offline self-test for Red Team Recon scoring (no network). Run with: npm run test:red
import { build } from "esbuild";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const dir = mkdtempSync(join(tmpdir(), "red-selftest-"));
try {
  const outfile = join(dir, "red.mjs");
  await build({ entryPoints: ["src/server/redTeamRecon.ts"], bundle: true, format: "esm", platform: "node", outfile, logLevel: "silent" });
  const red = await import(pathToFileURL(outfile).href);

  const group = (label, values) => ({ label, values, limited: false });
  const dns = (spf, dmarc, extra = []) => [group("SPF", spf), group("DMARC", dmarc), group("A", ["93.184.216.34"]), ...extra];
  const sev = (assessment, id) => assessment.findings.find(item => item.id === id)?.severity;
  const run = (results, extras = {}) => red.assessRed("example.com", results, extras, "2026-11-28T00:00:00Z");

  // Email spoofing scoring
  assert.equal(sev(run({ dns: dns([], []), certificates: null }), "email-spoofing"), "critical");
  assert.equal(sev(run({ dns: dns(['"v=spf1 -all"'], []), certificates: null }), "email-spoofing"), "high");
  assert.equal(sev(run({ dns: dns(['"v=spf1 +all"'], ['"v=DMARC1; p=reject"']), certificates: null }), "email-spoofing"), "critical");
  assert.equal(sev(run({ dns: dns(['"v=spf1 -all"'], ['"v=DMARC1; p=none"']), certificates: null }), "email-spoofing"), "medium");
  assert.equal(sev(run({ dns: dns(['"v=spf1 ~all"'], ['"v=DMARC1; p=quarantine"']), certificates: null }), "email-spoofing"), "low");
  assert.equal(sev(run({ dns: dns(['"v=spf1 -all"'], ['"v=DMARC1; p=reject"']), certificates: null }), "email-spoofing"), "info");
  assert.equal(sev(run({ dns: dns(['"v=spf1 -all"'], ['"v=DMARC1; p=reject; sp=none"']), certificates: null }), "email-spoofing"), "medium");
  assert.equal(sev(run({ dns: dns(['"v=spf1 -all"'], ['"v=DMARC1; p=reject; pct=50"']), certificates: null }), "email-spoofing"), "low");
  assert.equal(sev(run({ dns: [group("SPF", null), group("DMARC", null)], certificates: null }), "email-spoofing"), undefined);

  // Certificate-log findings
  const certificates = {
    records: [{ names: ["a.example.com"], issuer: "CA", issued: "2025-01-01", expires: "2026-01-01", revoked: false }],
    recordCount: 1, nameCount: 4,
    names: ["admin.example.com", "dev.example.com", "example.com", "www.example.com"],
  };
  const certAssessment = run({ dns: dns(['"v=spf1 -all"'], ['"v=DMARC1; p=reject"']), certificates });
  assert.equal(sev(certAssessment, "interesting-hosts"), "medium");
  assert.equal(sev(certAssessment, "cert-expired"), "medium");
  assert.equal(certAssessment.summary.subdomains, 4);

  // Exposure, takeover, headers
  const extras = {
    exposure: [
      { address: "203.0.113.10", status: "ok", ports: [22, 80, 3389], vulns: ["CVE-2021-44228"], hostnames: [], tags: [] },
      { address: "203.0.113.11", status: "ok", ports: [80, 443], vulns: [], hostnames: [], tags: ["cdn"] },
      { address: "203.0.113.12", status: "unavailable", ports: [], vulns: [], hostnames: [], tags: [] },
    ],
    takeover: { checked: 3, hints: [
      { name: "old.example.com", target: "x.github.io", service: "GitHub Pages", state: "dangling" },
      { name: "gone.example.com", target: "nowhere.example.net", service: null, state: "dangling" },
      { name: "docs.example.com", target: "y.readme.io", service: "Readme", state: "delegated" },
    ] },
    headers: { status: "ok", httpStatus: 200, missing: ["Strict-Transport-Security"], weak: [], disclosure: ["server: nginx/1.18.0"], downgrade: true },
  };
  const full = run({ dns: dns(['"v=spf1 -all"'], ['"v=DMARC1; p=reject"']), certificates: null }, extras);
  assert.equal(sev(full, "ports-203.0.113.10"), "high");
  assert.equal(sev(full, "cves-203.0.113.10"), "medium");
  assert.equal(sev(full, "ports-203.0.113.11"), "info");
  assert.equal(sev(full, "takeover-old.example.com"), "high");
  assert.equal(sev(full, "takeover-gone.example.com"), "medium");
  assert.equal(sev(full, "takeover-delegated"), "info");
  assert.equal(sev(full, "headers-missing"), "medium");
  assert.equal(sev(full, "headers-downgrade"), "medium");
  assert.equal(sev(full, "headers-disclosure"), "low");
  assert.equal(full.summary.openPorts, 5);
  assert.equal(full.summary.cves, 1);
  assert.equal(full.summary.takeoverCandidates, 2);
  assert.equal(full.summary.worst, "high");
  assert.ok(full.entryPoints.every(item => item.severity !== "info"));
  assert.deepEqual(full.findings.map(item => item.severity), [...full.findings.map(item => item.severity)].sort((a, b) => red.SEVERITIES.indexOf(a) - red.SEVERITIES.indexOf(b)));
  assert.equal(run({ dns: dns(['"v=spf1 -all"'], ['"v=DMARC1; p=reject"']), certificates: null }, { headers: { status: "unreachable" } }).findings.some(item => item.id === "headers-unreachable"), true);

  // Exposure targets keep public addresses only, capped at three
  assert.deepEqual(red.exposureTargets([group("A", ["93.184.216.34", "10.0.0.1", "93.184.216.35", "93.184.216.36", "93.184.216.37"])]).length, 3);
  assert.deepEqual(red.exposureTargets([group("A", ["10.0.0.1", "192.168.1.5"])]), []);

  // Reports
  const md = red.redReportMarkdown("example.com", full, undefined, extras, "2026-11-28T00:00:00Z");
  assert.match(md, /^# Red Team Recon report: example.com/);
  assert.match(md, /Dangling CNAME on old.example.com/);
  const json = JSON.parse(red.redReportJson("example.com", full, undefined, extras, "2026-11-28T00:00:00Z"));
  assert.equal(json.summary.cves, 1);
  assert.equal(json.findings.length, full.findings.length);
  const hostile = run({ dns: dns(['"v=spf1 -all"'], ['"v=DMARC1; p=none"']), certificates: null });
  hostile.findings[0].evidence = "a|b\n<script>";
  assert.ok(!red.redReportMarkdown("x.com", hostile, undefined, {}, "t").includes("<script>"));

  // v2: CVE intelligence ranks by real exploitability
  const kevIntel = { id: "CVE-2021-44228", cvss: 10, epss: 0.97, kev: true, summary: "Log4Shell" };
  assert.equal(red.cveSeverity(kevIntel), "critical");
  assert.equal(red.cveSeverity({ id: "CVE-2020-0001", cvss: 7.5, epss: 0.01, kev: false, summary: null }), "high");
  assert.equal(red.cveSeverity({ id: "CVE-2020-0002", cvss: 5, epss: 0.001, kev: false, summary: null }), "medium");
  assert.equal(red.cveSeverity(undefined), "medium");
  assert.deepEqual(red.rankCves([
    { id: "CVE-2020-0002", cvss: 9.8, epss: 0.01, kev: false, summary: null },
    { id: "CVE-2020-0001", cvss: 5, epss: 0.2, kev: false, summary: null },
    { id: "CVE-2019-0003", cvss: 4, epss: 0.001, kev: true, summary: null },
  ]).map(item => item.id), ["CVE-2019-0003", "CVE-2020-0001", "CVE-2020-0002"]);
  const withIntel = run({ dns: dns(['"v=spf1 -all"'], ['"v=DMARC1; p=reject"']), certificates: null }, { ...extras, cves: [kevIntel] });
  assert.equal(sev(withIntel, "cves-203.0.113.10"), "critical");
  assert.equal(withIntel.summary.kev, 1);
  assert.match(withIntel.findings.find(item => item.id === "cves-203.0.113.10").title, /1 known exploited/);

  // v2: score, grade and ATT&CK grouping
  assert.deepEqual(red.riskScore([]), { score: 100, grade: "A" });
  assert.deepEqual(red.riskScore([{ severity: "critical" }, { severity: "high" }, { severity: "medium" }]), { score: 49, grade: "F" });
  assert.deepEqual(red.riskScore([{ severity: "medium" }, { severity: "low" }]), { score: 92, grade: "A" });
  assert.ok(withIntel.tactics.some(group => group.tactic === "Initial Access" && group.techniques.some(t => t.id === "T1190")));
  assert.ok(withIntel.tactics.some(group => group.tactic === "Resource Development"));
  assert.ok(withIntel.findings.every(item => !item.technique || red.ATTACK_TECHNIQUES[item.technique]), "every technique is mapped");
  assert.equal(red.attackUrl("T1584.001"), "https://attack.mitre.org/techniques/T1584/001/");
  assert.equal(red.attackUrl("javascript:alert(1)"), null);

  // v2: change tracking
  const before = { dns: dns(['"v=spf1 -all"'], ['"v=DMARC1; p=none"']), certificates: { ...certificates, names: ["example.com", "old.example.com"] } };
  const after = { dns: dns(['"v=spf1 -all"'], ['"v=DMARC1; p=reject"']), certificates: { ...certificates, names: ["example.com", "admin.example.com"] } };
  const prevExtras = { exposure: [{ address: "203.0.113.10", status: "ok", ports: [80], vulns: [], hostnames: [], tags: [] }] };
  const nextExtras = { exposure: [{ address: "203.0.113.10", status: "ok", ports: [80, 3389], vulns: ["CVE-2019-0708"], hostnames: [], tags: [] }] };
  const changes = red.compareRed(
    { assessment: red.assessRed("example.com", after, nextExtras, "2026-11-28T00:00:00Z"), extras: nextExtras, results: after },
    { assessment: red.assessRed("example.com", before, prevExtras, "2026-11-20T00:00:00Z"), extras: prevExtras, results: before, at: "2026-11-20T00:00:00Z" },
  );
  assert.deepEqual(changes.newPorts, ["203.0.113.10:3389"]);
  assert.deepEqual(changes.newCves, ["CVE-2019-0708"]);
  assert.deepEqual(changes.newSubdomains, ["admin.example.com"]);
  assert.deepEqual(changes.removedSubdomains, ["old.example.com"]);
  assert.ok(changes.newFindings.some(item => item.id === "cves-203.0.113.10"));
  assert.ok(changes.resolved.some(item => item.id === "email-spoofing") || changes.better.some(item => item.finding.id === "email-spoofing"));
  const noExposureBefore = red.compareRed(
    { assessment: red.assessRed("example.com", after, nextExtras), extras: nextExtras, results: after },
    { assessment: red.assessRed("example.com", before, {}), extras: {}, results: before, at: "2026-11-20T00:00:00Z" },
  );
  assert.equal(noExposureBefore.comparableExposure, false);
  assert.ok(!noExposureBefore.newFindings.some(item => item.id.startsWith("ports-")), "exposure findings are not 'new' when the old snapshot had no exposure data");

  // v2: well-known files, mail provider, tech fingerprint, subdomain priority, budget, snapshot trimming
  assert.deepEqual(red.parseRobots("User-agent: *\nDisallow: /admin/\nDisallow: /images/\nDisallow: /backup.sql\nDisallow: /\n"), ["/admin/", "/backup.sql"]);
  assert.equal(red.parseSecurityTxt("Contact: https://example.com/security\nExpires: 2020-01-01T00:00:00Z\n", Date.parse("2026-11-28")).securityTxt, "expired");
  assert.equal(red.parseSecurityTxt("Contact: https://example.com/report\nExpires: 2030-01-01T00:00:00Z\n", Date.parse("2026-11-28")).securityTxt, "present");
  const wk = run({ dns: dns(['"v=spf1 -all"'], ['"v=DMARC1; p=reject"']), certificates: null }, { wellKnown: { securityTxt: "missing", securityExpires: null, securityContact: false, robots: "present", sensitivePaths: ["/admin/"] } });
  assert.equal(sev(wk, "robots-sensitive"), "low");
  assert.equal(sev(wk, "securitytxt-missing"), "info");
  assert.equal(red.mailProfile([group("MX", ["1 aspmx.l.google.com.", "5 alt1.aspmx.l.google.com."])]).provider, "Google Workspace");
  assert.equal(red.mailProfile([group("MX", ["0 example-com.mail.protection.outlook.com."])]).provider, "Microsoft 365");
  assert.equal(red.mailProfile([group("MX", ["0 ."])]).acceptsMail, false);
  assert.equal(red.mailProfile([group("MX", null)]).provider, null);
  const tech = red.fingerprintHeaders(new Headers({ server: "nginx/1.18.0", "x-powered-by": "PHP/8.1", "cf-ray": "abc", "set-cookie": "PHPSESSID=1; path=/" }));
  assert.ok(tech.includes("nginx") && tech.includes("PHP") && tech.includes("Cloudflare"));
  assert.deepEqual(red.pickSubdomains("example.com", ["*.example.com", "example.com", "www.example.com", "a.example.com", "dev.example.com", "vpn.example.com"], 2), ["vpn.example.com", "dev.example.com"]);
  const budget = new red.LookupBudget(2);
  assert.equal(budget.take(), true); assert.equal(budget.take(2), false); assert.equal(budget.limited, true); assert.equal(budget.left, 1);
  const big = red.snapshotExtras({ exposure: Array.from({ length: 12 }, (_, i) => ({ address: "203.0.113." + i, status: "ok", ports: Array.from({ length: 60 }, (_, p) => p + 1), vulns: [], hostnames: [], tags: [] })) });
  assert.equal(big.exposure.length, 8); assert.equal(big.exposure[0].ports.length, 40);

  // v2 reports carry grade, ATT&CK and changes
  const md2 = red.redReportMarkdown("example.com", withIntel, undefined, { ...extras, cves: [kevIntel] }, "t", changes);
  assert.match(md2, /Risk grade: [A-F] \(\d+\/100\)/);
  assert.match(md2, /## MITRE ATT&CK mapping/);
  assert.match(md2, /## Changes since/);
  assert.match(md2, /CVE-2021-44228 · CISA KEV · EPSS 97\.0% · CVSS 10\.0/);
  const json2 = JSON.parse(red.redReportJson("example.com", withIntel, undefined, extras, "t", changes));
  assert.equal(json2.version, 2); assert.ok(json2.attack.length > 0); assert.ok(json2.changes.newPorts.length === 1);

  // Same CVE list on two addresses of one server is one finding
  const dual = run(undefined, { exposure: [
    { address: "2001:db8::7", status: "ok", ports: [80], vulns: ["CVE-2021-44790"], hostnames: [], tags: [] },
    { address: "198.51.100.7", status: "ok", ports: [80], vulns: ["CVE-2021-44790"], hostnames: [], tags: [] },
  ] });
  assert.equal(dual.findings.filter(item => item.category === "Known CVEs").length, 1);
  assert.match(dual.findings.find(item => item.category === "Known CVEs").title, /^2001:db8::7 \+ 198\.51\.100\.7: 1 CVE reported/);

  // v2: CVE source fallbacks with a mocked fetch (no network)
  const realFetch = globalThis.fetch;
  try {
    const calls = [];
    globalThis.fetch = async (url) => {
      calls.push(String(url));
      if (String(url).includes("api.first.org")) return new Response("down", { status: 503 });
      if (String(url).includes("cvedb.shodan.io")) return new Response("down", { status: 503 });
      if (String(url).includes("cisa.gov")) return new Response("blocked", { status: 403 });
      if (String(url).includes("raw.githubusercontent.com")) return new Response(JSON.stringify({ vulnerabilities: [{ cveID: "CVE-2019-0708" }] }), { status: 200 });
      return new Response("", { status: 404 });
    };
    const fallback = await red.lookupCveIntel(["CVE-2019-0708", "CVE-2020-0001"], new red.LookupBudget(10));
    assert.equal(fallback, null, "no EPSS or CVSS source answered");
    assert.ok(calls.some(url => url.includes("raw.githubusercontent.com")), "KEV mirror tried after CISA failed");
    globalThis.fetch = async (url) => {
      if (String(url).includes("api.first.org")) return new Response(JSON.stringify({ data: [{ cve: "CVE-2019-0708", epss: "0.94" }, { cve: "CVE-2020-0001", epss: "0.002" }] }), { status: 200 });
      if (String(url).includes("cvedb.shodan.io/cve/CVE-2019-0708")) return new Response(JSON.stringify({ cvss_v3: 9.8, kev: true, summary: "BlueKeep" }), { status: 200 });
      if (String(url).includes("cvedb.shodan.io")) return new Response(JSON.stringify({ cvss: 5.3, kev: false }), { status: 200 });
      return new Response("", { status: 404 });
    };
    const ranked = await red.lookupCveIntel(["CVE-2020-0001", "CVE-2019-0708"], new red.LookupBudget(10));
    assert.equal(ranked[0].id, "CVE-2019-0708"); assert.equal(ranked[0].kev, true); assert.equal(ranked[0].cvss, 9.8); assert.equal(ranked[0].epss, 0.94);
    const tight = new red.LookupBudget(1);
    const partial = await red.lookupCveIntel(["CVE-2020-0001", "CVE-2019-0708"], tight);
    assert.equal(partial[0].epss, 0.94); assert.equal(tight.limited, true);
    globalThis.fetch = async (url) => String(url).endsWith("/robots.txt")
      ? new Response("Disallow: /.git/\nDisallow: /wp-admin/\n", { status: 200, headers: { "content-type": "text/plain" } })
      : new Response("<html>not found</html>", { status: 200, headers: { "content-type": "text/html" } });
    const known = await red.inspectWellKnown("example.com");
    assert.equal(known.securityTxt, "missing", "an HTML soft-404 is not a security.txt");
    assert.deepEqual(known.sensitivePaths, ["/.git/", "/wp-admin/"]);
  } finally {
    globalThis.fetch = realFetch;
  }
  console.log("red-team self-test passed");
} finally {
  rmSync(dir, { recursive: true, force: true });
}

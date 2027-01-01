// Parser, detection rules, and ingest normalization. No network and no Durable Object.
import { build } from "esbuild";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const dir = mkdtempSync(join(tmpdir(), "siem-selftest-"));
try {
  const outfile = join(dir, "siem.mjs");
  await build({
    entryPoints: ["src/server/siemRules.ts"],
    bundle: true,
    format: "esm",
    platform: "node",
    outfile,
    logLevel: "silent",
  });
  const rules = await import(pathToFileURL(outfile).href);
  const eventFile = join(dir, "event.mjs");
  await build({
    entryPoints: ["src/server/siemEvent.ts"],
    bundle: true,
    format: "esm",
    platform: "node",
    outfile: eventFile,
    logLevel: "silent",
  });
  const events = await import(pathToFileURL(eventFile).href);
  const queryFile = join(dir, "query.mjs");
  await build({
    entryPoints: ["src/server/siemQuery.ts"],
    bundle: true,
    format: "esm",
    platform: "node",
    outfile: queryFile,
    logLevel: "silent",
  });
  const query = await import(pathToFileURL(queryFile).href);

  const parsed = query.parseSiemQuery('category:auth outcome:fail country:RU "failed login"');
  assert.deepEqual(parsed.errors, []);
  assert.equal(parsed.fields.length, 3);
  assert.equal(parsed.fields[0].field, "category");
  assert.equal(parsed.fields[2].value, "RU");
  assert.deepEqual(parsed.text, ["failed login"]);
  const bad = query.parseSiemQuery("password:hunter2");
  assert.equal(bad.fields.length, 0);
  assert.match(bad.errors[0], /Unknown field/);
  assert.equal(query.siemColumn("path"), "path");
  assert.equal(query.escapeLike("100%"), "100\\%");

  const address = "203.0.113.50";
  const secret = "sk_live_should_not_leak";
  const stored = events.normalizeSiemEvent({
    category: "auth",
    action: "login",
    outcome: "fail",
    status: 401,
    method: "POST",
    path: "/api/auth/login?token=" + secret + "&next=/" + address,
    network: address,
    account: "ab".repeat(32),
    country: "RU",
    ua: "chrome",
    detail: { code: "auth_failed", leak: secret, ip: address },
  });
  const dumped = JSON.stringify(stored);
  assert.equal(dumped.includes(address), false);
  assert.equal(dumped.includes(secret), false);
  assert.equal(stored.path, "/api/auth/login");
  assert.equal(stored.network, "");
  assert.equal(stored.account, "ab".repeat(32));
  assert.equal(stored.detail.code, "auth_failed");
  assert.equal(stored.detail.leak, undefined);
  assert.equal(events.uaFamily("Mozilla/5.0 Chrome/120.0"), "chrome");
  assert.equal(events.siemPath("/.env?x=1"), "/.env");

  const base = { count: 0, distinctAccounts: 0, distinctNetworks: 0, priorCountries: [], country: "" };
  assert.equal(rules.ruleHits("brute_force", { ...base, count: 7 }), false);
  assert.equal(rules.ruleHits("brute_force", { ...base, count: 8 }), true);
  assert.equal(rules.ruleHits("credential_stuffing", { ...base, distinctAccounts: 5 }), true);
  assert.equal(rules.ruleHits("distributed_account", { ...base, distinctNetworks: 3 }), false);
  assert.equal(rules.ruleHits("admin_new_country", { ...base, priorCountries: [], country: "US" }), false);
  assert.equal(rules.ruleHits("admin_new_country", { ...base, priorCountries: ["US"], country: "DE" }), true);
  assert.equal(rules.ruleHits("admin_new_country", { ...base, priorCountries: ["US"], country: "US" }), false);
  assert.equal(rules.ruleHits("error_spike", { ...base, count: 20 }), true);
  assert.equal(rules.ruleHits("stripe_signature", { ...base, count: 1 }), true);
  assert.deepEqual(rules.rulesForEvent({ category: "auth", outcome: "fail", action: "login", status: 401 }).slice(0, 2), ["brute_force", "credential_stuffing"]);
  assert.equal(rules.SIEM_RULES.length >= 9, true);

  const httpFile = join(dir, "http.mjs");
  await build({
    entryPoints: ["src/server/siemHttp.ts"],
    bundle: true,
    format: "esm",
    platform: "node",
    outfile: httpFile,
    logLevel: "silent",
  });
  const http = await import(pathToFileURL(httpFile).href);
  const tailRead = new Request("https://globe.example/api/admin/blue-team/tail?after=1");
  assert.equal(http.skipSiemAccessLog(tailRead, 200), true);
  assert.equal(http.skipSiemAccessLog(tailRead, 401), false);
  assert.equal(http.skipSiemAccessLog(new Request("https://globe.example/api/admin/blue-team/export"), 200), false);
  assert.equal(http.skipSiemAccessLog(new Request("https://globe.example/api/auth/me"), 200), false);

  const replayFile = join(dir, "replay.mjs");
  await build({
    entryPoints: ["src/server/siemReplay.ts"],
    bundle: true,
    format: "esm",
    platform: "node",
    outfile: replayFile,
    logLevel: "silent",
  });
  const replay = await import(pathToFileURL(replayFile).href);
  const pepper = "11".repeat(32);
  const fpA = "aa".repeat(32);
  const fpB = "bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb";
  const missingPepper = replay.parseReplay({ fingerprints: fpA }, {});
  assert.equal(missingPepper.ok, false);
  const badNet = replay.parseReplay({ networks: "203.0.113.9" }, { LOG_HASH_PEPPER: pepper });
  assert.equal(badNet.ok, false);
  const replayed = replay.parseReplay({
    mode: "both",
    fingerprints: fpA + "," + fpB,
    networks: "cc".repeat(32) + " " + "dd".repeat(32),
    paths: "/api/admin/blue-team/tail,/api/auth/login",
    categories: "http,auth",
    actions: "get,login",
    statuses: "200,401",
    countries: "us,de",
    methods: "GET,POST",
    count: 4,
    intervalMs: 10,
    pollCount: 16,
  }, { LOG_HASH_PEPPER: pepper });
  assert.equal(replayed.ok, true);
  assert.equal(replayed.plan.fingerprints.length, 2);
  assert.equal(replayed.plan.count, 4);
  const built = replay.buildReplayEvents(replayed.plan, { LOG_HASH_PEPPER: pepper }, 1_700_000_000_000);
  assert.equal(built.length, 4);
  assert.equal(built[0].detail.replay, "1");
  assert.equal(built[0].detail.fp, "aaaaaaaaaaaa");
  assert.equal(built[1].detail.fp, "bbbbbbbbbbbb");
  assert.notEqual(built[0].account, built[1].account);
  assert.equal(built[0].account.length, 64);
  assert.equal(built[0].network, "cc".repeat(32));
  assert.equal(built[1].path, "/api/auth/login");
  assert.equal(built[1].status, 401);
  assert.equal(built[1].country, "DE");
  assert.equal(JSON.stringify(built).includes(fpA), false);
  const capped = replay.parseReplay({ count: 99, pollCount: 99 }, { LOG_HASH_PEPPER: pepper });
  assert.equal(capped.plan.count, 24);
  assert.equal(capped.plan.pollCount, 20);
  const pollOnly = replay.parseReplay({ mode: "poll", count: 8 }, { LOG_HASH_PEPPER: pepper });
  assert.equal(replay.buildReplayEvents(pollOnly.plan, { LOG_HASH_PEPPER: pepper }).length, 0);

  console.log("siem self-test ok");
} finally {
  rmSync(dir, { recursive: true, force: true });
}

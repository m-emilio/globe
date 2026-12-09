// Offline self-test for Blue Team rules and the console page. No network.
import { build } from "esbuild";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const dir = mkdtempSync(join(tmpdir(), "blue-selftest-"));
const secret = "sk_live_should_never_appear_in_output";
const address = "203.0.113.10";
try {
  const modelFile = join(dir, "model.mjs");
  const pageFile = join(dir, "page.mjs");
  await build({
    entryPoints: ["src/server/blueTeamModel.ts"],
    bundle: true,
    format: "esm",
    platform: "node",
    outfile: modelFile,
    logLevel: "silent",
  });
  await build({
    entryPoints: ["src/server/blueTeamPage.ts"],
    bundle: true,
    format: "esm",
    platform: "node",
    outfile: pageFile,
    logLevel: "silent",
  });
  const blue = await import(pathToFileURL(modelFile).href);
  const page = await import(pathToFileURL(pageFile).href);
  const wrangler = JSON.parse(readFileSync("wrangler.json", "utf8"));
  assert.equal(blue.WORKER_COMPATIBILITY_DATE, wrangler.compatibility_date);

  assert.equal(blue.classifyProbe("/.env"), "env");
  assert.equal(blue.classifyProbe("/.env.backup"), "env");
  assert.equal(blue.classifyProbe("/wp-admin/install.php"), "wordpress");
  assert.equal(blue.classifyProbe("/assets/app.js.map"), "sourcemap");
  assert.equal(blue.classifyProbe("/"), null);
  assert.equal(blue.classifyProbe("/api/auth/login"), null);

  const authKey = blue.parseSensitiveLimitKey("auth:login:" + address);
  assert.equal(authKey.channel, "auth");
  assert.equal(authKey.ip, address);
  assert.equal(blue.parseSensitiveLimitKey("preview:comtrade:" + address), null);
  assert.equal(blue.parseSensitiveLimitKey("admin:elevate:user-1").channel, "elevate");
  assert.equal(blue.parseSensitiveLimitKey("admin:elevate:user-1").ip, "");
  assert.equal(blue.parseSensitiveLimitKey("admin:" + address).channel, "admin");

  const dirty = blue.sanitizeDefenseSignal({
    at: 1_700_000_000_000,
    kind: "probe",
    status: 404,
    path: "/.env",
    network: address,
  });
  assert.equal(dirty.network, "");
  assert.equal(JSON.stringify(dirty).includes(address), false);
  assert.equal(blue.sanitizeDefenseSignal({
    at: 1, kind: "limiter", status: 429, path: "AUTH_LIMITER", network: "a".repeat(64),
  }).network, "a".repeat(64));
  assert.equal(blue.sanitizeDefenseSignal({
    at: 1, kind: "probe", status: 404, path: address, network: "",
  }), null);

  const now = Date.parse("2026-12-08T00:00:00Z");
  const groups = blue.groupDefenseEvents([
    { at: now - 60_000, kind: "auth_failure", path: "login", network: "ab".repeat(32), status: 401 },
    { at: now - 30_000, kind: "auth_failure", path: "login", network: "ab".repeat(32), status: 401 },
    { at: now - 30_000, kind: "probe", path: "/.env", network: "cd".repeat(32), status: 404 },
  ], now);
  assert.equal(groups.length, 2);
  assert.equal(groups.find((group) => group.kind === "auth_failure").count, 2);
  assert.equal(JSON.stringify(groups).includes(address), false);

  const young = blue.compatibilityPosture(Date.parse("2025-06-01T00:00:00Z"));
  assert.equal(young.status, "pass");
  const old = blue.compatibilityPosture(Date.parse("2026-12-08T00:00:00Z"));
  assert.equal(old.status, "review");
  assert.match(old.evidence, /2025-04-01/);

  assert.equal(blue.hostExposure("globe.federalkey.workers.dev").status, "review");
  assert.equal(blue.hostExposure("globe.example").status, "pass");
  assert.equal(blue.secretState("LOG_HASH_PEPPER", secret), "malformed");
  assert.equal(blue.secretState("LOG_HASH_PEPPER", "ab".repeat(32)), "set");
  assert.equal(blue.secretState("STRIPE_SECRET_KEY", secret), "set");
  const inventory = blue.inventoryFindings(
    blue.bindingReport({ BILLING_KV: {}, ASSETS: {}, Globe: {}, MARKET_ORDERS: {}, PURPLE_TEAM_HOSTS: {}, PURPLE_TEAM_DIRECTORY: {} }),
    blue.secretReport({ STRIPE_SECRET_KEY: secret, LOG_HASH_PEPPER: "ab".repeat(32) }),
  );
  const inventoryText = JSON.stringify(inventory);
  assert.equal(inventoryText.includes(secret), false);
  assert.match(inventoryText, /STRIPE_SECRET_KEY set/);
  assert.match(inventoryText, /AUTH_LIMITER not bound/);

  const note = blue.ownWorkerHeaderNote("headers-missing", {
    csp: true, hsts: true, xfo: true, nosniff: true, disclosure: [],
  });
  assert.match(note, /This Worker's own response includes HSTS/);

  const response = page.blueTeamPage({
    checkedAt: "2026-12-08T00:00:00.000Z",
    pepper: "set",
    posture: inventory,
    live: { csp: true, hsts: true, xfo: true, nosniff: true, disclosure: [] },
    groups: [],
    audits: [],
    recon: [],
    holds: [],
  }, () => {});
  const body = await response.text();
  assert.match(body, /Blue Team/);
  assert.match(body, /No auth failures, limiter denials, or probe requests are retained/);
  assert.match(body, /<script src="\/blue-team\.js\?v=1"><\/script>/);
  assert.equal(body.includes("onclick="), false);
  assert.equal(body.includes(secret), false);
  assert.equal(body.includes(address), false);
  assert.match(response.headers.get("content-security-policy") ?? "", /script-src 'self'/);
  assert.match(response.headers.get("content-security-policy") ?? "", /script-src-attr 'none'/);

  console.log("blue team self-test ok");
} finally {
  rmSync(dir, { recursive: true, force: true });
}

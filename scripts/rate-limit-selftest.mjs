import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { build } from "esbuild";

const bundled = await build({
  entryPoints: ["src/server/sensitiveRateLimit.ts"],
  platform: "node",
  format: "esm",
  bundle: true,
  write: false,
});
const limiter = await import(
  "data:text/javascript;base64," + Buffer.from(bundled.outputFiles[0].text).toString("base64")
);

const {
  SENSITIVE_LIMITS,
  SENSITIVE_RETRY_AFTER_SECONDS,
  authLimitAction,
  enforceSensitiveLimit,
  isElevatePath,
  isSensitiveAdminPath,
  rateLimitClientIp,
  sensitiveLimitKey,
} = limiter;

const wrangler = JSON.parse(readFileSync("wrangler.json", "utf8"));
assert.equal(wrangler.ratelimits.length, 3);
const seenIds = new Set();
for (const binding of wrangler.ratelimits) {
  assert.ok(SENSITIVE_LIMITS[binding.name], binding.name);
  assert.equal(binding.simple.limit, SENSITIVE_LIMITS[binding.name].limit);
  assert.equal(binding.simple.period, SENSITIVE_LIMITS[binding.name].period);
  assert.equal(binding.simple.period, SENSITIVE_RETRY_AFTER_SECONDS);
  assert.match(binding.namespace_id, /^[1-9][0-9]*$/);
  assert.equal(seenIds.has(binding.namespace_id), false);
  seenIds.add(binding.namespace_id);
}

assert.equal(authLimitAction("/api/auth/register"), "register");
assert.equal(authLimitAction("/api/auth/pqc/login"), "login");
assert.equal(authLimitAction("/api/auth/lab/challenge"), "challenge");
assert.equal(authLimitAction("/api/auth/register-challenge"), "challenge");
assert.equal(authLimitAction("/api/auth/pqc/register-challenge"), "challenge");
assert.equal(authLimitAction("/api/auth/adopt-token"), "adopt");
assert.equal(authLimitAction("/api/auth/logout"), "logout");
assert.equal(authLimitAction("/api/auth/me"), null);
assert.equal(authLimitAction("/api/auth/other"), "auth");
assert.equal(authLimitAction("/api/comtrade-preview"), null);
assert.equal(isSensitiveAdminPath("/api/admin/users"), true);
assert.equal(isSensitiveAdminPath("/api/admin/elevate"), true);
assert.equal(isSensitiveAdminPath("/admin/purple-team/recon"), true);
assert.equal(isSensitiveAdminPath("/admin/red-team"), true);
assert.equal(isSensitiveAdminPath("/api/administrator"), false);
assert.equal(isSensitiveAdminPath("/api/comtrade-preview"), false);
assert.equal(isElevatePath("/api/admin/elevate"), true);
assert.equal(isElevatePath("/api/admin/elevate-challenge"), true);
assert.equal(isElevatePath("/api/admin/users"), false);

const forwarded = new Request("https://globe.example/api/auth/login", {
  headers: {
    "cf-connecting-ip": "203.0.113.9",
    "x-forwarded-for": "198.51.100.4",
    "x-real-ip": "198.51.100.8",
  },
});
assert.equal(rateLimitClientIp(forwarded), "203.0.113.9");
assert.equal(
  sensitiveLimitKey(["auth", "login"], rateLimitClientIp(forwarded)),
  "auth:login:203.0.113.9",
);

const fromCf = new Request("https://globe.example/api/auth/login");
Object.defineProperty(fromCf, "cf", { value: { clientIp: "2001:db8::10" } });
assert.equal(rateLimitClientIp(fromCf), "2001:db8::10");
assert.equal(rateLimitClientIp(new Request("https://globe.example/")), "unknown");
assert.equal(
  rateLimitClientIp(new Request("https://globe.example/", {
    headers: { "cf-connecting-ip": "x".repeat(65) },
  })),
  "unknown",
);

const keys = [];
const env = {
  AUTH_LIMITER: {
    async limit({ key }) {
      keys.push(key);
      return { success: true };
    },
  },
  BILLING_KV: {
    async get() {
      throw new Error("kv must not decide a sensitive request");
    },
  },
};
const allowed = await enforceSensitiveLimit(
  forwarded,
  env,
  "AUTH_LIMITER",
  ["auth", "login"],
);
assert.equal(allowed, null);
assert.deepEqual(keys, ["auth:login:203.0.113.9"]);

env.AUTH_LIMITER = {
  async limit() {
    return { success: false };
  },
};
const blocked = await enforceSensitiveLimit(forwarded, env, "AUTH_LIMITER", ["auth", "login"]);
assert.equal(blocked.status, 429);
assert.equal(blocked.headers.get("retry-after"), "60");
assert.equal(blocked.headers.get("cache-control"), "no-store");
const blockedBody = await blocked.json();
assert.deepEqual(blockedBody, {
  error: "rate_limited",
  message: "Too many requests. Try again shortly.",
});
assert.equal(JSON.stringify(blockedBody).includes("203.0.113.9"), false);
assert.equal(JSON.stringify(blockedBody).includes("AUTH_LIMITER"), false);

const stamped = await enforceSensitiveLimit(
  forwarded,
  env,
  "AUTH_LIMITER",
  ["auth", "login"],
  (headers) => headers.set("x-content-type-options", "nosniff"),
);
assert.equal(stamped.headers.get("x-content-type-options"), "nosniff");

const leaked = "limiter exploded: binding AUTH_LIMITER namespace 71001";
env.AUTH_LIMITER = {
  async limit() {
    throw new Error(leaked);
  },
};
const logs = [];
const originalLog = console.log;
console.log = (line) => logs.push(String(line));
let failed;
try {
  failed = await enforceSensitiveLimit(forwarded, env, "AUTH_LIMITER", ["auth", "login"]);
} finally {
  console.log = originalLog;
}
assert.equal(logs.length, 1);
assert.equal(logs[0].includes("203.0.113.9"), false);
assert.equal(logs[0].includes(leaked), false);
assert.equal(logs[0].includes("namespace"), false);
assert.equal(failed.status, 503);
assert.equal(failed.headers.get("retry-after"), "60");
const failedBody = await failed.json();
assert.deepEqual(Object.keys(failedBody).sort(), ["error", "message"]);
assert.equal(failedBody.error, "unavailable");
assert.equal(JSON.stringify(failedBody).includes(leaked), false);
assert.equal(JSON.stringify(failedBody).includes("AUTH_LIMITER"), false);
assert.equal(JSON.stringify(failedBody).includes("71001"), false);

console.log = () => {};
let missing;
try {
  missing = await enforceSensitiveLimit(forwarded, {}, "ADMIN_LIMITER", ["admin"]);
} finally {
  console.log = originalLog;
}
assert.equal(missing.status, 503);
assert.equal((await missing.json()).error, "unavailable");

env.AUTH_LIMITER = {
  async limit() {
    return { success: "yes" };
  },
};
console.log = () => {};
let malformed;
try {
  malformed = await enforceSensitiveLimit(forwarded, env, "AUTH_LIMITER", ["auth", "login"]);
} finally {
  console.log = originalLog;
}
assert.equal(malformed.status, 503);

const accountKey = sensitiveLimitKey(["priv", "elevate", "abc123"], "203.0.113.9");
assert.equal(accountKey, "priv:elevate:abc123:203.0.113.9");
assert.equal(sensitiveLimitKey(["auth", "login"], "198.51.100.4\nsecret"), "auth:login:198.51.100.4_secret");

function source(path) {
  return readFileSync(path, "utf8");
}
for (const path of ["src/server/labAuth.ts", "src/server/pqcAuth.ts", "src/server/admin.ts"]) {
  assert.equal(source(path).includes("rateLimitDurable"), false, path);
}
const index = source("src/server/index.ts");
for (const previewKey of ["preview:comtrade:", "preview:pulse:", "preview:unodc:", "preview:pki:", "preview:un:"]) {
  assert.equal(index.includes(previewKey), true, previewKey);
}
assert.equal(index.includes("rateLimitDurable"), true);
assert.equal(index.includes("rateLimitOrNull"), true);
assert.equal(index.includes("enforceSensitiveLimit"), true);
const auth = source("src/server/auth.ts");
assert.match(auth, /export async function rateLimitDurable/);
assert.match(auth, /catch \{\s*\/\/ Non-sensitive callers only[\s\S]*return null;/);
assert.equal(auth.includes("auth:login:${clientIp"), false);
assert.equal(auth.includes("auth:register:${clientIp"), false);

console.log("Sensitive rate limit checks passed");

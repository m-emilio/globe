/**
 * Fail-closed rate limits for credential, admin, and privilege routes.
 *
 * Uses the Workers Rate Limiting binding (`ratelimits` in wrangler.json).
 * Counters are per Cloudflare location and approximate: a burst can exceed
 * the configured threshold inside one location, and other locations keep
 * their own counts. That is still the edge control for this Worker, which
 * has no zone WAF.
 *
 * If the binding is missing, `limit()` throws, or the outcome is not a
 * boolean success flag, the request is rejected. There is no KV allow path.
 * Public preview routes do not use this module.
 */

/** Matches the `simple.period` values in wrangler.json. */
export const SENSITIVE_RETRY_AFTER_SECONDS = 60;

export const SENSITIVE_LIMITS = {
  AUTH_LIMITER: { limit: 10, period: 60 },
  ADMIN_LIMITER: { limit: 30, period: 60 },
  ELEVATE_LIMITER: { limit: 8, period: 60 },
} as const;

export type SensitiveLimiterName = keyof typeof SENSITIVE_LIMITS;

export type SensitiveLimitEnv = {
  AUTH_LIMITER?: RateLimit;
  ADMIN_LIMITER?: RateLimit;
  ELEVATE_LIMITER?: RateLimit;
};

export type SecurityHeaderWriter = (headers: Headers) => void;

const KEY_SAFE = /[^a-zA-Z0-9:._-]/g;

/**
 * Client IP for rate-limit keys. Cloudflare sets CF-Connecting-IP and
 * overwrites any client-supplied value. X-Forwarded-For is ignored.
 */
export function rateLimitClientIp(request: Request): string {
  const cf =
    request.headers.get("cf-connecting-ip")?.trim() ||
    (typeof request.cf?.clientIp === "string" ? request.cf.clientIp.trim() : "");
  if (cf && cf.length <= 64) return cf;
  return "unknown";
}

export function sensitiveLimitKey(parts: readonly string[], ip: string): string {
  return [...parts, ip]
    .map((part) => part.replace(KEY_SAFE, "_").slice(0, 80))
    .join(":")
    .slice(0, 220);
}

/**
 * Credential routes share one binding. OpenPGP, ML-DSA, and lab sign-in
 * for the same phase share a key so switching families does not multiply
 * the budget. `/api/auth/me` is omitted: the page polls it and it does not
 * mint a session.
 */
export function authLimitAction(pathname: string): string | null {
  if (pathname === "/api/auth/me") return null;
  if (!pathname.startsWith("/api/auth/")) return null;
  if (pathname.endsWith("/register")) return "register";
  if (pathname.endsWith("/challenge") || pathname.endsWith("/register-challenge")) return "challenge";
  if (pathname.endsWith("/login")) return "login";
  if (pathname === "/api/auth/adopt-token") return "adopt";
  if (pathname === "/api/auth/logout") return "logout";
  return "auth";
}

export function isSensitiveAdminPath(pathname: string): boolean {
  return pathname.startsWith("/api/admin/") || pathname.startsWith("/admin/");
}

export function isElevatePath(pathname: string): boolean {
  return pathname === "/api/admin/elevate" || pathname === "/api/admin/elevate-challenge";
}

function limitedResponse(
  status: 429 | 503,
  error: "rate_limited" | "unavailable",
  message: string,
  applySecurityHeaders?: SecurityHeaderWriter,
): Response {
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "retry-after": String(SENSITIVE_RETRY_AFTER_SECONDS),
  });
  applySecurityHeaders?.(headers);
  return new Response(JSON.stringify({ error, message }), { status, headers });
}

function overLimit(applySecurityHeaders?: SecurityHeaderWriter): Response {
  return limitedResponse(
    429,
    "rate_limited",
    "Too many requests. Try again shortly.",
    applySecurityHeaders,
  );
}

function unavailable(
  limiter: SensitiveLimiterName,
  applySecurityHeaders?: SecurityHeaderWriter,
): Response {
  // Fixed fields only. Do not log the key (it contains the client IP) or the thrown error.
  console.log(JSON.stringify({ event: "rate_limit_unavailable", limiter }));
  return limitedResponse(
    503,
    "unavailable",
    "Request could not be completed. Try again shortly.",
    applySecurityHeaders,
  );
}

/**
 * Count one sensitive request. Returns a response when the caller must stop.
 * `null` means the request is within the limit.
 */
export async function enforceSensitiveLimit(
  request: Request,
  env: SensitiveLimitEnv,
  limiter: SensitiveLimiterName,
  keyParts: readonly string[],
  applySecurityHeaders?: SecurityHeaderWriter,
): Promise<Response | null> {
  const binding = env[limiter];
  if (!binding || typeof binding.limit !== "function") {
    return unavailable(limiter, applySecurityHeaders);
  }
  const key = sensitiveLimitKey(keyParts, rateLimitClientIp(request));
  try {
    const outcome = await binding.limit({ key });
    if (outcome?.success === false) return overLimit(applySecurityHeaders);
    if (outcome?.success !== true) return unavailable(limiter, applySecurityHeaders);
    return null;
  } catch {
    return unavailable(limiter, applySecurityHeaders);
  }
}

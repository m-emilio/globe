/**
 * OpenPGP public-key auth for Cloudflare Workers (BILLING_KV).
 *
 * - Register: store validated **public** key only after a device signature over a
 *   fresh registration challenge (fingerprint = primary identity)
 * - Login: client proves possession by signing a challenge with a **device-local**
 *   private key (never uploaded). Server only verifies the signature.
 * - No account password. Passphrase is only the OpenPGP key passphrase if the
 *   user encrypted their device key.
 * - Sessions: opaque **session token** (not a PGP key):
 *     · HttpOnly cookie `globe_session`
 *     · Authorization: Bearer <token>
 *     · x-session-token header
 *     · ?auth_token= query (URL handoff; adopt-token then strip)
 * - Private keys must never appear in request bodies (rejected if detected)
 */

import * as openpgp from "openpgp";
import { BodyLimitError, readBoundedRequestText } from "./boundedBody";
import { sessionReference, type SessionGuard } from "./sessionContainment";
import { accountHash, pqcLogDigest, privilegeSeal, readLogPepper } from "./pqcLogHash";

const SESSION_COOKIE = "globe_session";
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 30; // 30 days
const CHALLENGE_TTL_SECONDS = 180; // 3 minutes
const MAX_PUBLIC_KEY_CHARS = 32_000;
const MAX_SIGNATURE_CHARS = 16_000;
const AUTH_PROTOCOL = "globe-auth:v1";
const REGISTER_PROTOCOL = "globe-register:v1";
const SESSION_TOKEN_RE = /^[a-f0-9]{32,128}$/i;
/** Cap concurrent sessions per user; oldest pruned on login */
const MAX_SESSIONS_PER_USER = 8;

export type AuthEnv = SessionGuard & {
  BILLING_KV?: KVNamespace;
  /** When "1" / "true", transit also requires a paid entitlement on the user. */
  TRANSIT_REQUIRE_PAYMENT?: string;
  /** Comma-separated OpenPGP fingerprints allowed as admins (server-side only). */
  ADMIN_FINGERPRINTS?: string;
  /** Comma-separated user ids allowed as admins (server-side only). */
  ADMIN_USER_IDS?: string;
  /**
   * Legacy Worker secret. Privileged admin routes do not read it.
   * Approval is an allowlisted fingerprint proven by a device-key signature.
   */
  ADMIN_ACTION_SECRET?: string;
  /**
   * Allowlist kept as a Worker secret so the fingerprint is not in git.
   */
  ADMIN_FINGERPRINT_SECRET?: string;
  /**
   * Additional admin fingerprints (Worker secret, comma-separated). Merged with
   * ADMIN_FINGERPRINT_SECRET so more admins can be added without rewriting the
   * original secret. Never commit values.
   */
  ADMIN_FINGERPRINTS_EXTRA?: string;
  /** Pepper for sign-in and audit digests. Not a privilege seal. */
  LOG_HASH_PEPPER?: string;
};

export type UserRecord = {
  id: string;
  fingerprint: string;
  publicKeyArmored: string;
  primaryUserId: string | null;
  createdAt: string;
  /** Future Stripe unlock; ignored when TRANSIT_REQUIRE_PAYMENT is off. */
  transitPaid?: boolean;
  /**
   * Paid Stripe access under the transit minimum, or an admin grant.
   * Lifts the per-network sign-in key cap for networks that already hold this key.
   */
  unlimitedKeys?: boolean;
  /** Why transit is on. Missing on older records; a Stripe receipt can still identify those. */
  transitSource?: "stripe" | "admin";
  /** Why unlimited keys are on. Missing on older records. */
  unlimitedKeySource?: "stripe" | "admin";
  /**
   * Market executive-summary subscription. Independent of transitPaid.
   * Set by an admin grant or a paid Stripe Checkout for the reports price.
   */
  marketReportAccess?: boolean;
  marketReportAccessSource?: "stripe" | "admin";
  marketReportStripeCustomerId?: string;
  /**
   * SHAKE256 seal of this account's fingerprint. The flag counts only when the seal matches.
   * A copied flag, or a fingerprint swapped on the record, does not transfer the privilege.
   */
  unlimitedKeySeal?: string;
};

export type SessionRecord = {
  userId: string;
  createdAt: string;
  expiresAt: string;
};

type ChallengeRecord = {
  fingerprint: string;
  message: string;
  createdAt: string;
  expiresAt: string;
  /**
   * Issued for unregistered fingerprints so challenge responses stay uniform
   * (anti-enumeration). Login always fails for decoy challenges.
   */
  decoy?: boolean;
};

export type PublicUser = {
  id: string;
  fingerprint: string;
  primaryUserId: string | null;
  transitPaid: boolean;
  unlimitedKeys: boolean;
  /** Active market executive-summary subscription. Admins are also allowed at the report gate. */
  marketReportAccess: boolean;
};

function parseCsvList(raw?: string): string[] {
  return (raw || "")
    .split(/[,\s]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

/**
 * Union of every admin allowlist source: ADMIN_FINGERPRINT_SECRET,
 * ADMIN_FINGERPRINTS_EXTRA and the legacy ADMIN_FINGERPRINTS var.
 * parseFingerprintAllowlist splits the joined string on , ; and newlines.
 */
export function adminFingerprintAllowlist(env: AuthEnv): string {
  return [
    env.ADMIN_FINGERPRINT_SECRET,
    env.ADMIN_FINGERPRINTS_EXTRA,
    env.ADMIN_FINGERPRINTS,
  ]
    .map((v) => (typeof v === "string" ? v.trim() : ""))
    .filter(Boolean)
    .join(",");
}

/**
 * Fingerprint allowlists may use spaces/colons (gpg-style) or commas between
 * multiple entries. Do not split a single fingerprint on internal spaces.
 */
function parseFingerprintAllowlist(raw?: string): string[] {
  return (raw || "")
    .replace(/^\uFEFF/, "")
    .split(/[,\n;]+/)
    .map((s) => s.replace(/[\s:"']/g, "").toLowerCase())
    .filter((s) => s.length >= 16 && /^[a-f0-9]+$/.test(s));
}

/**
 * Bootstrap admins only: allowlisted fingerprint and/or user id from Worker
 * secrets/vars (not client-asserted). These cannot be removed from the UI.
 * Empty allowlists ⇒ nobody is a bootstrap admin (fail closed).
 * Most callers want isAdminUserWithKv, which also counts UI-managed admins.
 */
export function isAdminUser(user: UserRecord, env: AuthEnv): boolean {
  const fps = parseFingerprintAllowlist(adminFingerprintAllowlist(env));
  const ids = parseCsvList(env.ADMIN_USER_IDS);
  if (fps.length === 0 && ids.length === 0) return false;
  const fp = (user.fingerprint || "").replace(/[\s:]/g, "").toLowerCase();
  // Exact hex equality only — never partial/prefix guess for security.
  if (fp && fps.includes(fp)) return true;
  const uid = (user.id || "").toLowerCase();
  return Boolean(uid && ids.includes(uid));
}

/**
 * Exact bootstrap fingerprint membership (Worker secrets/vars). ADMIN_USER_IDS
 * does not pass. Empty allowlist fails closed.
 */
export function isAllowlistedAdminFingerprint(
  fingerprint: string,
  env: AuthEnv,
): boolean {
  const fps = parseFingerprintAllowlist(adminFingerprintAllowlist(env));
  if (fps.length === 0) return false;
  const fp = normalizeFingerprint(fingerprint || "");
  if (!fp) return false;
  return fps.includes(fp);
}

/** Number of distinct bootstrap fingerprints (never returns the values). */
export function bootstrapAdminFingerprintCount(env: AuthEnv): number {
  return new Set(parseFingerprintAllowlist(adminFingerprintAllowlist(env))).size;
}

/** Number of bootstrap admin user ids. */
export function bootstrapAdminUserIdCount(env: AuthEnv): number {
  return new Set(parseCsvList(env.ADMIN_USER_IDS)).size;
}

/*
 * UI-managed admins (BILLING_KV). The Worker cannot edit its own secrets, so
 * admins added from the admin portal live in one KV record. Raw fingerprints
 * are NOT stored: each entry keeps a SHAKE256 digest of the normalized
 * fingerprint (peppered with LOG_HASH_PEPPER when set, which makes it equal to
 * the audit-log account hash) plus a masked display form.
 */
export const ADMIN_KV_LIST_KEY = "admin:allowlist:v1";
export const ADMIN_KV_MAX_ENTRIES = 50;

export type KvAdminEntry = {
  id: string;
  /** 64-hex SHAKE256 digest of the normalized fingerprint. */
  digest: string;
  /** True when digest = accountHash(fingerprint, LOG_HASH_PEPPER). */
  peppered: boolean;
  /** First 4 + last 4 hex only. */
  masked: string;
  label: string;
  addedByMasked: string;
  addedAt: string;
};

export type KvAdminList = { v: 1; entries: KvAdminEntry[] };

export function maskFingerprint(fingerprint: string): string {
  const fp = (fingerprint || "").replace(/[\s:]/g, "").toLowerCase();
  if (fp.length < 12) return "…";
  return `${fp.slice(0, 4)}…${fp.slice(-4)}`;
}

/** Digest used to store/match a UI-managed admin. Null for a malformed fingerprint. */
export function kvAdminDigest(
  fingerprint: string,
  env: AuthEnv,
  peppered: boolean,
): string | null {
  const fp = normalizeFingerprint(fingerprint || "");
  if (!fp) return null;
  if (peppered) {
    const pepper = readLogPepper(env);
    if (!pepper) return null;
    const d = accountHash(fp, pepper);
    return d || null;
  }
  return pqcLogDigest("admin-allow", fp);
}

/** Preferred digest mode for new entries: peppered when LOG_HASH_PEPPER is set. */
export function kvAdminPepperAvailable(env: AuthEnv): boolean {
  return Boolean(readLogPepper(env));
}

function sanitizeKvAdminList(raw: unknown): KvAdminEntry[] {
  if (!raw || typeof raw !== "object") return [];
  const entries = (raw as { entries?: unknown }).entries;
  if (!Array.isArray(entries)) return [];
  const out: KvAdminEntry[] = [];
  for (const e of entries.slice(0, ADMIN_KV_MAX_ENTRIES)) {
    if (!e || typeof e !== "object") continue;
    const r = e as Record<string, unknown>;
    if (typeof r.id !== "string" || !/^[a-f0-9]{8,32}$/.test(r.id)) continue;
    if (typeof r.digest !== "string" || !/^[a-f0-9]{64}$/.test(r.digest)) continue;
    out.push({
      id: r.id,
      digest: r.digest,
      peppered: r.peppered === true,
      masked: typeof r.masked === "string" ? r.masked.slice(0, 16) : "…",
      label: typeof r.label === "string" ? r.label.slice(0, 60) : "",
      addedByMasked: typeof r.addedByMasked === "string" ? r.addedByMasked.slice(0, 16) : "",
      addedAt: typeof r.addedAt === "string" ? r.addedAt.slice(0, 40) : "",
    });
  }
  return out;
}

// Per-request cache of the KV admin list (keyed by the Request object).
const kvAdminRequestCache = new WeakMap<object, Promise<KvAdminEntry[]>>();

/** Read the UI-managed admin list. Fails closed (empty) on any error. */
export async function loadKvAdmins(
  env: AuthEnv,
  request?: Request,
): Promise<KvAdminEntry[]> {
  if (!env.BILLING_KV) return [];
  if (request) {
    const hit = kvAdminRequestCache.get(request);
    if (hit) return hit;
  }
  const p = (async () => {
    try {
      const raw = await env.BILLING_KV!.get(ADMIN_KV_LIST_KEY);
      if (!raw) return [];
      return sanitizeKvAdminList(JSON.parse(raw));
    } catch {
      return [];
    }
  })();
  if (request) kvAdminRequestCache.set(request, p);
  return p;
}

/** Drop the per-request cache after a write in the same request. */
export function forgetKvAdminCache(request: Request): void {
  kvAdminRequestCache.delete(request);
}

export async function saveKvAdmins(env: AuthEnv, entries: KvAdminEntry[]): Promise<void> {
  if (!env.BILLING_KV) throw new Error("kv_missing");
  const list: KvAdminList = { v: 1, entries: entries.slice(0, ADMIN_KV_MAX_ENTRIES) };
  await env.BILLING_KV.put(ADMIN_KV_LIST_KEY, JSON.stringify(list));
}

/** The KV entry matching this fingerprint, if any (digest compare). */
export function findKvAdmin(
  fingerprint: string,
  entries: readonly KvAdminEntry[],
  env: AuthEnv,
): KvAdminEntry | null {
  if (!entries.length) return null;
  const plain = kvAdminDigest(fingerprint, env, false);
  const peppered = kvAdminPepperAvailable(env) ? kvAdminDigest(fingerprint, env, true) : null;
  for (const e of entries) {
    const want = e.peppered ? peppered : plain;
    if (want && want === e.digest) return e;
  }
  return null;
}

/** Bootstrap fingerprint OR a UI-managed (KV) admin fingerprint. */
export async function isAllowlistedAdminFingerprintWithKv(
  fingerprint: string,
  env: AuthEnv,
  request?: Request,
): Promise<boolean> {
  if (isAllowlistedAdminFingerprint(fingerprint, env)) return true;
  if (!normalizeFingerprint(fingerprint || "")) return false;
  return Boolean(findKvAdmin(fingerprint, await loadKvAdmins(env, request), env));
}

/** Admin session check: bootstrap admins plus UI-managed (KV) admins. */
export async function isAdminUserWithKv(
  user: UserRecord,
  env: AuthEnv,
  request?: Request,
): Promise<boolean> {
  if (isAdminUser(user, env)) return true;
  return isAllowlistedAdminFingerprintWithKv(user.fingerprint, env, request);
}

async function adminFlags(user: UserRecord, env: AuthEnv, request?: Request) {
  const fps = parseFingerprintAllowlist(adminFingerprintAllowlist(env));
  const ids = parseCsvList(env.ADMIN_USER_IDS);
  const kv = await loadKvAdmins(env, request);
  return {
    isAdmin: await isAdminUserWithKv(user, env, request),
    /** Retired. Clients must not send a shared admin action secret. */
    adminActionSecretRequired: false,
    /** True if server has any admin allowlist configured (does not leak entries). */
    adminAllowlistConfigured: fps.length > 0 || ids.length > 0 || kv.length > 0,
  };
}

/** True when the unlimited-key flag is sealed to this account's own fingerprint. */
export function unlimitedKeySealMatches(user: UserRecord): boolean {
  if (!user.unlimitedKeys) return false;
  const seal = privilegeSeal("unlimited-key", user.fingerprint);
  if (!seal) return false;
  if (!user.unlimitedKeySeal) return true;
  return user.unlimitedKeySeal === seal;
}

async function attachUnlimitedSeal(env: AuthEnv, user: UserRecord): Promise<UserRecord> {
  if (!env.BILLING_KV || !user.unlimitedKeys || user.unlimitedKeySeal) return user;
  const seal = privilegeSeal("unlimited-key", user.fingerprint);
  if (!seal) return user;
  user.unlimitedKeySeal = seal;
  try {
    await env.BILLING_KV.put(userKey(user.id), JSON.stringify(user));
  } catch {
    // This response still uses the seal. The next load can retry the write.
  }
  return user;
}

export async function getUserById(
  env: AuthEnv,
  userId: string,
): Promise<UserRecord | null> {
  if (!env.BILLING_KV || !userId) return null;
  const raw = await env.BILLING_KV.get(userKey(userId));
  if (!raw) return null;
  try {
    return attachUnlimitedSeal(env, JSON.parse(raw) as UserRecord);
  } catch {
    return null;
  }
}

export async function getUserByFingerprint(
  env: AuthEnv,
  fingerprint: string,
): Promise<UserRecord | null> {
  if (!env.BILLING_KV) return null;
  const fp = normalizeFingerprint(fingerprint);
  if (!fp) return null;
  const userId = await env.BILLING_KV.get(fingerprintKey(fp));
  if (!userId) return null;
  return getUserById(env, userId);
}

export type SecurityHeadersFn = (headers: Headers) => void;

// Best-effort in-isolate rate limits (resets when isolate recycles).
const rateBuckets = new Map<string, { windowStart: number; count: number }>();

function json(
  data: unknown,
  init?: ResponseInit,
  applySecurityHeaders?: SecurityHeadersFn,
) {
  const headers = new Headers(init?.headers);
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("cache-control", "no-store");
  applySecurityHeaders?.(headers);
  return new Response(JSON.stringify(data), { ...init, headers });
}

function userKey(userId: string) {
  return `auth:user:${userId}`;
}

function fingerprintKey(fingerprint: string) {
  return `auth:fp:${fingerprint}`;
}

export function authUserStorageKey(userId: string): string {
  return userKey(userId);
}

export function authFingerprintStorageKey(fingerprint: string): string {
  return fingerprintKey(fingerprint);
}

export function authSessionStorageKey(sessionId: string) {
  return `auth:session:${sessionId}`;
}

function userSessionsKey(userId: string) {
  return `auth:user-sessions:${userId}`;
}

function challengeKey(challengeId: string) {
  return `auth:challenge:${challengeId}`;
}

function challengeUsedKey(challengeId: string) {
  return `auth:challenge-used:${challengeId}`;
}

function registerChallengeKey(challengeId: string) {
  return `auth:register-challenge:${challengeId}`;
}

function registerChallengeUsedKey(challengeId: string) {
  return `auth:register-challenge-used:${challengeId}`;
}

function bufferToHex(buf: ArrayBuffer | Uint8Array) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomId(bytes = 32): string {
  return bufferToHex(crypto.getRandomValues(new Uint8Array(bytes)));
}

export function normalizeFingerprint(input: string): string | null {
  const hex = input.replace(/[\s:]/g, "").toLowerCase();
  if (!/^[a-f0-9]{40}$|^[a-f0-9]{64}$/.test(hex)) return null;
  return hex;
}

function looksLikePrivateKey(armored: string): boolean {
  return /BEGIN PGP PRIVATE KEY BLOCK/i.test(armored);
}

function looksLikePublicKey(armored: string): boolean {
  return /BEGIN PGP PUBLIC KEY BLOCK/i.test(armored);
}

/**
 * Client IP for rate-limit keys. Prefer Cloudflare edge identity only —
 * never trust X-Forwarded-For (clients can spoof it and bypass limits).
 */
export function clientIp(request: Request): string {
  const cf =
    request.headers.get("cf-connecting-ip")?.trim() ||
    (typeof request.cf?.clientIp === "string"
      ? request.cf.clientIp.trim()
      : "");
  if (cf && cf.length <= 64) return cf;
  // Intentionally ignore X-Forwarded-For / X-Real-IP
  return "unknown";
}

/** Default max JSON body for auth/admin/billing POSTs (public key is ≤32k). */
export const MAX_JSON_BODY_BYTES = 48_000;

/**
 * Read and parse a JSON body with a hard size cap (Content-Length + actual bytes).
 * Prevents isolate memory pressure from multi‑MB POSTs.
 */
export async function readJsonBody(
  request: Request,
  maxBytes = MAX_JSON_BODY_BYTES,
): Promise<unknown> {
  try {
    const text = await readBoundedRequestText(request, maxBytes);
    return text ? JSON.parse(text) as unknown : {};
  } catch (error) {
    // Existing auth consumers use this message when mapping the limit to HTTP 413.
    if (error instanceof BodyLimitError) throw new BodyLimitError("body_too_large");
    throw error;
  }
}

export function bodyTooLargeResponse(
  applySecurityHeaders?: SecurityHeadersFn,
): Response {
  return json(
    {
      error: "body_too_large",
      message: "Request body exceeds size limit.",
    },
    { status: 413 },
    applySecurityHeaders,
  );
}

function rateLimitedResponse(
  windowMs: number,
  applySecurityHeaders?: SecurityHeadersFn,
): Response {
  return json(
    {
      error: "rate_limited",
      message: "Too many requests. Try again shortly.",
    },
    {
      status: 429,
      headers: { "retry-after": String(Math.ceil(windowMs / 1000)) },
    },
    applySecurityHeaders,
  );
}

/**
 * In-isolate sliding-window rate limit (best-effort only).
 * Prefer rateLimitDurable for auth/admin — Workers isolates do not share memory.
 */
export function rateLimitOrNull(
  key: string,
  limit: number,
  windowMs: number,
  applySecurityHeaders?: SecurityHeadersFn,
): Response | null {
  const now = Date.now();
  const bucket = rateBuckets.get(key);
  if (!bucket || now - bucket.windowStart >= windowMs) {
    rateBuckets.set(key, { windowStart: now, count: 1 });
    if (rateBuckets.size > 5_000) {
      let seen = 0;
      for (const [k, v] of rateBuckets) {
        if (now - v.windowStart >= windowMs) rateBuckets.delete(k);
        if (++seen === 64) break;
      }
    }
    return null;
  }
  bucket.count += 1;
  if (bucket.count > limit) {
    return rateLimitedResponse(windowMs, applySecurityHeaders);
  }
  return null;
}

/**
 * Durable rate limit for auth/admin:
 * 1) In-isolate memory (strong when requests stick to one isolate)
 * 2) BILLING_KV fixed window (soft global across isolates; KV is eventually
 *    consistent so slight overshoot is possible, still blocks multi-isolate spam)
 */
export async function rateLimitDurable(
  env: { BILLING_KV?: KVNamespace },
  key: string,
  limit: number,
  windowMs: number,
  applySecurityHeaders?: SecurityHeadersFn,
): Promise<Response | null> {
  // Always enforce isolate-local first (deterministic for sticky colos).
  const local = rateLimitOrNull(key, limit, windowMs, applySecurityHeaders);
  if (local) return local;

  if (!env.BILLING_KV) return null;

  const windowId = Math.floor(Date.now() / Math.max(1, windowMs));
  const safeKey = key.replace(/[^a-zA-Z0-9:_./-]/g, "_").slice(0, 180);
  const kvKey = `rate:${safeKey}:${windowId}`;
  const ttlSec = Math.max(2, Math.ceil(windowMs / 1000) + 2);

  try {
    const raw = await env.BILLING_KV.get(kvKey);
    const parsed = raw ? Number.parseInt(raw, 10) : 0;
    const count = Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
    if (count >= limit) {
      return rateLimitedResponse(windowMs, applySecurityHeaders);
    }
    // Best-effort cross-isolate counter (eventual consistency).
    await env.BILLING_KV.put(kvKey, String(count + 1), {
      expirationTtl: ttlSec,
    });
  } catch {
    // Local limit already applied above.
    return null;
  }
  return null;
}

export function sessionCookie(
  sessionId: string,
  request: Request,
  maxAge = SESSION_TTL_SECONDS,
) {
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  // HttpOnly + SameSite=Lax: blocks JS theft and most CSRF; Secure on HTTPS.
  // Path=/ only — never Domain= (limits host-only scope).
  return `${SESSION_COOKIE}=${encodeURIComponent(sessionId)}; Path=/; Max-Age=${maxAge}; SameSite=Lax; HttpOnly${secure}`;
}

/**
 * Adopt must come from this host. A cross-site form would send another Origin
 * and could plant a session the caller already holds.
 */
function adoptOriginAllowed(request: Request): boolean {
  let expected: URL;
  try {
    expected = new URL(request.url);
  } catch {
    return false;
  }
  const origin = request.headers.get("origin");
  if (!origin || origin === "null") return false;
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  if (parsed.origin !== expected.origin) return false;
  const site = request.headers.get("sec-fetch-site");
  if (site && site !== "same-origin") return false;
  return true;
}

function clearSessionCookie(request: Request) {
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  return `${SESSION_COOKIE}=; Path=/; Max-Age=0; SameSite=Lax; HttpOnly${secure}`;
}

function parseSessionTokenCandidate(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const token = raw.trim();
  return SESSION_TOKEN_RE.test(token) ? token : null;
}

/**
 * Resolve session id. Prefer HttpOnly cookie (browser app).
 * Bearer / x-session-token for non-browser clients.
 * Query tokens only when allowQuery (adopt-token handoff).
 * This is a server-issued session id — never a PGP private key.
 */
export function readSessionId(
  request: Request,
  options?: { allowQuery?: boolean },
): string | null {
  // 1) HttpOnly cookie — primary path for the web client
  const cookie = request.headers.get("cookie") || "";
  const match = cookie.match(
    new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([^;]+)`),
  );
  if (match?.[1]) {
    try {
      const fromCookie = parseSessionTokenCandidate(
        decodeURIComponent(match[1]),
      );
      if (fromCookie) return fromCookie;
    } catch {
      // ignore
    }
  }

  // 2) Explicit headers (optional API / legacy — not used by cookie-only client)
  const auth = request.headers.get("authorization") || "";
  const bearer = auth.match(/^Bearer\s+(\S+)/i)?.[1];
  const fromBearer = parseSessionTokenCandidate(bearer);
  if (fromBearer) return fromBearer;

  const fromHeader = parseSessionTokenCandidate(
    request.headers.get("x-session-token"),
  );
  if (fromHeader) return fromHeader;

  // 3) Query handoff — ONLY when explicitly allowed (adopt-token)
  if (options?.allowQuery) {
    try {
      const url = new URL(request.url);
      const fromQuery = parseSessionTokenCandidate(
        url.searchParams.get("auth_token") ||
          url.searchParams.get("session_token"),
      );
      if (fromQuery) return fromQuery;
    } catch {
      // ignore
    }
  }

  return null;
}

/** Reject any request payload that looks like it includes a private key. */
export function assertNoPrivateKeyMaterial(payload: unknown): void {
  const scan = (value: unknown, depth = 0): void => {
    if (depth > 6 || value == null) return;
    if (typeof value === "string") {
      if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(value)) {
        throw new Error("private_key_rejected");
      }
      return;
    }
    if (Array.isArray(value)) {
      for (const item of value) scan(item, depth + 1);
      return;
    }
    if (typeof value === "object") {
      for (const v of Object.values(value as Record<string, unknown>)) {
        scan(v, depth + 1);
      }
    }
  };
  scan(payload);
}

function toPublicUser(user: UserRecord): PublicUser {
  return {
    id: user.id,
    fingerprint: user.fingerprint,
    primaryUserId: user.primaryUserId,
    transitPaid: Boolean(user.transitPaid),
    unlimitedKeys: unlimitedKeySealMatches(user),
    marketReportAccess: Boolean(user.marketReportAccess),
  };
}

export async function parseAndValidatePublicKey(armored: string): Promise<{
  fingerprint: string;
  publicKeyArmored: string;
  primaryUserId: string | null;
}> {
  if (!armored || armored.length > MAX_PUBLIC_KEY_CHARS) {
    throw new Error("invalid_public_key");
  }
  if (looksLikePrivateKey(armored)) {
    throw new Error("private_key_rejected");
  }
  if (!looksLikePublicKey(armored)) {
    throw new Error("invalid_public_key");
  }

  const key = await openpgp.readKey({
    armoredKey: armored.trim(),
    config: {
      // Reject weak RSA at parse/use boundary
      minRSABits: 2048,
    },
  });
  if (key.isPrivate()) {
    throw new Error("private_key_rejected");
  }

  // Reject expired primary keys when expiration is set
  const now = new Date();
  try {
    await key.verifyPrimaryKey(now);
  } catch {
    throw new Error("key_not_usable");
  }

  // Extra strength guard (RSA bit length / algorithm family).
  // Never use alg.includes("dsa") — it false-positives on "ecdsa" and "eddsa"
  // and rejected valid NIST P-256/P-384 and some mobile/new OpenPGP keys.
  try {
    const algo = key.getAlgorithmInfo() as {
      algorithm?: string;
      bits?: number;
    };
    const alg = (algo.algorithm || "").toLowerCase();
    const isRsa = alg.includes("rsa");
    if (
      isRsa &&
      typeof algo.bits === "number" &&
      algo.bits > 0 &&
      algo.bits < 2048
    ) {
      throw new Error("weak_key");
    }
    // Classical DSA / ElGamal only (not ecdsa / eddsa / ed25519).
    if (alg === "dsa" || alg === "elgamal") {
      throw new Error("weak_key");
    }
  } catch (error) {
    if (error instanceof Error && error.message === "weak_key") throw error;
    // getAlgorithmInfo may throw on exotic keys — fall through to verify
  }

  const fingerprint = normalizeFingerprint(key.getFingerprint());
  if (!fingerprint) {
    throw new Error("invalid_fingerprint");
  }

  const userIds = key.getUserIDs();
  const primaryUserId =
    userIds.find((u) => typeof u === "string" && u.trim())?.trim() || null;

  // Re-armor from parsed key so we only store public material
  const publicKeyArmored = key.armor();

  return { fingerprint, publicKeyArmored, primaryUserId };
}

async function listUserSessions(
  env: AuthEnv,
  userId: string,
): Promise<string[]> {
  if (!env.BILLING_KV) return [];
  const raw = await env.BILLING_KV.get(userSessionsKey(userId));
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (s): s is string => typeof s === "string" && SESSION_TOKEN_RE.test(s),
    );
  } catch {
    return [];
  }
}

export async function sessionRecordsForAccount(env: AuthEnv, userId: string) {
  const kv = env.BILLING_KV;
  if (!kv) return [];
  const ids = [...new Set(await listUserSessions(env, userId))].slice(-MAX_SESSIONS_PER_USER);
  const sessions = await Promise.all(ids.map(async sessionId => {
    const raw = await kv.get(authSessionStorageKey(sessionId));
    if (!raw) return null;
    let session: SessionRecord;
    try {
      session = JSON.parse(raw);
    } catch {
      return null;
    }
    if (session?.userId !== userId || !hasUnexpiredTimestamp(session.expiresAt)) return null;
    return {
      sessionId,
      reference: await sessionReference(sessionId),
      createdAt: typeof session.createdAt === "string" && Number.isFinite(Date.parse(session.createdAt)) ? session.createdAt : null,
      expiresAt: session.expiresAt,
    };
  }));
  return sessions.filter(record => record !== null);
}

async function trackUserSession(
  env: AuthEnv,
  userId: string,
  sessionId: string,
): Promise<void> {
  if (!env.BILLING_KV) return;
  let sessions = await listUserSessions(env, userId);
  sessions = sessions.filter((s) => s !== sessionId);
  sessions.push(sessionId);
  // Prune oldest beyond cap
  while (sessions.length > MAX_SESSIONS_PER_USER) {
    const drop = sessions.shift();
    if (drop) {
      await env.BILLING_KV.delete(authSessionStorageKey(drop));
    }
  }
  await env.BILLING_KV.put(
    userSessionsKey(userId),
    JSON.stringify(sessions),
    { expirationTtl: SESSION_TTL_SECONDS },
  );
}

async function untrackUserSession(
  env: AuthEnv,
  userId: string,
  sessionId: string,
): Promise<void> {
  if (!env.BILLING_KV) return;
  const sessions = (await listUserSessions(env, userId)).filter(
    (s) => s !== sessionId,
  );
  if (sessions.length === 0) {
    await env.BILLING_KV.delete(userSessionsKey(userId));
  } else {
    await env.BILLING_KV.put(
      userSessionsKey(userId),
      JSON.stringify(sessions),
      { expirationTtl: SESSION_TTL_SECONDS },
    );
  }
}

async function createSession(
  env: AuthEnv,
  userId: string,
): Promise<string | null> {
  if (!env.BILLING_KV) return null;
  const sessionId = randomId(32);
  const now = new Date();
  const expires = new Date(now.getTime() + SESSION_TTL_SECONDS * 1000);
  const record: SessionRecord = {
    userId,
    createdAt: now.toISOString(),
    expiresAt: expires.toISOString(),
  };
  await env.BILLING_KV.put(authSessionStorageKey(sessionId), JSON.stringify(record), {
    expirationTtl: SESSION_TTL_SECONDS,
  });
  await trackUserSession(env, userId, sessionId);
  return sessionId;
}

/**
 * Browser clients get cookie only (no sessionToken in JSON).
 * Non-browser / explicit API clients may opt in with:
 *   x-session-token-response: 1
 */
function sessionResponse(
  request: Request,
  sessionId: string,
  body: Record<string, unknown>,
  status: number,
  applySecurityHeaders?: SecurityHeadersFn,
) {
  const headers = new Headers();
  headers.append("set-cookie", sessionCookie(sessionId, request));
  applySecurityHeaders?.(headers);
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("cache-control", "no-store");
  const includeToken =
    request.headers.get("x-session-token-response")?.trim() === "1";
  const payload = includeToken
    ? { ...body, sessionToken: sessionId }
    : { ...body, sessionToken: null };
  return new Response(JSON.stringify(payload), { status, headers });
}

/** Issue the same HttpOnly globe_session cookie used by OpenPGP login. */
export async function issueLoginSession(
  request: Request,
  env: AuthEnv,
  user: UserRecord,
  message: string,
  status: number,
  applySecurityHeaders?: SecurityHeadersFn,
): Promise<Response> {
  const sessionId = await createSession(env, user.id);
  if (!sessionId) {
    return json(
      { error: "session_create_failed" },
      { status: 500 },
      applySecurityHeaders,
    );
  }
  return sessionResponse(
    request,
    sessionId,
    {
      user: toPublicUser(user),
      ...(await adminFlags(user, env, request)),
      ...accessFlags(env),
      message,
    },
    status,
    applySecurityHeaders,
  );
}

export function hasUnexpiredTimestamp(expiresAt: unknown): boolean {
  return typeof expiresAt === "string" && Date.parse(expiresAt) > Date.now();
}

export type SessionAuthEnv = SessionGuard & {
  BILLING_KV?: { get(key: string): Promise<string | null>; delete(key: string): Promise<void> };
};

export async function getSessionUser(
  request: Request,
  env: SessionAuthEnv,
): Promise<{ user: UserRecord; sessionId: string; reference: string; expiresAt: string } | null> {
  if (!env.BILLING_KV) return null;
  const sessionId = readSessionId(request);
  if (!sessionId) return null;

  const raw = await env.BILLING_KV.get(authSessionStorageKey(sessionId));
  if (!raw) return null;

  let session: SessionRecord;
  try {
    session = JSON.parse(raw) as SessionRecord;
  } catch {
    return null;
  }

  if (!session || typeof session.userId !== "string" || !session.userId ||
      !hasUnexpiredTimestamp(session.expiresAt)) {
    await env.BILLING_KV.delete(authSessionStorageKey(sessionId));
    return null;
  }

  const userRaw = await env.BILLING_KV.get(userKey(session.userId));
  if (!userRaw) return null;

  try {
    const user = JSON.parse(userRaw) as UserRecord;
    // Guard against leftover password-era records
    if (!user || user.id !== session.userId ||
        typeof user.fingerprint !== "string" || !user.fingerprint ||
        typeof user.publicKeyArmored !== "string" || !user.publicKeyArmored) return null;
    const reference = await sessionReference(sessionId);
    const directory = env.PURPLE_TEAM_DIRECTORY;
    const revocations = directory ? directory.get(directory.idFromName("directory")) : env.sessionRevocations;
    if (await revocations?.isSessionRevoked(reference)) return null;
    return { user, sessionId, reference, expiresAt: session.expiresAt };
  } catch {
    return null;
  }
}

export const MAX_KEYS_PER_IP = 3;
/** Storage ceiling after an unlock. The product cap is lifted; this only bounds the KV record. */
const UNLIMITED_KEY_STORE_MAX = 10_000;

/**
 * Paid amount at or above minCents keeps transit.
 * A paid amount above zero and below that minimum unlocks more sign-in keys.
 * Unpaid, free, and missing amounts unlock nothing.
 */
export function stripeAccessKind(
  minCents: number,
  paymentStatus: string,
  amountTotal: number | null,
): "transit" | "unlimited_keys" | "none" {
  if (paymentStatus !== "paid") return "none";
  if (amountTotal == null || !Number.isFinite(amountTotal) || amountTotal <= 0) return "none";
  const min = Number.isFinite(minCents) && minCents > 0 ? Math.round(minCents) : 2000;
  if (amountTotal >= min) return "transit";
  return "unlimited_keys";
}

export function ipKeyDecision(
  existing: readonly string[],
  fingerprint: string,
  limit = MAX_KEYS_PER_IP,
  unlimited = false,
): "allow" | "known" | "block" {
  if (existing.includes(fingerprint)) return "known";
  if (unlimited) return "allow";
  if (existing.length >= limit) return "block";
  return "allow";
}

async function ipKeyStorageKey(ip: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(`globe-ip-keys:v1:${ip}`),
  );
  const hex = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `auth:ip-keys:${hex.slice(0, 32)}`;
}

function readIpFingerprints(raw: string | null): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as { fingerprints?: unknown };
    if (!Array.isArray(parsed.fingerprints)) return [];
    const out: string[] = [];
    for (let i = 0; i < parsed.fingerprints.length; i++) {
      const item = parsed.fingerprints[i];
      if (typeof item !== "string") continue;
      const hex = item.toLowerCase();
      if (/^[a-f0-9]{40}$/.test(hex) || /^[a-f0-9]{64}$/.test(hex)) out.push(hex);
    }
    return out;
  } catch {
    return [];
  }
}

async function networkHasUnlimitedKeys(env: AuthEnv, fingerprints: readonly string[]): Promise<boolean> {
  for (let i = 0; i < fingerprints.length; i++) {
    const user = await getUserByFingerprint(env, fingerprints[i]!);
    if (user && unlimitedKeySealMatches(user)) return true;
  }
  return false;
}

/** Block a new key when this network already holds MAX_KEYS_PER_IP distinct keys. */
export async function enforceIpKeyLimit(
  env: AuthEnv,
  request: Request,
  fingerprint: string,
  applySecurityHeaders?: SecurityHeadersFn,
): Promise<Response | null> {
  if (!env.BILLING_KV) return null;
  const normalized = normalizeFingerprint(fingerprint);
  if (!normalized) return null;
  const existing = readIpFingerprints(await env.BILLING_KV.get(await ipKeyStorageKey(clientIp(request))));
  if (ipKeyDecision(existing, normalized) !== "block") return null;
  if (await networkHasUnlimitedKeys(env, existing)) return null;
  return json(
    {
      error: "key_limit",
      message: `This network already has ${MAX_KEYS_PER_IP} sign-in keys. Sign in with an existing key from this device.`,
    },
    { status: 403 },
    applySecurityHeaders,
  );
}

/** Remember a key that was just created from this network. Existing keys are not added twice. */
export async function rememberIpKey(env: AuthEnv, request: Request, fingerprint: string): Promise<void> {
  if (!env.BILLING_KV) return;
  const normalized = normalizeFingerprint(fingerprint);
  if (!normalized) return;
  const storageKey = await ipKeyStorageKey(clientIp(request));
  const existing = readIpFingerprints(await env.BILLING_KV.get(storageKey));
  const preliminary = ipKeyDecision(existing, normalized);
  if (preliminary === "known") return;
  const unlimited = preliminary === "block" && (await networkHasUnlimitedKeys(env, existing));
  if (preliminary === "block" && !unlimited) return;
  existing.push(normalized);
  const cap = unlimited ? UNLIMITED_KEY_STORE_MAX : MAX_KEYS_PER_IP;
  await env.BILLING_KV.put(storageKey, JSON.stringify({ fingerprints: existing.slice(0, cap) }));
}

export async function registerUser(
  request: Request,
  env: AuthEnv,
  applySecurityHeaders?: SecurityHeadersFn,
): Promise<Response> {
  const limited = await rateLimitDurable(
    env,
    `auth:register:${clientIp(request)}`,
    5,
    60_000,
    applySecurityHeaders,
  );
  if (limited) return limited;

  if (!env.BILLING_KV) {
    return json(
      { error: "kv_missing", message: "BILLING_KV is required for auth." },
      { status: 503 },
      applySecurityHeaders,
    );
  }

  let body: {
    publicKeyArmored?: string;
    challengeId?: string;
    signatureArmored?: string;
  } = {};
  try {
    body = (await readJsonBody(request)) as typeof body;
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return json(
        { error: "invalid_json" },
        { status: 400 },
        applySecurityHeaders,
      );
    }
    assertNoPrivateKeyMaterial(body);
  } catch (error) {
    if (error instanceof Error && error.message === "body_too_large") {
      return bodyTooLargeResponse(applySecurityHeaders);
    }
    if (error instanceof Error && error.message === "private_key_rejected") {
      return json(
        {
          error: "private_key_rejected",
          message:
            "Never upload a private key. Register with your public key only.",
        },
        { status: 400 },
        applySecurityHeaders,
      );
    }
    return json(
      { error: "invalid_json" },
      { status: 400 },
      applySecurityHeaders,
    );
  }

  const armored = body.publicKeyArmored?.trim() || "";
  let parsed: Awaited<ReturnType<typeof parseAndValidatePublicKey>>;
  try {
    parsed = await parseAndValidatePublicKey(armored);
  } catch (error) {
    const code = error instanceof Error ? error.message : "invalid_public_key";
    if (code === "private_key_rejected") {
      return json(
        {
          error: "private_key_rejected",
          message:
            "Never upload a private key. Register with your public key only.",
        },
        { status: 400 },
        applySecurityHeaders,
      );
    }
    if (code === "weak_key") {
      return json(
        {
          error: "weak_key",
          message:
            "Key too weak or unsupported (RSA must be ≥ 2048 bits; DSA/ElGamal rejected).",
        },
        { status: 400 },
        applySecurityHeaders,
      );
    }
    return json(
      {
        error: "invalid_public_key",
        message: "Could not parse that OpenPGP public key.",
      },
      { status: 400 },
      applySecurityHeaders,
    );
  }

  const existingUserId = await env.BILLING_KV.get(
    fingerprintKey(parsed.fingerprint),
  );
  if (existingUserId) {
    return json(
      {
        error: "fingerprint_taken",
        message:
          "This key is already registered. Sign in with the device that holds the private key.",
      },
      { status: 409 },
      applySecurityHeaders,
    );
  }

  const challengeId = body.challengeId?.trim() || "";
  const signatureArmored = body.signatureArmored?.trim() || "";
  if (
    !challengeId ||
    !/^[a-f0-9]{16,128}$/i.test(challengeId) ||
    !signatureArmored ||
    signatureArmored.length > MAX_SIGNATURE_CHARS
  ) {
    return json(
      {
        error: "signature_required",
        message:
          "Registration requires a device signature over a fresh challenge.",
      },
      { status: 400 },
      applySecurityHeaders,
    );
  }
  if (looksLikePrivateKey(signatureArmored)) {
    return json(
      {
        error: "private_key_rejected",
        message: "Send a detached signature, never a private key.",
      },
      { status: 400 },
      applySecurityHeaders,
    );
  }

  const usedKey = registerChallengeUsedKey(challengeId);
  const alreadyUsed = await env.BILLING_KV.get(usedKey);
  if (alreadyUsed) {
    return json(
      {
        error: "invalid_challenge",
        message: "Challenge expired or already used. Request a new one.",
      },
      { status: 401 },
      applySecurityHeaders,
    );
  }
  await env.BILLING_KV.put(usedKey, "1", {
    expirationTtl: CHALLENGE_TTL_SECONDS + 60,
  });

  const challengeRaw = await env.BILLING_KV.get(registerChallengeKey(challengeId));
  if (challengeRaw) {
    await env.BILLING_KV.delete(registerChallengeKey(challengeId));
  }
  if (!challengeRaw) {
    return json(
      {
        error: "invalid_challenge",
        message: "Challenge expired or already used. Request a new one.",
      },
      { status: 401 },
      applySecurityHeaders,
    );
  }

  let challenge: ChallengeRecord;
  try {
    challenge = JSON.parse(challengeRaw) as ChallengeRecord;
  } catch {
    return json(
      { error: "invalid_challenge" },
      { status: 401 },
      applySecurityHeaders,
    );
  }

  if (
    challenge?.fingerprint !== parsed.fingerprint ||
    !challenge.message.startsWith(`${REGISTER_PROTOCOL}:`) ||
    !hasUnexpiredTimestamp(challenge.expiresAt)
  ) {
    return json(
      {
        error: "invalid_challenge",
        message: "Challenge expired or does not match this key.",
      },
      { status: 401 },
      applySecurityHeaders,
    );
  }

  try {
    const publicKey = await openpgp.readKey({
      armoredKey: parsed.publicKeyArmored,
    });
    const message = await openpgp.createMessage({ text: challenge.message });
    const signature = await openpgp.readSignature({
      armoredSignature: signatureArmored,
    });
    const result = await openpgp.verify({
      message,
      signature,
      verificationKeys: publicKey,
    });
    const sig = result.signatures[0];
    if (!sig) {
      throw new Error("no_signature");
    }
    await sig.verified;
  } catch {
    return json(
      {
        error: "auth_failed",
        message: "Could not verify signature.",
      },
      { status: 401 },
      applySecurityHeaders,
    );
  }

  const capped = await enforceIpKeyLimit(env, request, parsed.fingerprint, applySecurityHeaders);
  if (capped) return capped;

  const user: UserRecord = {
    id: randomId(16),
    fingerprint: parsed.fingerprint,
    publicKeyArmored: parsed.publicKeyArmored,
    primaryUserId: parsed.primaryUserId,
    createdAt: new Date().toISOString(),
    transitPaid: false,
  };

  await env.BILLING_KV.put(userKey(user.id), JSON.stringify(user));
  await env.BILLING_KV.put(fingerprintKey(user.fingerprint), user.id);
  await rememberIpKey(env, request, user.fingerprint);

  const sessionId = await createSession(env, user.id);
  if (!sessionId) {
    return json(
      { error: "session_create_failed" },
      { status: 500 },
      applySecurityHeaders,
    );
  }

  return sessionResponse(
    request,
    sessionId,
    {
      user: toPublicUser(user),
      ...(await adminFlags(user, env, request)),
      ...accessFlags(env),
      message:
        "Public key registered. Keep the private key on your device for future sign-in (never upload it).",
    },
    201,
    applySecurityHeaders,
  );
}

export async function createRegisterChallenge(
  request: Request,
  env: AuthEnv,
  applySecurityHeaders?: SecurityHeadersFn,
): Promise<Response> {
  const limited = await rateLimitDurable(
    env,
    `auth:register-challenge:${clientIp(request)}`,
    10,
    60_000,
    applySecurityHeaders,
  );
  if (limited) return limited;

  if (!env.BILLING_KV) {
    return json(
      { error: "kv_missing", message: "BILLING_KV is required for auth." },
      { status: 503 },
      applySecurityHeaders,
    );
  }

  let body: { publicKeyArmored?: string } = {};
  try {
    body = (await readJsonBody(request)) as typeof body;
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return json(
        { error: "invalid_json" },
        { status: 400 },
        applySecurityHeaders,
      );
    }
    assertNoPrivateKeyMaterial(body);
  } catch (error) {
    if (error instanceof Error && error.message === "body_too_large") {
      return bodyTooLargeResponse(applySecurityHeaders);
    }
    if (error instanceof Error && error.message === "private_key_rejected") {
      return json(
        {
          error: "private_key_rejected",
          message: "Do not send private keys to the server.",
        },
        { status: 400 },
        applySecurityHeaders,
      );
    }
    return json(
      { error: "invalid_json" },
      { status: 400 },
      applySecurityHeaders,
    );
  }

  const armored = body.publicKeyArmored?.trim() || "";
  let parsed: Awaited<ReturnType<typeof parseAndValidatePublicKey>>;
  try {
    parsed = await parseAndValidatePublicKey(armored);
  } catch (error) {
    const code = error instanceof Error ? error.message : "invalid_public_key";
    if (code === "private_key_rejected") {
      return json(
        {
          error: "private_key_rejected",
          message: "Do not send private keys to the server.",
        },
        { status: 400 },
        applySecurityHeaders,
      );
    }
    if (code === "weak_key") {
      return json(
        {
          error: "weak_key",
          message:
            "Key too weak or unsupported (RSA must be ≥ 2048 bits; DSA/ElGamal rejected).",
        },
        { status: 400 },
        applySecurityHeaders,
      );
    }
    return json(
      {
        error: "invalid_public_key",
        message: "Could not parse that OpenPGP public key.",
      },
      { status: 400 },
      applySecurityHeaders,
    );
  }

  const existingUserId = await env.BILLING_KV.get(
    fingerprintKey(parsed.fingerprint),
  );
  if (existingUserId) {
    return json(
      {
        error: "fingerprint_taken",
        message:
          "This key is already registered. Sign in with the device that holds the private key.",
      },
      { status: 409 },
      applySecurityHeaders,
    );
  }

  const origin = new URL(request.url).origin;
  const challengeId = randomId(16);
  const nonce = randomId(16);
  const expiresAtMs = Date.now() + CHALLENGE_TTL_SECONDS * 1000;
  const expiresAt = new Date(expiresAtMs).toISOString();
  const message = [
    REGISTER_PROTOCOL,
    origin,
    parsed.fingerprint,
    nonce,
    String(expiresAtMs),
  ].join(":");

  const record: ChallengeRecord = {
    fingerprint: parsed.fingerprint,
    message,
    createdAt: new Date().toISOString(),
    expiresAt,
  };

  await env.BILLING_KV.put(registerChallengeKey(challengeId), JSON.stringify(record), {
    expirationTtl: CHALLENGE_TTL_SECONDS,
  });

  return json(
    {
      challengeId,
      message,
      expiresAt,
      fingerprint: parsed.fingerprint,
    },
    { status: 200 },
    applySecurityHeaders,
  );
}

export async function createAuthChallenge(
  request: Request,
  env: AuthEnv,
  applySecurityHeaders?: SecurityHeadersFn,
): Promise<Response> {
  const limited = await rateLimitDurable(
    env,
    `auth:challenge:${clientIp(request)}`,
    10,
    60_000,
    applySecurityHeaders,
  );
  if (limited) return limited;

  if (!env.BILLING_KV) {
    return json(
      { error: "kv_missing", message: "BILLING_KV is required for auth." },
      { status: 503 },
      applySecurityHeaders,
    );
  }

  let body: { fingerprint?: string; publicKeyArmored?: string } = {};
  try {
    body = (await readJsonBody(request)) as typeof body;
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return json(
        { error: "invalid_json" },
        { status: 400 },
        applySecurityHeaders,
      );
    }
    assertNoPrivateKeyMaterial(body);
  } catch (error) {
    if (error instanceof Error && error.message === "body_too_large") {
      return bodyTooLargeResponse(applySecurityHeaders);
    }
    if (error instanceof Error && error.message === "private_key_rejected") {
      return json(
        {
          error: "private_key_rejected",
          message: "Do not send private keys to the server.",
        },
        { status: 400 },
        applySecurityHeaders,
      );
    }
    return json(
      { error: "invalid_json" },
      { status: 400 },
      applySecurityHeaders,
    );
  }

  let fingerprint = body.fingerprint
    ? normalizeFingerprint(body.fingerprint)
    : null;

  // Allow resolving fingerprint from a public key paste
  if (!fingerprint && body.publicKeyArmored?.trim()) {
    if (looksLikePrivateKey(body.publicKeyArmored)) {
      return json(
        {
          error: "private_key_rejected",
          message: "Do not send private keys to the server.",
        },
        { status: 400 },
        applySecurityHeaders,
      );
    }
    try {
      const parsed = await parseAndValidatePublicKey(body.publicKeyArmored);
      fingerprint = parsed.fingerprint;
    } catch {
      return json(
        { error: "invalid_public_key" },
        { status: 400 },
        applySecurityHeaders,
      );
    }
  }

  if (!fingerprint) {
    return json(
      {
        error: "fingerprint_required",
        message: "Provide your key fingerprint (or public key) to start login.",
      },
      { status: 400 },
      applySecurityHeaders,
    );
  }

  // Look up registration but NEVER branch response shape on the result
  // (anti-enumeration). Unregistered fingerprints get a decoy challenge;
  // login always fails with the same auth_failed path as a bad signature.
  const userId = await env.BILLING_KV.get(fingerprintKey(fingerprint));
  const registered = Boolean(userId);

  const origin = new URL(request.url).origin;
  const challengeId = randomId(16);
  const nonce = randomId(16);
  const expiresAtMs = Date.now() + CHALLENGE_TTL_SECONDS * 1000;
  const expiresAt = new Date(expiresAtMs).toISOString();
  const message = [
    AUTH_PROTOCOL,
    origin,
    fingerprint,
    nonce,
    String(expiresAtMs),
  ].join(":");

  const record: ChallengeRecord = {
    fingerprint,
    message,
    createdAt: new Date().toISOString(),
    expiresAt,
    decoy: !registered,
  };

  await env.BILLING_KV.put(challengeKey(challengeId), JSON.stringify(record), {
    expirationTtl: CHALLENGE_TTL_SECONDS,
  });

  // Identical response whether or not the fingerprint is registered.
  // (No existence signal in status code, error code, or body fields.)
  return json(
    {
      challengeId,
      message,
      expiresAt,
      fingerprint,
    },
    { status: 200 },
    applySecurityHeaders,
  );
}

export async function loginUser(
  request: Request,
  env: AuthEnv,
  applySecurityHeaders?: SecurityHeadersFn,
): Promise<Response> {
  const limited = await rateLimitDurable(
    env,
    `auth:login:${clientIp(request)}`,
    10,
    60_000,
    applySecurityHeaders,
  );
  if (limited) return limited;

  if (!env.BILLING_KV) {
    return json(
      { error: "kv_missing", message: "BILLING_KV is required for auth." },
      { status: 503 },
      applySecurityHeaders,
    );
  }

  let body: {
    fingerprint?: string;
    challengeId?: string;
    signatureArmored?: string;
  } = {};
  try {
    body = (await readJsonBody(request)) as typeof body;
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return json(
        { error: "invalid_json" },
        { status: 400 },
        applySecurityHeaders,
      );
    }
    assertNoPrivateKeyMaterial(body);
  } catch (error) {
    if (error instanceof Error && error.message === "body_too_large") {
      return bodyTooLargeResponse(applySecurityHeaders);
    }
    if (error instanceof Error && error.message === "private_key_rejected") {
      return json(
        {
          error: "private_key_rejected",
          message: "Send a detached signature, never a private key.",
        },
        { status: 400 },
        applySecurityHeaders,
      );
    }
    return json(
      { error: "invalid_json" },
      { status: 400 },
      applySecurityHeaders,
    );
  }

  const fingerprint = body.fingerprint
    ? normalizeFingerprint(body.fingerprint)
    : null;
  const challengeId = body.challengeId?.trim() || "";
  const signatureArmored = body.signatureArmored?.trim() || "";

  if (
    !fingerprint ||
    !challengeId ||
    !/^[a-f0-9]{16,128}$/i.test(challengeId) ||
    !signatureArmored ||
    signatureArmored.length > MAX_SIGNATURE_CHARS
  ) {
    return json(
      {
        error: "invalid_login",
        message: "fingerprint, challengeId, and signatureArmored are required.",
      },
      { status: 400 },
      applySecurityHeaders,
    );
  }

  if (looksLikePrivateKey(signatureArmored)) {
    return json(
      {
        error: "private_key_rejected",
        message: "Send a detached signature, never a private key.",
      },
      { status: 400 },
      applySecurityHeaders,
    );
  }

  // Single-use: mark consumed first (reduces double-login race window)
  const usedKey = challengeUsedKey(challengeId);
  const alreadyUsed = await env.BILLING_KV.get(usedKey);
  if (alreadyUsed) {
    return json(
      {
        error: "invalid_challenge",
        message: "Challenge expired or already used. Request a new one.",
      },
      { status: 401 },
      applySecurityHeaders,
    );
  }
  await env.BILLING_KV.put(usedKey, "1", {
    expirationTtl: CHALLENGE_TTL_SECONDS + 60,
  });

  const challengeRaw = await env.BILLING_KV.get(challengeKey(challengeId));
  if (challengeRaw) {
    await env.BILLING_KV.delete(challengeKey(challengeId));
  }

  if (!challengeRaw) {
    return json(
      {
        error: "invalid_challenge",
        message: "Challenge expired or already used. Request a new one.",
      },
      { status: 401 },
      applySecurityHeaders,
    );
  }

  let challenge: ChallengeRecord;
  try {
    challenge = JSON.parse(challengeRaw) as ChallengeRecord;
  } catch {
    return json(
      { error: "invalid_challenge" },
      { status: 401 },
      applySecurityHeaders,
    );
  }

  if (
    challenge?.fingerprint !== fingerprint ||
    !hasUnexpiredTimestamp(challenge.expiresAt)
  ) {
    return json(
      {
        error: "invalid_challenge",
        message: "Challenge expired or does not match this key.",
      },
      { status: 401 },
      applySecurityHeaders,
    );
  }

  // Decoy challenges (unregistered fingerprints) fail with the same message as
  // a bad signature so existence is not confirmed at login either.
  if (challenge.decoy) {
    return json(
      {
        error: "auth_failed",
        message: "Could not verify signature.",
      },
      { status: 401 },
      applySecurityHeaders,
    );
  }

  const userId = await env.BILLING_KV.get(fingerprintKey(fingerprint));
  if (!userId) {
    return json(
      {
        error: "auth_failed",
        message: "Could not verify signature.",
      },
      { status: 401 },
      applySecurityHeaders,
    );
  }

  const userRaw = await env.BILLING_KV.get(userKey(userId));
  if (!userRaw) {
    return json(
      { error: "auth_failed", message: "Could not verify signature." },
      { status: 401 },
      applySecurityHeaders,
    );
  }

  let user: UserRecord;
  try {
    user = JSON.parse(userRaw) as UserRecord;
  } catch {
    return json(
      { error: "auth_failed", message: "Could not verify signature." },
      { status: 401 },
      applySecurityHeaders,
    );
  }

  if (
    user.publicKeyArmored.startsWith("globe-ml-dsa:v1:") ||
    user.publicKeyArmored.startsWith("globe-slh-dsa:v1:") ||
    user.publicKeyArmored.startsWith("globe-ecdhe:v1:") ||
    user.publicKeyArmored.startsWith("globe-kem:v1:")
  ) {
    return json(
      { error: "auth_failed", message: "Could not verify signature." },
      { status: 401 },
      applySecurityHeaders,
    );
  }

  try {
    const publicKey = await openpgp.readKey({
      armoredKey: user.publicKeyArmored,
    });
    const message = await openpgp.createMessage({ text: challenge.message });
    const signature = await openpgp.readSignature({
      armoredSignature: signatureArmored,
    });
    const result = await openpgp.verify({
      message,
      signature,
      verificationKeys: publicKey,
    });
    const sig = result.signatures[0];
    if (!sig) {
      throw new Error("no_signature");
    }
    await sig.verified;
  } catch {
    return json(
      {
        error: "auth_failed",
        message: "Could not verify signature.",
      },
      { status: 401 },
      applySecurityHeaders,
    );
  }

  const sessionId = await createSession(env, user.id);
  if (!sessionId) {
    return json(
      { error: "session_create_failed" },
      { status: 500 },
      applySecurityHeaders,
    );
  }

  return sessionResponse(
    request,
    sessionId,
    {
      user: toPublicUser(user),
      ...(await adminFlags(user, env, request)),
      ...accessFlags(env),
      message: "Logged in. Session token issued (not a private key).",
    },
    200,
    applySecurityHeaders,
  );
}

/**
 * Adopt a session token into an HttpOnly cookie (e.g. after ?auth_token= URL handoff).
 * Body: { sessionToken } or uses token already present on the request.
 */
export async function adoptSessionToken(
  request: Request,
  env: AuthEnv,
  applySecurityHeaders?: SecurityHeadersFn,
): Promise<Response> {
  const limited = await rateLimitDurable(
    env,
    `auth:adopt:${clientIp(request)}`,
    20,
    60_000,
    applySecurityHeaders,
  );
  if (limited) return limited;
  if (!adoptOriginAllowed(request)) {
    return json(
      {
        error: "origin_rejected",
        message: "Session adopt is only accepted from this site.",
      },
      { status: 403 },
      applySecurityHeaders,
    );
  }

  let bodyToken: string | null = null;
  try {
    if (request.method === "POST") {
      const body = (await readJsonBody(request, 4_096)) as {
        sessionToken?: string;
      };
      if (body && typeof body === "object" && !Array.isArray(body)) {
        assertNoPrivateKeyMaterial(body);
        bodyToken = parseSessionTokenCandidate(body.sessionToken);
      }
    }
  } catch (error) {
    if (error instanceof Error && error.message === "body_too_large") {
      return bodyTooLargeResponse(applySecurityHeaders);
    }
    if (error instanceof Error && error.message === "private_key_rejected") {
      return json(
        { error: "private_key_rejected" },
        { status: 400 },
        applySecurityHeaders,
      );
    }
  }

  // Preserve the body-first handoff, then try the cookie, headers, or legacy URL.
  const candidates = [bodyToken, readSessionId(request, { allowQuery: true })];
  let session: Awaited<ReturnType<typeof getSessionUser>> = null;
  for (const token of candidates) {
    if (!token) continue;
    const synthetic = new Request(request.url, { headers: { authorization: "Bearer " + token } });
    session = await getSessionUser(synthetic, env);
    if (session) break;
  }
  if (!session) {
    return json(
      {
        error: "invalid_token",
        message: "Session token is missing or expired.",
      },
      { status: 401 },
      applySecurityHeaders,
    );
  }

  return sessionResponse(
    request,
    session.sessionId,
    {
      user: toPublicUser(session.user),
      ...(await adminFlags(session.user, env, request)),
      ...accessFlags(env),
      message: "Session adopted into cookie.",
    },
    200,
    applySecurityHeaders,
  );
}

export async function logoutUser(
  request: Request,
  env: AuthEnv,
  applySecurityHeaders?: SecurityHeadersFn,
): Promise<Response> {
  let all = false;
  try {
    if (request.headers.get("content-type")?.includes("application/json")) {
      const body = (await readJsonBody(request, 4_096)) as { all?: boolean };
      all = Boolean(body?.all);
    }
  } catch (error) {
    if (error instanceof BodyLimitError) return bodyTooLargeResponse(applySecurityHeaders);
    // A body is optional for logout.
  }

  const current = await getSessionUser(request, env);
  if (current && env.BILLING_KV) {
    if (all) {
      const sessions = await listUserSessions(env, current.user.id);
      for (const sid of sessions) {
        await env.BILLING_KV.delete(authSessionStorageKey(sid));
      }
      await env.BILLING_KV.delete(userSessionsKey(current.user.id));
      // Also drop current if not in list
      await env.BILLING_KV.delete(authSessionStorageKey(current.sessionId));
    } else {
      await env.BILLING_KV.delete(authSessionStorageKey(current.sessionId));
      await untrackUserSession(env, current.user.id, current.sessionId);
    }
  } else {
    const sessionId = readSessionId(request);
    if (sessionId && env.BILLING_KV) {
      await env.BILLING_KV.delete(authSessionStorageKey(sessionId));
    }
  }

  const headers = new Headers();
  headers.append("set-cookie", clearSessionCookie(request));
  applySecurityHeaders?.(headers);
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("cache-control", "no-store");

  return new Response(
    JSON.stringify({ ok: true, allSessions: all }),
    { status: 200, headers },
  );
}

export async function getMe(
  request: Request,
  env: AuthEnv,
  applySecurityHeaders?: SecurityHeadersFn,
): Promise<Response> {
  const session = await getSessionUser(request, env);
  if (!session) {
    return json(
      {
        authenticated: false,
        user: null,
        sessionToken: null,
        ...accessFlags(env),
      },
      { status: 200 },
      applySecurityHeaders,
    );
  }

  // Do not echo sessionToken on every /me (reduces token harvest surface).
  // Clients receive sessionToken only from login/register/adopt-token.
  return json(
    {
      authenticated: true,
      user: toPublicUser(session.user),
      ...(await adminFlags(session.user, env, request)),
      ...accessFlags(env),
    },
    { status: 200 },
    applySecurityHeaders,
  );
}

export function paymentEnforcementEnabled(env: Pick<AuthEnv, "TRANSIT_REQUIRE_PAYMENT">): boolean {
  const v = env.TRANSIT_REQUIRE_PAYMENT?.trim().toLowerCase();
  return v === "1" || v === "true" || v === "yes";
}

/** Stripe is optional unless TRANSIT_REQUIRE_PAYMENT is on. */
export function userHasFeatureAccess(user: UserRecord, env: Pick<AuthEnv, "TRANSIT_REQUIRE_PAYMENT">): boolean {
  return !paymentEnforcementEnabled(env) || Boolean(user.transitPaid);
}

export function accessFlags(env: AuthEnv): { paymentRequired: boolean } {
  return { paymentRequired: paymentEnforcementEnabled(env) };
}

/**
 * Mark a user as transit-paid (used by hardened Stripe webhook later).
 */
export async function setUserTransitPaid(
  env: AuthEnv,
  userId: string,
  paid: boolean,
  source?: "stripe" | "admin",
): Promise<UserRecord | null> {
  if (!env.BILLING_KV) return null;
  const raw = await env.BILLING_KV.get(userKey(userId));
  if (!raw) return null;
  const user = JSON.parse(raw) as UserRecord;
  user.transitPaid = paid;
  if (!paid) delete user.transitSource;
  else if (source) user.transitSource = source;
  await env.BILLING_KV.put(userKey(userId), JSON.stringify(user));
  return user;
}

/** Grant or revoke the under-$20 unlimited sign-in key entitlement. */
export async function setUserUnlimitedKeys(
  env: AuthEnv,
  userId: string,
  unlimited: boolean,
  source?: "stripe" | "admin",
): Promise<UserRecord | null> {
  if (!env.BILLING_KV) return null;
  const raw = await env.BILLING_KV.get(userKey(userId));
  if (!raw) return null;
  const user = JSON.parse(raw) as UserRecord;
  const seal = privilegeSeal("unlimited-key", user.fingerprint);
  if (!seal) return null;
  user.unlimitedKeys = unlimited;
  if (unlimited) {
    user.unlimitedKeySeal = seal;
    if (source) user.unlimitedKeySource = source;
  } else {
    delete user.unlimitedKeySeal;
    delete user.unlimitedKeySource;
  }
  await env.BILLING_KV.put(userKey(userId), JSON.stringify(user));
  return user;
}

/** Grant or revoke the market executive-summary subscription on an existing account. */
export async function setUserMarketReportAccess(
  env: AuthEnv,
  userId: string,
  active: boolean,
  source?: "stripe" | "admin",
  stripeCustomerId?: string | null,
): Promise<UserRecord | null> {
  if (!env.BILLING_KV) return null;
  const raw = await env.BILLING_KV.get(userKey(userId));
  if (!raw) return null;
  const user = JSON.parse(raw) as UserRecord;
  user.marketReportAccess = active;
  if (!active) {
    delete user.marketReportAccessSource;
    delete user.marketReportStripeCustomerId;
  } else {
    if (source) user.marketReportAccessSource = source;
    if (stripeCustomerId) user.marketReportStripeCustomerId = stripeCustomerId;
  }
  await env.BILLING_KV.put(userKey(userId), JSON.stringify(user));
  return user;
}

/**
 * Permanently remove a user account and related session/entitlement keys.
 * Does not delete Stripe-side customers; only app KV records.
 * Keeps payment:claimed:* ledger entries so a paid Checkout session cannot be
 * re-bound to a new account after deletion (anti-replay).
 * Returns public summary of what was removed, or null if user missing.
 */
export async function deleteUserAccount(
  env: AuthEnv,
  userId: string,
): Promise<{
  id: string;
  fingerprint: string;
  sessionsRevoked: number;
} | null> {
  if (!env.BILLING_KV || !userId) return null;
  const id = userId.trim().toLowerCase();
  if (!/^[a-f0-9]{16,64}$/.test(id)) return null;

  // Prefer exact key; also try original casing if caller passed mixed case
  let raw = await env.BILLING_KV.get(userKey(id));
  if (!raw && userId.trim() !== id) {
    raw = await env.BILLING_KV.get(userKey(userId.trim()));
  }
  if (!raw) return null;

  let user: UserRecord;
  try {
    user = JSON.parse(raw) as UserRecord;
  } catch {
    return null;
  }

  const storedId = (user.id || id).trim().toLowerCase() || id;
  const fp = (user.fingerprint || "").replace(/[\s:]/g, "").toLowerCase();

  // Revoke all tracked sessions for this user
  const sessions = await listUserSessions(env, storedId);
  // Also try non-normalized id if different
  const sessionsAlt =
    storedId !== userId.trim()
      ? await listUserSessions(env, userId.trim())
      : [];
  const allSessions = [...new Set([...sessions, ...sessionsAlt])];
  for (const sid of allSessions) {
    if (/^[a-f0-9]{32,128}$/i.test(sid)) {
      await env.BILLING_KV.delete(authSessionStorageKey(sid));
    }
  }
  await env.BILLING_KV.delete(userSessionsKey(storedId));
  if (user.id && user.id !== storedId) {
    await env.BILLING_KV.delete(userSessionsKey(user.id));
  }

  // Identity maps — only drop fingerprint if it points at this user (or empty)
  if (fp && /^[a-f0-9]{40}$|^[a-f0-9]{64}$/.test(fp)) {
    const mapped = await env.BILLING_KV.get(fingerprintKey(fp));
    if (!mapped || mapped === storedId || mapped === user.id || mapped === id) {
      await env.BILLING_KV.delete(fingerprintKey(fp));
    }
  }

  await env.BILLING_KV.delete(userKey(storedId));
  if (user.id && user.id !== storedId) {
    await env.BILLING_KV.delete(userKey(user.id));
  }

  // Entitlement record + linked payment:session mirror (not claim ledger)
  const entKey = `entitlement:user:${storedId}`;
  const entRaw = await env.BILLING_KV.get(entKey);
  if (entRaw) {
    try {
      const ent = JSON.parse(entRaw) as { sessionId?: string | null };
      const sid =
        typeof ent.sessionId === "string" ? ent.sessionId.trim() : "";
      if (sid && /^cs_[a-zA-Z0-9_]+$/.test(sid)) {
        await env.BILLING_KV.delete(`payment:session:${sid}`);
      }
    } catch {
      // ignore corrupt entitlement
    }
    await env.BILLING_KV.delete(entKey);
  }
  if (user.id && user.id !== storedId) {
    await env.BILLING_KV.delete(`entitlement:user:${user.id}`);
  }

  return {
    id: storedId,
    fingerprint: fp || user.fingerprint || "",
    sessionsRevoked: allSessions.length,
  };
}

/**
 * Gate for paid / sensitive features (transit, nearby maps, contracting, etc.):
 * 1. Rate limit
 * 2. Must be logged in
 * 3. If TRANSIT_REQUIRE_PAYMENT, must have transitPaid
 */
export async function requireTransitAccess(
  request: Request,
  env: AuthEnv,
  applySecurityHeaders?: SecurityHeadersFn,
  options?: {
    rateKey?: string;
    rateLimit?: number;
    featureName?: string;
  },
): Promise<Response | null> {
  const rateKey = options?.rateKey ?? "transit";
  const rateLimit = options?.rateLimit ?? 30;
  const featureName = options?.featureName ?? "Local Transit";

  // Durable when KV is present so multi-isolate spam cannot bypass in-memory only
  const limited = await rateLimitDurable(
    env,
    `${rateKey}:${clientIp(request)}`,
    rateLimit,
    60_000,
    applySecurityHeaders,
  );
  if (limited) return limited;

  if (!env.BILLING_KV) {
    return json(
      {
        error: "kv_missing",
        message: "App KV is not bound. Configure BILLING_KV in wrangler.json.",
        code: "auth_unavailable",
      },
      { status: 503 },
      applySecurityHeaders,
    );
  }

  const session = await getSessionUser(request, env);
  if (!session) {
    return json(
      {
        error: "login_required",
        code: "login_required",
        message: `Sign in with your PGP key to use ${featureName}.`,
      },
      { status: 401 },
      applySecurityHeaders,
    );
  }

  if (!userHasFeatureAccess(session.user, env)) {
    return json(
      {
        error: "payment_required",
        code: "payment_required",
        message: `${featureName} is locked until you complete Stripe checkout. Use Menu → Buy Stripe access ($20). Unlocks Transit, Nearby maps, Live Feed, Contracting (SAM.gov search), and web support chat after payment.`,
      },
      { status: 402 },
      applySecurityHeaders,
    );
  }

  return null;
}

/**
 * Login required only (no payment) — public-ish authenticated APIs.
 */
export async function requireLogin(
  request: Request,
  env: AuthEnv,
  applySecurityHeaders?: SecurityHeadersFn,
  options?: { rateKey?: string; rateLimit?: number },
): Promise<Response | null> {
  const limited = rateLimitOrNull(
    `${options?.rateKey ?? "login-api"}:${clientIp(request)}`,
    options?.rateLimit ?? 60,
    60_000,
    applySecurityHeaders,
  );
  if (limited) return limited;

  if (!env.BILLING_KV) {
    return json(
      {
        error: "kv_missing",
        code: "auth_unavailable",
        message: "App KV is not bound.",
      },
      { status: 503 },
      applySecurityHeaders,
    );
  }

  const session = await getSessionUser(request, env);
  if (!session) {
    return json(
      {
        error: "login_required",
        code: "login_required",
        message: "Sign in required.",
      },
      { status: 401 },
      applySecurityHeaders,
    );
  }
  return null;
}

export { SESSION_COOKIE };

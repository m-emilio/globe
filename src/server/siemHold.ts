/**
 * Extend the existing auth:ban KV record to every route except immutable assets.
 * A KV miss or error fails open so a storage blip does not blank the site.
 */
import { clientIp } from "./auth";
import { networkHash, readLogPepper } from "./pqcLogHash";

const cache = new Map<string, { exp: number; banned: boolean }>();

function remember(hash: string, banned: boolean): void {
  if (cache.size > 4000) {
    const first = cache.keys().next().value;
    if (first) cache.delete(first);
  }
  cache.set(hash, { exp: Date.now() + (banned ? 30_000 : 10_000), banned });
}

export async function networkPauseResponse(
  request: Request,
  env: { BILLING_KV?: KVNamespace; LOG_HASH_PEPPER?: string },
  applySecurityHeaders?: (headers: Headers) => void,
): Promise<Response | null> {
  try {
    if (request.headers.get("x-globe-siem-skip") === "1") return null;
    const path = new URL(request.url).pathname;
    if (path.startsWith("/dist/chunks/") || path.startsWith("/geo/")) return null;
    const ip = clientIp(request);
    if (!ip || ip === "unknown") return null;
    const hash = networkHash(ip, readLogPepper(env));
    if (!hash) return null;
    const hit = cache.get(hash);
    const banned = hit && hit.exp > Date.now()
      ? hit.banned
      : await readBan(env, hash);
    if (!banned) return null;
    const headers = new Headers({
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "retry-after": "60",
    });
    applySecurityHeaders?.(headers);
    return new Response(JSON.stringify({
      error: "banned",
      message: "This network is paused.",
    }), { status: 429, headers });
  } catch {
    return null;
  }
}

async function readBan(env: { BILLING_KV?: KVNamespace }, hash: string): Promise<boolean> {
  if (!env.BILLING_KV) {
    remember(hash, false);
    return false;
  }
  try {
    const value = await env.BILLING_KV.get("auth:ban:" + hash);
    const banned = Boolean(value);
    remember(hash, banned);
    return banned;
  } catch {
    return false;
  }
}

export function rememberNetworkPause(hash: string, banned: boolean): void {
  if (/^[a-f0-9]{64}$/.test(hash)) remember(hash, banned);
}

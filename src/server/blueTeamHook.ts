/**
 * Rate-limit denials are observed from auth.ts. This file must not import a
 * Durable Object (the PQC self-test bundles auth.ts). The denial is marked so
 * the access-log event can carry the limiter name. PR #28 calls noteLimiterDenial
 * with the same mark.
 */
import { networkHash, readLogPepper } from "./pqcLogHash";
import { parseSensitiveLimitKey } from "./blueTeamModel";
import { markLimiter } from "./siemEmit";

/** Record a 429/503 from rateLimitDurable when the key is an auth or admin limit. */
export async function observeDurableLimit(env: object, key: string, status: number): Promise<void> {
  if (status !== 429 && status !== 503) return;
  try {
    const parsed = parseSensitiveLimitKey(key);
    if (!parsed) return;
    const pepper = readLogPepper(env as { LOG_HASH_PEPPER?: string });
    const hash = parsed.ip && pepper ? networkHash(parsed.ip, pepper) : "";
    markLimiter(parsed.channel.toUpperCase(), hash);
  } catch {
    // The limiter response still returns.
  }
}

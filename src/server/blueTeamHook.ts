/**
 * Rate-limit denials are observed from auth.ts. That module is bundled by the
 * PQC self-test, so this file must not import a Durable Object.
 * The worker registers a sink that writes the sanitized signal.
 */
import { networkHash, readLogPepper } from "./pqcLogHash";
import { parseSensitiveLimitKey, sanitizeDefenseSignal, type DefenseSignal } from "./blueTeamModel";

type DefenseSink = (env: unknown, signal: DefenseSignal) => Promise<void>;
let sink: DefenseSink | null = null;

export function setDefenseSignalSink(fn: DefenseSink): void {
  sink = fn;
}

/**
 * Record a 429/503 from rateLimitDurable when the key is an auth or admin limit.
 * Callers type the env as the KV binding only. The Worker object may also carry LOG_HASH_PEPPER.
 */
export async function observeDurableLimit(env: object, key: string, status: number): Promise<void> {
  if (!sink || (status !== 429 && status !== 503)) return;
  try {
    const parsed = parseSensitiveLimitKey(key);
    if (!parsed) return;
    const pepper = readLogPepper(env as { LOG_HASH_PEPPER?: string });
    const network = parsed.ip && pepper ? networkHash(parsed.ip, pepper) : "";
    const signal = sanitizeDefenseSignal({
      at: Date.now(),
      kind: "rate_limit",
      status,
      path: parsed.channel,
      network,
    });
    if (!signal) return;
    await sink(env, signal);
  } catch {
    // The limiter response still returns.
  }
}

/**
 * Fire-and-forget SIEM emit. This file does not import a Durable Object so auth
 * bundles stay free of cloudflare:workers. The worker registers the sink.
 * Pending writes are flushed with flushSiem() via ctx.waitUntil.
 */
import { normalizeSiemEvent, type SiemEvent, type SiemInput } from "./siemEvent";

type Sink = (env: object, event: SiemEvent) => Promise<void>;
let sink: Sink | null = null;
const pending = new Set<Promise<void>>();
const limiterMarks: { at: number; limiter: string; network: string }[] = [];

export function setSiemSink(fn: Sink): void {
  sink = fn;
}

export function markLimiter(limiter: string, network: string): void {
  if (!/^[A-Z0-9_]{1,32}$/.test(limiter)) return;
  const hash = /^[a-f0-9]{64}$/.test(network) ? network : "";
  limiterMarks.push({ at: Date.now(), limiter, network: hash });
  if (limiterMarks.length > 30) limiterMarks.shift();
}

/** Attach a limiter name recorded during this request, if one is waiting. */
export function takeLimiterMark(network: string): string {
  const now = Date.now();
  for (let i = limiterMarks.length - 1; i >= 0; i--) {
    const mark = limiterMarks[i]!;
    if (now - mark.at > 2000) continue;
    if (!network || !mark.network || mark.network === network) return mark.limiter;
  }
  return "";
}

export function emitSiem(env: object, input: SiemInput): void {
  if (!sink) return;
  let event: SiemEvent;
  try {
    event = normalizeSiemEvent(input);
  } catch {
    return;
  }
  const write = sink(env, event).then(() => undefined, () => undefined);
  pending.add(write);
  void write.finally(() => pending.delete(write));
}

export function flushSiem(): Promise<void> {
  return Promise.all([...pending]).then(() => undefined);
}

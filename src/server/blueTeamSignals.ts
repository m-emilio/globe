/**
 * Bounded defense signals on the existing PurpleTeamDirectory Durable Object,
 * plus sign-in pauses on the existing auth:ban KV records.
 *
 * Never log or store a raw network address. `network` is networkHash(ip, pepper)
 * or empty when the pepper is missing.
 *
 * When enforceSensitiveLimit (AUTH_LIMITER / ADMIN_LIMITER / ELEVATE_LIMITER)
 * is about to return 429 or 503, call:
 *   void noteLimiterDenial(env, { limiter, status, network: networkHash(ip, readLogPepper(env)) });
 * Pass the peppered hash, never the client address. The access log stores the
 * denial with that limiter name. Do not pass the client address.
 */
import { purpleTeamDirectory, type PurpleTeamBindings } from "./purpleTeamDirectory";
import { networkHash, readLogPepper } from "./pqcLogHash";
import { markLimiter } from "./siemEmit";
import {
  probeLabel,
  sanitizeDefenseSignal,
  type DefenseSignal,
  type ProbeClass,
} from "./blueTeamModel";

export type DefenseEnv = {
  BILLING_KV?: KVNamespace;
  LOG_HASH_PEPPER?: string;
  PURPLE_TEAM_DIRECTORY?: PurpleTeamBindings["PURPLE_TEAM_DIRECTORY"];
};

export type SignInHold = {
  network: string;
  until: number | null;
  source: "blue" | "automatic";
};

export async function recordDefenseSignal(env: DefenseEnv, input: DefenseSignal): Promise<void> {
  const signal = sanitizeDefenseSignal(input);
  if (!signal || !env.PURPLE_TEAM_DIRECTORY) return;
  try {
    await purpleTeamDirectory(env as PurpleTeamBindings).noteDefenseSignal(signal);
  } catch {
    // Detection storage must not change the response that triggered it.
  }
}

export async function readDefenseSignals(env: DefenseEnv, since: number): Promise<DefenseSignal[] | null> {
  if (!env.PURPLE_TEAM_DIRECTORY) return null;
  try {
    const rows = await purpleTeamDirectory(env as PurpleTeamBindings).defenseSignals(since);
    return rows.flatMap((row) => {
      const clean = sanitizeDefenseSignal(row);
      return clean ? [clean] : [];
    });
  } catch {
    return null;
  }
}

export async function noteLimiterDenial(
  _env: DefenseEnv,
  denial: { limiter: "AUTH_LIMITER" | "ADMIN_LIMITER" | "ELEVATE_LIMITER"; status: 429 | 503; network: string },
): Promise<void> {
  if (denial.status !== 429 && denial.status !== 503) return;
  const network = /^[a-f0-9]{64}$/.test(denial.network) ? denial.network : "";
  markLimiter(denial.limiter, network);
}

export async function recordProbe(env: DefenseEnv, ip: string, probe: ProbeClass | "api-probe"): Promise<void> {
  const pepper = readLogPepper(env);
  const network = ip && ip !== "unknown" && pepper ? networkHash(ip, pepper) : "";
  await recordDefenseSignal(env, {
    at: Date.now(),
    kind: "probe",
    status: 404,
    path: probeLabel(probe),
    network,
  });
}

export async function listSignInHolds(env: DefenseEnv): Promise<SignInHold[] | null> {
  if (!env.BILLING_KV) return null;
  try {
    const listed = await env.BILLING_KV.list({ prefix: "auth:ban:", limit: 40 });
    const holds: SignInHold[] = [];
    for (const key of listed.keys) {
      const network = key.name.slice("auth:ban:".length);
      if (!/^[a-f0-9]{64}$/.test(network)) continue;
      const raw = await env.BILLING_KV.get(key.name);
      let until: number | null = null;
      let source: SignInHold["source"] = "automatic";
      if (raw && raw.startsWith("{")) {
        try {
          const parsed = JSON.parse(raw) as { until?: unknown; source?: unknown };
          if (parsed.source === "blue" && typeof parsed.until === "number" && Number.isFinite(parsed.until)) {
            source = "blue";
            until = parsed.until;
          }
        } catch {
          source = "automatic";
        }
      }
      holds.push({ network, until, source });
    }
    return holds;
  } catch {
    return null;
  }
}

export async function holdSignIn(env: DefenseEnv, network: string, minutes: number): Promise<boolean> {
  if (!env.BILLING_KV || !/^[a-f0-9]{64}$/.test(network)) return false;
  const until = Date.now() + minutes * 60_000;
  await env.BILLING_KV.put(
    "auth:ban:" + network,
    JSON.stringify({ until, source: "blue" }),
    { expirationTtl: minutes * 60 },
  );
  return true;
}

export async function releaseSignIn(env: DefenseEnv, network: string): Promise<boolean> {
  if (!env.BILLING_KV || !/^[a-f0-9]{64}$/.test(network)) return false;
  await env.BILLING_KV.delete("auth:ban:" + network);
  return true;
}

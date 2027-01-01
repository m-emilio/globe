/**
 * Bounded live-tail storm replay. The console can write a short burst of
 * synthetic SIEM events tagged with chosen key fingerprints and other fields,
 * then poll tail often enough to trip the live_tail_storm limiter.
 * Counts stay small so the page cannot be driven into the old reload loop.
 */
import { accountHash, readLogPepper } from "./pqcLogHash";
import {
  normalizeSiemEvent,
  SIEM_CATEGORIES,
  type SiemCategory,
  type SiemEvent,
} from "./siemEvent";

export const REPLAY_MAX_EVENTS = 24;
export const REPLAY_MAX_POLLS = 20;
export const REPLAY_MAX_LIST = 8;

const METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] as const;
const MODES = ["events", "poll", "both"] as const;

export type ReplayMode = (typeof MODES)[number];

export type ReplayPlan = {
  mode: ReplayMode;
  fingerprints: string[];
  accounts: string[];
  networks: string[];
  paths: string[];
  categories: SiemCategory[];
  actions: string[];
  statuses: number[];
  countries: string[];
  methods: string[];
  count: number;
  intervalMs: number;
  pollCount: number;
};

export type ReplayParse =
  | { ok: true; plan: ReplayPlan }
  | { ok: false; message: string };

function listOf(value: unknown): string[] {
  const raw = Array.isArray(value)
    ? value
    : typeof value === "string"
      ? value.split(/[\s,]+/)
      : [];
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string" && typeof item !== "number") continue;
    const text = String(item).trim();
    if (!text) continue;
    out.push(text);
    if (out.length >= REPLAY_MAX_LIST) break;
  }
  return out;
}

function hexId(value: string): string {
  return value.replace(/[\s:]/g, "").toLowerCase();
}

function clampInt(value: unknown, fallback: number, min: number, max: number): number {
  const n = typeof value === "number" ? value : typeof value === "string" ? Number(value) : NaN;
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

function pickMode(value: unknown): ReplayMode {
  return typeof value === "string" && (MODES as readonly string[]).includes(value) ? value as ReplayMode : "both";
}

export function parseReplay(body: unknown, env: { LOG_HASH_PEPPER?: string }): ReplayParse {
  const record = body && typeof body === "object" ? body as Record<string, unknown> : {};
  const fingerprints: string[] = [];
  for (const item of listOf(record.fingerprints)) {
    const hex = hexId(item);
    if (!/^[a-f0-9]{8,128}$/.test(hex)) {
      return { ok: false, message: "Each key fingerprint must be 8 to 128 hex characters." };
    }
    fingerprints.push(hex);
  }
  if (fingerprints.length && !readLogPepper(env)) {
    return { ok: false, message: "Set LOG_HASH_PEPPER before replaying key fingerprints." };
  }
  const accounts: string[] = [];
  for (const item of listOf(record.accounts)) {
    const hex = hexId(item);
    if (!/^[a-f0-9]{64}$/.test(hex)) {
      return { ok: false, message: "Each account hash must be 64 hex characters." };
    }
    accounts.push(hex);
  }
  const networks: string[] = [];
  for (const item of listOf(record.networks)) {
    const hex = hexId(item);
    if (!/^[a-f0-9]{64}$/.test(hex)) {
      return { ok: false, message: "Each network hash must be 64 hex characters." };
    }
    networks.push(hex);
  }
  const paths: string[] = [];
  for (const item of listOf(record.paths)) {
    if (!item.startsWith("/") || item.length > 80 || /[?#\s]/.test(item)) {
      return { ok: false, message: "Each path must start with / and stay under 80 characters." };
    }
    paths.push(item);
  }
  const categories: SiemCategory[] = [];
  for (const item of listOf(record.categories)) {
    if (!(SIEM_CATEGORIES as readonly string[]).includes(item)) {
      return { ok: false, message: "Unknown SIEM category." };
    }
    categories.push(item as SiemCategory);
  }
  const actions: string[] = [];
  for (const item of listOf(record.actions)) {
    if (!/^[a-z0-9_.:-]{1,64}$/i.test(item)) {
      return { ok: false, message: "Each action must be a short SIEM action name." };
    }
    actions.push(item);
  }
  const statuses: number[] = [];
  const statusItems = Array.isArray(record.statuses)
    ? record.statuses
    : typeof record.statuses === "string"
      ? record.statuses.split(/[\s,]+/).filter(Boolean)
      : [];
  for (const item of statusItems.slice(0, REPLAY_MAX_LIST)) {
    const n = typeof item === "number" ? item : Number(item);
    if (!Number.isInteger(n) || n < 0 || n > 599) {
      return { ok: false, message: "Each status must be an HTTP status from 0 to 599." };
    }
    statuses.push(n);
  }
  const countries: string[] = [];
  for (const item of listOf(record.countries)) {
    const code = item.toUpperCase();
    if (!/^[A-Z]{2}$/.test(code)) {
      return { ok: false, message: "Each country must be a two-letter code." };
    }
    countries.push(code);
  }
  const methods: string[] = [];
  for (const item of listOf(record.methods)) {
    const method = item.toUpperCase();
    if (!(METHODS as readonly string[]).includes(method)) {
      return { ok: false, message: "Each method must be an HTTP method." };
    }
    methods.push(method);
  }
  return {
    ok: true,
    plan: {
      mode: pickMode(record.mode),
      fingerprints,
      accounts,
      networks,
      paths: paths.length ? paths : ["/api/admin/blue-team/tail"],
      categories: categories.length ? categories : ["http"],
      actions: actions.length ? actions : ["get"],
      statuses: statuses.length ? statuses : [200],
      countries,
      methods: methods.length ? methods : ["GET"],
      count: clampInt(record.count, 16, 1, REPLAY_MAX_EVENTS),
      intervalMs: clampInt(record.intervalMs, 40, 0, 250),
      pollCount: clampInt(record.pollCount, 16, 1, REPLAY_MAX_POLLS),
    },
  };
}

function at<T>(rows: T[], index: number, fallback: T): T {
  return rows.length ? rows[index % rows.length]! : fallback;
}

export function buildReplayEvents(
  plan: ReplayPlan,
  env: { LOG_HASH_PEPPER?: string },
  now = Date.now(),
): SiemEvent[] {
  if (plan.mode === "poll") return [];
  const pepper = readLogPepper(env);
  const hashed = plan.fingerprints.map((fingerprint) => ({
    fingerprint,
    account: accountHash(fingerprint, pepper),
  })).filter((row) => row.account);
  const events: SiemEvent[] = [];
  for (let i = 0; i < plan.count; i++) {
    const key = hashed.length ? hashed[i % hashed.length]! : null;
    const account = key ? key.account : at(plan.accounts, i, "");
    const status = at(plan.statuses, i, 200);
    const ts = now - (plan.count - 1 - i) * plan.intervalMs;
    events.push(normalizeSiemEvent({
      ts,
      source: "admin",
      category: at(plan.categories, i, "http"),
      severity: status >= 500 ? "high" : status >= 400 ? "low" : "info",
      action: at(plan.actions, i, "get"),
      outcome: status >= 400 ? "fail" : "ok",
      status,
      method: at(plan.methods, i, "GET"),
      path: at(plan.paths, i, "/api/admin/blue-team/tail"),
      network: at(plan.networks, i, ""),
      account,
      country: at(plan.countries, i, ""),
      detail: {
        replay: "1",
        ...(key ? { fp: key.fingerprint.slice(0, 12) } : {}),
      },
    }, now));
  }
  return events;
}

export function replayAccounts(plan: ReplayPlan, env: { LOG_HASH_PEPPER?: string }): string[] {
  const pepper = readLogPepper(env);
  const fromKeys = plan.fingerprints.map((fingerprint) => accountHash(fingerprint, pepper)).filter(Boolean);
  return [...fromKeys, ...plan.accounts].slice(0, REPLAY_MAX_LIST);
}

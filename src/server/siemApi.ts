import { holdSignIn, releaseSignIn } from "./blueTeamSignals";
import { emitSiem } from "./siemEmit";
import { requestNetwork } from "./siemHttp";
import { rememberNetworkPause } from "./siemHold";
import { siemPage } from "./siemPage";
import type { SiemSearch } from "./siemStore";
import type { SiemEvent } from "./siemEvent";
import { networkHashOk, holdMinutes } from "./blueTeamModel";
import { purpleTeamDirectory, type PurpleTeamBindings } from "./purpleTeamDirectory";
import { buildReplayEvents, parseReplay, replayAccounts } from "./siemReplay";

type SiemEnv = Partial<PurpleTeamBindings> & { BILLING_KV?: KVNamespace; LOG_HASH_PEPPER?: string };

function openSiem(env: SiemEnv) {
  if (!env.PURPLE_TEAM_DIRECTORY || !env.PURPLE_TEAM_HOSTS) return null;
  return purpleTeamDirectory(env as PurpleTeamBindings);
}

export type SiemResult = {
  status: number;
  body: unknown;
  csv?: string;
  html?: Response;
  audit?: { action: string; detail: string };
};

function unavailable(): SiemResult {
  return { status: 503, body: { error: "siem_unavailable", message: "The SIEM store is not bound." } };
}

const tailHits = new Map<string, number[]>();

/** True when one network polls live tail faster than the console needs. */
function tailStorm(network: string, now: number): boolean {
  const recent = (tailHits.get(network) ?? []).filter((at) => now - at < 10_000);
  recent.push(now);
  tailHits.set(network, recent);
  if (tailHits.size > 200) {
    const oldest = tailHits.keys().next().value;
    if (oldest) tailHits.delete(oldest);
  }
  return recent.length > 12;
}

function span(url: URL, now: number): { from: number; to: number } {
  const toRaw = Number(url.searchParams.get("to"));
  const fromRaw = Number(url.searchParams.get("from"));
  const to = Number.isFinite(toRaw) && toRaw > 0 ? Math.min(toRaw, now + 60_000) : now;
  const from = Number.isFinite(fromRaw) && fromRaw > 0 ? fromRaw : to - 3_600_000;
  const start = Math.max(to - 30 * 86_400_000, Math.min(from, to));
  return { from: start, to };
}

function searchFrom(url: URL, now: number): SiemSearch {
  const range = span(url, now);
  const cursor = Number(url.searchParams.get("cursor"));
  return {
    q: (url.searchParams.get("q") ?? "").slice(0, 500),
    from: range.from,
    to: range.to,
    cursor: Number.isFinite(cursor) && cursor > 0 ? cursor : null,
    limit: 50,
  };
}

function csvCell(value: string | number): string {
  const text = String(value).replace(/[\u0000-\u001f]/g, " ");
  return /[",\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
}

function toCsv(events: SiemEvent[]): string {
  const header = ["ts", "severity", "category", "action", "outcome", "status", "method", "path", "network", "account", "country", "asn", "colo", "ua", "latencyMs"];
  const lines = [header.join(",")];
  for (const event of events) {
    lines.push([
      new Date(event.ts).toISOString(), event.severity, event.category, event.action, event.outcome,
      event.status, event.method, event.path, event.network, event.account, event.country, event.asn,
      event.colo, event.ua, event.latencyMs,
    ].map(csvCell).join(","));
  }
  return lines.join("\n");
}

export async function siemRead(request: Request, env: SiemEnv, applySecurityHeaders: (headers: Headers) => void): Promise<SiemResult> {
  const url = new URL(request.url);
  if (url.pathname === "/admin/blue-team" || url.pathname === "/admin/blue-team/") {
    return { status: 200, body: null, html: siemPage(applySecurityHeaders) };
  }
  const stub = openSiem(env);
  if (!stub) return unavailable();
  const now = Date.now();
  const sub = url.pathname.slice("/api/admin/blue-team".length) || "/";
  try {
    if (sub === "/" || sub === "/overview") {
      return { status: 200, body: await stub.overview(span(url, now).from, span(url, now).to) };
    }
    if (sub === "/search") {
      return { status: 200, body: await stub.search(searchFrom(url, now)) };
    }
    if (sub === "/histogram") {
      return { status: 200, body: await stub.histogram(searchFrom(url, now)) };
    }
    if (sub === "/tail") {
      const network = requestNetwork(request, env);
      if (tailStorm(network || "unknown", now)) {
        emitSiem(env, {
          source: "admin",
          category: "rate_limit",
          severity: "high",
          action: "live_tail_storm",
          outcome: "fail",
          status: 429,
          method: request.method,
          path: url.pathname,
          network,
          detail: { reason: "tail_poll" },
        });
        return { status: 429, body: { error: "rate_limited", message: "Live tail paused. The page was polling too quickly." } };
      }
      const after = Number(url.searchParams.get("after"));
      return { status: 200, body: await stub.tail(Number.isFinite(after) ? after : now) };
    }
    if (sub === "/event") {
      const event = await stub.event(url.searchParams.get("id") ?? "");
      return event
        ? { status: 200, body: { event } }
        : { status: 404, body: { error: "not_found", message: "Event not found." } };
    }
    if (sub === "/alerts") {
      const id = url.searchParams.get("id");
      if (id) return { status: 200, body: await stub.alertDetail(id) };
      return { status: 200, body: { alerts: await stub.alerts(url.searchParams.get("status") ?? "") } };
    }
    if (sub === "/cases") {
      const id = url.searchParams.get("id");
      if (id) return { status: 200, body: await stub.caseDetail(id) };
      return { status: 200, body: { cases: await stub.cases() } };
    }
    if (sub === "/rules") return { status: 200, body: { rules: await stub.rules() } };
    if (sub === "/export") {
      const events = await stub.exportRows(searchFrom(url, now));
      if ((url.searchParams.get("format") ?? "json") === "csv") {
        return { status: 200, body: null, csv: toCsv(events) };
      }
      return { status: 200, body: { events } };
    }
  } catch {
    return unavailable();
  }
  return { status: 404, body: { error: "not_found", message: "Unknown SIEM route." } };
}

export async function siemMutate(env: SiemEnv, body: unknown): Promise<SiemResult> {
  const stub = openSiem(env);
  const record = body && typeof body === "object" ? body as Record<string, unknown> : {};
  const op = typeof record.op === "string" ? record.op : "";
  try {
    if (op === "hold" || op === "release") {
      if (!networkHashOk(record.network)) {
        return { status: 400, body: { error: "invalid_network", message: "A 64-character network hash is required." } };
      }
      if (op === "release") {
        const removed = await releaseSignIn(env, record.network);
        if (!removed) return { status: 503, body: { error: "hold_unavailable", message: "The pause could not be cleared." } };
        rememberNetworkPause(record.network, false);
        return { status: 200, body: { ok: true }, audit: { action: "blue_release", detail: "lift " + record.network.slice(0, 12) } };
      }
      const minutes = holdMinutes(record.minutes);
      if (!minutes) return { status: 400, body: { error: "invalid_minutes", message: "Pause for 15, 30, or 60 minutes." } };
      const saved = await holdSignIn(env, record.network, minutes);
      if (!saved) return { status: 503, body: { error: "hold_unavailable", message: "The pause could not be stored." } };
      rememberNetworkPause(record.network, true);
      return {
        status: 200,
        body: { ok: true, minutes },
        audit: { action: "blue_hold", detail: minutes + "m " + record.network.slice(0, 12) },
      };
    }
    if (!stub) return unavailable();
    if (op === "alert") {
      const id = typeof record.id === "string" ? record.id : "";
      const status = typeof record.status === "string" ? record.status : "";
      const notes = typeof record.notes === "string" ? record.notes : "";
      const assignee = typeof record.assignee === "string" ? record.assignee : "";
      const saved = await stub.updateAlert(id, status, notes, assignee);
      return saved
        ? { status: 200, body: { ok: true }, audit: { action: "siem_alert", detail: status + " " + id.slice(0, 8) } }
        : { status: 400, body: { error: "invalid_alert", message: "Alert update was rejected." } };
    }
    if (op === "case") {
      const alert = typeof record.alert === "string" ? record.alert : "";
      const title = typeof record.title === "string" ? record.title : "";
      const created = await stub.createCase(alert, title);
      return created
        ? { status: 200, body: created, audit: { action: "siem_case", detail: created.id.slice(0, 8) } }
        : { status: 404, body: { error: "not_found", message: "Alert not found." } };
    }
    if (op === "note") {
      const id = typeof record.case === "string" ? record.case : "";
      const text = typeof record.text === "string" ? record.text : "";
      const saved = await stub.addCaseNote(id, text);
      return saved
        ? { status: 200, body: { ok: true }, audit: { action: "siem_case_note", detail: id.slice(0, 8) } }
        : { status: 400, body: { error: "invalid_note", message: "Case note was rejected." } };
    }
    if (op === "rule") {
      const id = typeof record.id === "string" ? record.id : "";
      const saved = await stub.setRule(id, record.enabled !== false && record.enabled !== "0");
      return saved
        ? { status: 200, body: { ok: true }, audit: { action: "siem_rule", detail: id + " " + (record.enabled === false ? "off" : "on") } }
        : { status: 400, body: { error: "invalid_rule", message: "Unknown rule." } };
    }
    if (op === "retention") {
      const days = typeof record.days === "number" ? record.days : Number(record.days);
      if (!Number.isFinite(days)) return { status: 400, body: { error: "invalid_retention", message: "Retention must be 1 to 30 days." } };
      const saved = await stub.setRetentionDays(days);
      return { status: 200, body: { days: saved }, audit: { action: "siem_retention", detail: saved + "d" } };
    }
    if (op === "replay_storm") {
      const parsed = parseReplay(record, env);
      if (!parsed.ok) return { status: 400, body: { error: "invalid_replay", message: parsed.message } };
      const events = buildReplayEvents(parsed.plan, env);
      let stored = 0;
      for (const event of events) {
        const written = await stub.ingest(event);
        if (written.stored) stored += 1;
      }
      emitSiem(env, {
        source: "admin",
        category: "admin",
        severity: "low",
        action: "live_tail_replay",
        outcome: "ok",
        status: 200,
        method: "POST",
        path: "/api/admin/blue-team/act",
        detail: {
          mode: parsed.plan.mode,
          stored: String(stored),
          polls: String(parsed.plan.mode === "events" ? 0 : parsed.plan.pollCount),
        },
      });
      return {
        status: 200,
        body: {
          ok: true,
          mode: parsed.plan.mode,
          stored,
          pollCount: parsed.plan.mode === "events" ? 0 : parsed.plan.pollCount,
          accounts: replayAccounts(parsed.plan, env),
          networks: parsed.plan.networks,
        },
        audit: { action: "siem_replay", detail: parsed.plan.mode + " " + stored },
      };
    }
  } catch {
    return unavailable();
  }
  return { status: 400, body: { error: "invalid_action", message: "Unknown SIEM action." } };
}

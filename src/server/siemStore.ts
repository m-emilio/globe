/**
 * SQLite Durable Object for the Blue Team SIEM.
 * Workers Analytics Engine is not bound on this Worker, and it cannot hold
 * alert state or ad-hoc field filters. One SQLite object gives indexed search,
 * histograms, and the alert queue with a hard row cap.
 */
import { DurableObject } from "cloudflare:workers";
import { escapeLike, parseSiemQuery, siemColumn, type SiemQuery, type SiemQueryField } from "./siemQuery";
import { ruleHits, rulesForEvent, siemRule, SIEM_RULES, type RuleStats } from "./siemRules";
import type { SiemEvent } from "./siemEvent";

export const SIEM_MAX_EVENTS = 20_000;
export const SIEM_DEFAULT_RETENTION_MS = 30 * 86_400_000;
export const SIEM_MAX_RETENTION_MS = 30 * 86_400_000;

type SqlRow = Record<string, string | number | null>;

function detailText(detail: Record<string, string>): string {
  return JSON.stringify(detail);
}

function readDetail(raw: string): Record<string, string> {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object") return {};
    const out: Record<string, string> = {};
    for (const [key, value] of Object.entries(parsed)) {
      if (typeof value === "string") out[key] = value.slice(0, 80);
    }
    return out;
  } catch {
    return {};
  }
}

function eventFromRow(row: SqlRow): SiemEvent {
  return {
    id: String(row.id ?? ""),
    ts: Number(row.ts ?? 0),
    source: String(row.source ?? "worker") as SiemEvent["source"],
    category: String(row.category ?? "http") as SiemEvent["category"],
    severity: String(row.severity ?? "info") as SiemEvent["severity"],
    action: String(row.action ?? ""),
    outcome: String(row.outcome ?? ""),
    status: Number(row.status ?? 0),
    method: String(row.method ?? ""),
    path: String(row.path ?? ""),
    latencyMs: Number(row.latency_ms ?? 0),
    network: String(row.network ?? ""),
    account: String(row.account ?? ""),
    country: String(row.country ?? ""),
    asn: String(row.asn ?? ""),
    colo: String(row.colo ?? ""),
    ua: String(row.ua ?? ""),
    ray: String(row.ray ?? ""),
    detail: readDetail(String(row.detail ?? "{}")),
  };
}

export type SiemSearch = {
  q: string;
  from: number;
  to: number;
  cursor: number | null;
  limit: number;
};

function where(search: SiemSearch): { sql: string; params: (string | number)[] } {
  const parsed: SiemQuery = parseSiemQuery(search.q);
  const clauses = ["ts >= ?", "ts <= ?"];
  const params: (string | number)[] = [search.from, search.to];
  if (search.cursor) {
    clauses.push("ts < ?");
    params.push(search.cursor);
  }
  for (const item of parsed.fields) {
    if (item.field === "status") {
      const status = Number(item.value);
      if (!Number.isInteger(status)) continue;
      clauses.push("status = ?");
      params.push(status);
      continue;
    }
    if (item.field === "path") {
      const like = item.value.includes("*")
        ? "%" + escapeLike(item.value.replace(/\*/g, "")) + "%"
        : escapeLike(item.value) + "%";
      clauses.push("path LIKE ? ESCAPE '\\'");
      params.push(like);
      continue;
    }
    clauses.push(siemColumn(item.field as SiemQueryField) + " = ?");
    params.push(item.value.slice(0, 80));
  }
  for (const word of parsed.text) {
    const like = "%" + escapeLike(word) + "%";
    clauses.push("(path LIKE ? ESCAPE '\\' OR action LIKE ? ESCAPE '\\' OR outcome LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\')");
    params.push(like, like, like, like);
  }
  return { sql: clauses.join(" AND "), params };
}

export class BlueTeamSiem extends DurableObject {
  private readonly hookEnv: { SIEM_ALERT_WEBHOOK?: string };

  constructor(ctx: DurableObjectState, env: unknown) {
    super(ctx, env);
    this.hookEnv = env as { SIEM_ALERT_WEBHOOK?: string };
    const sql = this.ctx.storage.sql;
    sql.exec(`CREATE TABLE IF NOT EXISTS events (
      id TEXT PRIMARY KEY, ts INTEGER NOT NULL, source TEXT NOT NULL, category TEXT NOT NULL,
      severity TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL, status INTEGER NOT NULL,
      method TEXT NOT NULL, path TEXT NOT NULL, latency_ms INTEGER NOT NULL, network TEXT NOT NULL,
      account TEXT NOT NULL, country TEXT NOT NULL, asn TEXT NOT NULL, colo TEXT NOT NULL,
      ua TEXT NOT NULL, ray TEXT NOT NULL, detail TEXT NOT NULL
    )`);
    sql.exec("CREATE INDEX IF NOT EXISTS events_ts ON events(ts)");
    sql.exec("CREATE INDEX IF NOT EXISTS events_cat_ts ON events(category, ts)");
    sql.exec("CREATE INDEX IF NOT EXISTS events_net_ts ON events(network, ts)");
    sql.exec("CREATE INDEX IF NOT EXISTS events_acct_ts ON events(account, ts)");
    sql.exec("CREATE INDEX IF NOT EXISTS events_status_ts ON events(status, ts)");
    sql.exec(`CREATE TABLE IF NOT EXISTS alerts (
      id TEXT PRIMARY KEY, ts INTEGER NOT NULL, rule TEXT NOT NULL, severity TEXT NOT NULL,
      status TEXT NOT NULL, network TEXT NOT NULL, account TEXT NOT NULL, title TEXT NOT NULL,
      summary TEXT NOT NULL, technique TEXT NOT NULL, notes TEXT NOT NULL, assignee TEXT NOT NULL,
      case_id TEXT NOT NULL, updated INTEGER NOT NULL
    )`);
    sql.exec("CREATE INDEX IF NOT EXISTS alerts_status ON alerts(status, ts)");
    sql.exec(`CREATE TABLE IF NOT EXISTS alert_events (
      alert_id TEXT NOT NULL, event_id TEXT NOT NULL, PRIMARY KEY (alert_id, event_id)
    )`);
    sql.exec(`CREATE TABLE IF NOT EXISTS cases (
      id TEXT PRIMARY KEY, ts INTEGER NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL, updated INTEGER NOT NULL
    )`);
    sql.exec(`CREATE TABLE IF NOT EXISTS case_timeline (
      id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL, ts INTEGER NOT NULL,
      kind TEXT NOT NULL, text TEXT NOT NULL
    )`);
    sql.exec("CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL)");
  }

  private retentionMs(): number {
    const row = this.ctx.storage.sql.exec<SqlRow>(
      "SELECT value FROM settings WHERE name = 'retention_ms'",
    ).toArray()[0];
    const parsed = Number(row?.value ?? SIEM_DEFAULT_RETENTION_MS);
    if (!Number.isFinite(parsed)) return SIEM_DEFAULT_RETENTION_MS;
    return Math.max(86_400_000, Math.min(SIEM_MAX_RETENTION_MS, Math.floor(parsed)));
  }

  private ruleEnabled(id: string): boolean {
    const row = this.ctx.storage.sql.exec<SqlRow>(
      "SELECT value FROM settings WHERE name = ?",
      "rule:" + id,
    ).toArray()[0];
    return row?.value !== "0";
  }

  private prune(now: number): void {
    const sql = this.ctx.storage.sql;
    sql.exec("DELETE FROM events WHERE ts < ?", now - this.retentionMs());
    sql.exec("DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY ts DESC LIMIT -1 OFFSET " + SIEM_MAX_EVENTS + ")");
    sql.exec("DELETE FROM alerts WHERE ts < ? AND status = 'closed'", now - this.retentionMs());
  }

  private count(sqlText: string, ...params: (string | number)[]): number {
    const row = this.ctx.storage.sql.exec<SqlRow>(sqlText, ...params).toArray()[0];
    return Number(row?.n ?? 0);
  }

  private openAlert(rule: string, network: string, account: string, since: number): string {
    const row = this.ctx.storage.sql.exec<SqlRow>(
      `SELECT id FROM alerts WHERE rule = ? AND network = ? AND account = ? AND status != 'closed' AND ts >= ? ORDER BY ts DESC LIMIT 1`,
      rule, network, account, since,
    ).toArray()[0];
    return row ? String(row.id) : "";
  }

  private linkEvent(alertId: string, eventId: string): void {
    if (!alertId || !eventId) return;
    this.ctx.storage.sql.exec(
      "INSERT OR IGNORE INTO alert_events (alert_id, event_id) VALUES (?, ?)",
      alertId, eventId,
    );
  }

  private async notify(alert: { id: string; rule: string; severity: string; title: string; network: string; ts: number }): Promise<void> {
    const url = this.hookEnv.SIEM_ALERT_WEBHOOK?.trim() ?? "";
    if (!url || (alert.severity !== "high" && alert.severity !== "critical")) return;
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      return;
    }
    if (parsed.protocol !== "https:") return;
    try {
      await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          alertId: alert.id,
          rule: alert.rule,
          severity: alert.severity,
          title: alert.title,
          network: alert.network.slice(0, 12),
          at: alert.ts,
        }),
        signal: AbortSignal.timeout(3000),
      });
    } catch {
      // Forwarding is best-effort and stays off when the secret is unset.
    }
  }

  private raise(ruleId: string, event: SiemEvent, summary: string): void {
    const rule = siemRule(ruleId);
    if (!rule || !this.ruleEnabled(ruleId)) return;
    const since = event.ts - rule.windowMin * 60_000;
    const network = ruleId === "rate_limit_storm" || ruleId === "error_spike" || ruleId === "stripe_signature"
      ? ""
      : event.network;
    const account = ruleId === "distributed_account" ? event.account : (ruleId === "admin_new_country" ? event.account : "");
    const existing = this.openAlert(ruleId, network, account, since);
    if (existing) {
      this.linkEvent(existing, event.id);
      return;
    }
    const id = crypto.randomUUID();
    this.ctx.storage.sql.exec(
      `INSERT INTO alerts (id, ts, rule, severity, status, network, account, title, summary, technique, notes, assignee, case_id, updated)
       VALUES (?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, '', '', '', ?)`,
      id, event.ts, ruleId, rule.severity, network, account, rule.title, summary.slice(0, 240), rule.technique, event.ts,
    );
    this.linkEvent(id, event.id);
    void this.notify({ id, rule: ruleId, severity: rule.severity, title: rule.title, network, ts: event.ts });
  }

  private evaluate(event: SiemEvent): void {
    for (const ruleId of rulesForEvent(event)) {
      const rule = siemRule(ruleId);
      if (!rule) continue;
      const needsNetwork = ruleId === "brute_force" || ruleId === "credential_stuffing" || ruleId === "scanner_burst" || ruleId === "elevate_abuse";
      if (needsNetwork && !event.network) continue;
      if ((ruleId === "distributed_account" || ruleId === "admin_new_country") && !event.account) continue;
      if (ruleId === "admin_new_country" && !event.country) continue;
      const since = event.ts - rule.windowMin * 60_000;
      const stats = this.statsFor(ruleId, event, since);
      if (!ruleHits(ruleId, stats)) continue;
      this.raise(ruleId, event, rule.summary);
    }
  }

  private statsFor(ruleId: string, event: SiemEvent, since: number): RuleStats {
    const empty: RuleStats = { count: 0, distinctAccounts: 0, distinctNetworks: 0, priorCountries: [], country: event.country };
    if (ruleId === "brute_force" || ruleId === "elevate_abuse" || ruleId === "scanner_burst") {
      const category = ruleId === "scanner_burst" ? "probe" : ruleId === "elevate_abuse" ? "admin" : "auth";
      const extra = ruleId === "elevate_abuse" ? " AND action = 'elevate_failed'" : ruleId === "brute_force" ? " AND outcome = 'fail'" : "";
      return {
        ...empty,
        count: this.count(
          "SELECT COUNT(*) AS n FROM events WHERE category = ? AND network = ? AND ts >= ?" + extra,
          category, event.network, since,
        ),
      };
    }
    if (ruleId === "credential_stuffing") {
      return {
        ...empty,
        distinctAccounts: this.count(
          "SELECT COUNT(DISTINCT account) AS n FROM events WHERE category = 'auth' AND outcome = 'fail' AND network = ? AND account != '' AND ts >= ?",
          event.network, since,
        ),
      };
    }
    if (ruleId === "distributed_account") {
      return {
        ...empty,
        distinctNetworks: this.count(
          "SELECT COUNT(DISTINCT network) AS n FROM events WHERE category = 'auth' AND outcome = 'fail' AND account = ? AND network != '' AND ts >= ?",
          event.account, since,
        ),
      };
    }
    if (ruleId === "admin_new_country") {
      const rows = this.ctx.storage.sql.exec<SqlRow>(
        "SELECT DISTINCT country FROM events WHERE category = 'admin' AND account = ? AND country != '' AND ts >= ? AND id != ?",
        event.account, since, event.id,
      ).toArray();
      return { ...empty, priorCountries: rows.map((row) => String(row.country ?? "")).filter(Boolean) };
    }
    if (ruleId === "rate_limit_storm") {
      return { ...empty, count: this.count("SELECT COUNT(*) AS n FROM events WHERE category = 'rate_limit' AND ts >= ?", since) };
    }
    if (ruleId === "stripe_signature") {
      return { ...empty, count: this.count("SELECT COUNT(*) AS n FROM events WHERE category = 'billing' AND outcome = 'fail' AND ts >= ?", since) };
    }
    if (ruleId === "error_spike") {
      return { ...empty, count: this.count("SELECT COUNT(*) AS n FROM events WHERE status >= 500 AND ts >= ?", since) };
    }
    return empty;
  }

  ingest(event: SiemEvent): { stored: boolean } {
    try {
      this.ctx.storage.sql.exec(
        `INSERT OR REPLACE INTO events (
          id, ts, source, category, severity, action, outcome, status, method, path, latency_ms,
          network, account, country, asn, colo, ua, ray, detail
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        event.id, event.ts, event.source, event.category, event.severity, event.action, event.outcome,
        event.status, event.method, event.path, event.latencyMs, event.network, event.account,
        event.country, event.asn, event.colo, event.ua, event.ray, detailText(event.detail),
      );
      this.evaluate(event);
      if (event.ts % 50 === 0) this.prune(event.ts);
      return { stored: true };
    } catch {
      return { stored: false };
    }
  }

  correlate(now = Date.now()): { ran: true } {
    this.prune(now);
    const probe: SiemEvent = {
      id: "correlate",
      ts: now,
      source: "worker",
      category: "http",
      severity: "info",
      action: "correlate",
      outcome: "ok",
      status: 200,
      method: "",
      path: "/",
      latencyMs: 0,
      network: "",
      account: "",
      country: "",
      asn: "",
      colo: "",
      ua: "",
      ray: "",
      detail: {},
    };
    for (const id of ["rate_limit_storm", "error_spike"]) {
      const rule = siemRule(id);
      if (!rule) continue;
      const stats = this.statsFor(id, probe, now - rule.windowMin * 60_000);
      if (ruleHits(id, stats)) this.raise(id, { ...probe, id: crypto.randomUUID(), category: id === "error_spike" ? "error" : "rate_limit", status: id === "error_spike" ? 500 : 429 }, rule.summary);
    }
    return { ran: true };
  }

  search(search: SiemSearch): { events: SiemEvent[]; next: number | null } {
    const limit = Math.max(1, Math.min(50, Math.floor(search.limit) || 50));
    const filter = where(search);
    const rows = this.ctx.storage.sql.exec<SqlRow>(
      "SELECT * FROM events WHERE " + filter.sql + " ORDER BY ts DESC LIMIT " + (limit + 1),
      ...filter.params,
    ).toArray();
    const page = rows.slice(0, limit).map(eventFromRow);
    const next = rows.length > limit ? page[page.length - 1]?.ts ?? null : null;
    return { events: page, next };
  }

  histogram(search: SiemSearch): { buckets: { t: number; count: number }[] } {
    const span = Math.max(60_000, search.to - search.from);
    const bucket = span <= 3_600_000 ? 60_000 : span <= 86_400_000 ? 900_000 : span <= 7 * 86_400_000 ? 3_600_000 : 86_400_000;
    const filter = where({ ...search, cursor: null });
    const rows = this.ctx.storage.sql.exec<SqlRow>(
      "SELECT (ts / " + bucket + ") * " + bucket + " AS t, COUNT(*) AS n FROM events WHERE " + filter.sql + " GROUP BY t ORDER BY t",
      ...filter.params,
    ).toArray();
    return { buckets: rows.map((row) => ({ t: Number(row.t ?? 0), count: Number(row.n ?? 0) })) };
  }

  overview(from: number, to: number): Record<string, unknown> {
    const span = Math.max(1, Math.floor((to - from) / 1000));
    const events = this.count("SELECT COUNT(*) AS n FROM events WHERE ts >= ? AND ts <= ?", from, to);
    const authTotal = this.count("SELECT COUNT(*) AS n FROM events WHERE category = 'auth' AND ts >= ? AND ts <= ?", from, to);
    const authFail = this.count("SELECT COUNT(*) AS n FROM events WHERE category = 'auth' AND outcome = 'fail' AND ts >= ? AND ts <= ?", from, to);
    const top = (column: string) => this.ctx.storage.sql.exec<SqlRow>(
      "SELECT " + column + " AS k, COUNT(*) AS n FROM events WHERE ts >= ? AND ts <= ? AND " + column + " != '' GROUP BY k ORDER BY n DESC LIMIT 8",
      from, to,
    ).toArray().map((row) => ({ key: String(row.k ?? ""), count: Number(row.n ?? 0) }));
    const open = this.ctx.storage.sql.exec<SqlRow>(
      "SELECT severity AS k, COUNT(*) AS n FROM alerts WHERE status != 'closed' GROUP BY severity",
    ).toArray().map((row) => ({ key: String(row.k ?? ""), count: Number(row.n ?? 0) }));
    const rules = this.ctx.storage.sql.exec<SqlRow>(
      "SELECT rule AS k, COUNT(*) AS n FROM alerts WHERE ts >= ? AND ts <= ? GROUP BY rule ORDER BY n DESC",
      from, to,
    ).toArray().map((row) => ({ key: String(row.k ?? ""), count: Number(row.n ?? 0) }));
    return {
      from, to,
      events,
      eventsPerSec: events === 0 ? null : Number((events / span).toFixed(3)),
      authFailRate: authTotal === 0 ? null : Number((authFail / authTotal).toFixed(3)),
      authTotal,
      authFail,
      categories: top("category"),
      countries: top("country"),
      asns: top("asn"),
      networks: top("network"),
      openAlerts: open,
      ruleHits: rules,
      retentionDays: Math.round(this.retentionMs() / 86_400_000),
    };
  }

  tail(after: number, limit = 100): { events: SiemEvent[] } {
    const cap = Math.max(1, Math.min(100, limit));
    const rows = this.ctx.storage.sql.exec<SqlRow>(
      "SELECT * FROM events WHERE ts > ? ORDER BY ts ASC LIMIT " + cap,
      after,
    ).toArray();
    return { events: rows.map(eventFromRow) };
  }

  event(id: string): SiemEvent | null {
    if (!/^[A-Za-z0-9-]{8,80}$/.test(id)) return null;
    const row = this.ctx.storage.sql.exec<SqlRow>("SELECT * FROM events WHERE id = ?", id).toArray()[0];
    return row ? eventFromRow(row) : null;
  }

  exportRows(search: SiemSearch): SiemEvent[] {
    const filter = where({ ...search, cursor: null });
    return this.ctx.storage.sql.exec<SqlRow>(
      "SELECT * FROM events WHERE " + filter.sql + " ORDER BY ts DESC LIMIT 1000",
      ...filter.params,
    ).toArray().map(eventFromRow);
  }

  alerts(status: string): SqlRow[] {
    const allowed = status === "new" || status === "acknowledged" || status === "investigating" || status === "closed";
    const rows = allowed
      ? this.ctx.storage.sql.exec<SqlRow>("SELECT * FROM alerts WHERE status = ? ORDER BY ts DESC LIMIT 80", status)
      : this.ctx.storage.sql.exec<SqlRow>("SELECT * FROM alerts ORDER BY ts DESC LIMIT 80");
    return rows.toArray();
  }

  alertDetail(id: string): { alert: SqlRow | null; events: SiemEvent[] } {
    if (!/^[A-Za-z0-9-]{8,80}$/.test(id)) return { alert: null, events: [] };
    const alert = this.ctx.storage.sql.exec<SqlRow>("SELECT * FROM alerts WHERE id = ?", id).toArray()[0] ?? null;
    const ids = this.ctx.storage.sql.exec<SqlRow>(
      "SELECT event_id FROM alert_events WHERE alert_id = ? LIMIT 20",
      id,
    ).toArray();
    const events: SiemEvent[] = [];
    for (const row of ids) {
      const found = this.event(String(row.event_id ?? ""));
      if (found) events.push(found);
    }
    return { alert, events };
  }

  updateAlert(id: string, status: string, notes: string, assignee: string): boolean {
    if (!/^[A-Za-z0-9-]{8,80}$/.test(id)) return false;
    if (!["new", "acknowledged", "investigating", "closed"].includes(status)) return false;
    const result = this.ctx.storage.sql.exec(
      "UPDATE alerts SET status = ?, notes = ?, assignee = ?, updated = ? WHERE id = ?",
      status, notes.slice(0, 500), assignee.slice(0, 40), Date.now(), id,
    );
    return result.rowsWritten > 0;
  }

  createCase(alertId: string, title: string): { id: string } | null {
    const detail = this.alertDetail(alertId);
    if (!detail.alert) return null;
    const id = crypto.randomUUID();
    const now = Date.now();
    const name = title.replace(/[\u0000-\u001f]/g, "").slice(0, 120) || String(detail.alert.title ?? "Case");
    this.ctx.storage.sql.exec(
      "INSERT INTO cases (id, ts, title, status, updated) VALUES (?, ?, ?, 'open', ?)",
      id, now, name, now,
    );
    this.ctx.storage.sql.exec("UPDATE alerts SET case_id = ?, status = 'investigating', updated = ? WHERE id = ?", id, now, alertId);
    this.ctx.storage.sql.exec(
      "INSERT INTO case_timeline (case_id, ts, kind, text) VALUES (?, ?, 'promote', ?)",
      id, now, "Opened from alert " + alertId,
    );
    return { id };
  }

  addCaseNote(caseId: string, text: string): boolean {
    if (!/^[A-Za-z0-9-]{8,80}$/.test(caseId)) return false;
    const note = text.replace(/[\u0000-\u001f]/g, "").slice(0, 500);
    if (!note) return false;
    const now = Date.now();
    this.ctx.storage.sql.exec(
      "INSERT INTO case_timeline (case_id, ts, kind, text) VALUES (?, ?, 'note', ?)",
      caseId, now, note,
    );
    this.ctx.storage.sql.exec("UPDATE cases SET updated = ? WHERE id = ?", now, caseId);
    return true;
  }

  cases(): SqlRow[] {
    return this.ctx.storage.sql.exec<SqlRow>("SELECT * FROM cases ORDER BY updated DESC LIMIT 40").toArray();
  }

  caseDetail(id: string): { case: SqlRow | null; timeline: SqlRow[]; alerts: SqlRow[] } {
    if (!/^[A-Za-z0-9-]{8,80}$/.test(id)) return { case: null, timeline: [], alerts: [] };
    const row = this.ctx.storage.sql.exec<SqlRow>("SELECT * FROM cases WHERE id = ?", id).toArray()[0] ?? null;
    const timeline = this.ctx.storage.sql.exec<SqlRow>(
      "SELECT ts, kind, text FROM case_timeline WHERE case_id = ? ORDER BY ts",
      id,
    ).toArray();
    const alerts = this.ctx.storage.sql.exec<SqlRow>(
      "SELECT id, ts, rule, severity, status, title FROM alerts WHERE case_id = ? ORDER BY ts",
      id,
    ).toArray();
    return { case: row, timeline, alerts };
  }

  rules(): { id: string; title: string; severity: string; technique: string; windowMin: number; threshold: number; summary: string; enabled: boolean }[] {
    return SIEM_RULES.map((rule) => ({ ...rule, enabled: this.ruleEnabled(rule.id) }));
  }

  setRule(id: string, enabled: boolean): boolean {
    if (!siemRule(id)) return false;
    this.ctx.storage.sql.exec(
      "INSERT INTO settings (name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value",
      "rule:" + id, enabled ? "1" : "0",
    );
    return true;
  }

  setRetentionDays(days: number): number {
    const clamped = Math.max(1, Math.min(30, Math.floor(days)));
    this.ctx.storage.sql.exec(
      "INSERT INTO settings (name, value) VALUES ('retention_ms', ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value",
      String(clamped * 86_400_000),
    );
    return clamped;
  }
}

export function openSiem(env: { BLUE_TEAM_SIEM?: DurableObjectNamespace<BlueTeamSiem> }): DurableObjectStub<BlueTeamSiem> | null {
  const namespace = env.BLUE_TEAM_SIEM;
  if (!namespace) return null;
  return namespace.get(namespace.idFromName("siem"));
}

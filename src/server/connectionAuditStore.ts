import { DurableObject } from "cloudflare:workers";
import type { AuditSnapshot, ConnectionEvent } from "../connectionAudit";
import { getSessionUser, readSessionId } from "./auth";
import { observeConnection } from "./connectionAudit";

const HISTORY_MS = 24 * 60 * 60_000;
const CAPACITY = 100;
const STREAMS = ["http-a", "http-b", "sockets"] as const;

// Keep high-volume HTTP traffic out of the live globe room and its history.
// Each stream is a bounded, expiring log, separate from the sealed admin actions.
export class ConnectionAuditStore extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS events (
      seq INTEGER PRIMARY KEY, recorded INTEGER NOT NULL, payload TEXT NOT NULL
    )`);
  }

  async append(event: ConnectionEvent): Promise<void> {
    const storage = this.ctx.storage;
    const sql = storage.sql;
    const now = Date.now();
    storage.transactionSync(() => {
      sql.exec("INSERT INTO events (recorded, payload) VALUES (?, ?)", now, JSON.stringify(event));
      sql.exec("DELETE FROM events WHERE seq <= last_insert_rowid() - ?", CAPACITY);
    });
    if (await storage.getAlarm() === null) await storage.setAlarm(now + HISTORY_MS);
  }

  recent(): ConnectionEvent[] {
    const rows = this.ctx.storage.sql.exec<{ payload: string }>(
      "SELECT payload FROM events WHERE recorded > ? ORDER BY seq DESC LIMIT ?", Date.now() - HISTORY_MS, CAPACITY,
    );
    return rows.toArray().map(row => JSON.parse(row.payload) as ConnectionEvent);
  }

  async alarm(): Promise<void> {
    const storage = this.ctx.storage;
    storage.sql.exec("DELETE FROM events WHERE recorded <= ?", Date.now() - HISTORY_MS);
    const { oldest } = storage.sql.exec<{ oldest: number | null }>("SELECT min(recorded) AS oldest FROM events").one();
    if (oldest !== null) await storage.setAlarm(oldest + HISTORY_MS);
  }
}

function stream(env: Env, name: typeof STREAMS[number]) {
  return env.CONNECTION_AUDIT.get(env.CONNECTION_AUDIT.idFromName(name));
}

export async function recordConnection(env: Env, event: ConnectionEvent) {
  const name = event.event === "HTTP" ? STREAMS[parseInt(event.id[0], 16) % 2] : "sockets";
  await stream(env, name).append(event);
}

export function auditUnavailable() {
  // Do not log an exception that could contain a URL or other client data.
  console.warn("Connection audit write unavailable");
}

function surface(path: string) {
  if (path === "/" || path === "/index.html") return "Globe";
  if (path.startsWith("/market") || path.startsWith("/api/market")) return "Marketplace";
  if (path.startsWith("/api/auth/")) return "Authentication";
  if (path.startsWith("/api/admin/") || path.startsWith("/admin/")) return "Administration";
  if (path.startsWith("/api/")) return "API";
  if (path.startsWith("/parties/")) return "Socket endpoint";
  if (path.startsWith("/dist/") || path.startsWith("/geo/")) return "Assets";
  return "Other";
}

export async function recordHttp(request: Request, env: Env, status: number, at: number) {
  const path = new URL(request.url).pathname;
  // Ignore automatic browser subresources, but keep direct HTTP clients, including
  // requests to files or unknown routes. Never persist paths, queries or bodies.
  const dest = request.headers.get("sec-fetch-dest") || "";
  const asset = path.startsWith("/dist/") || path.startsWith("/geo/") ||
    ["/favicon.ico", "/normalize.css", "/market.css", "/market.js", "/market-quotes.js"].includes(path);
  if (asset && /^(script|image|style|font|audio|video|track|worker)$/.test(dest)) return;
  let fingerprint: string | null | undefined = null;
  if (readSessionId(request)) {
    try {
      fingerprint = (await getSessionUser(request, env))?.user.fingerprint ?? null;
    } catch {
      fingerprint = undefined;
    }
  }
  const method = /^(GET|HEAD|POST|PUT|PATCH|OPTIONS|DELETE)$/.test(request.method) ? request.method : "Other";
  await recordConnection(env, {
    ...observeConnection(request, env, at, fingerprint),
    event: "HTTP", method, surface: surface(path), status,
  });
}

export async function readConnectionAudit(env: Env): Promise<AuditSnapshot> {
  const [live, ...logs] = await Promise.allSettled([
    env.Globe.get(env.Globe.idFromName("default")).liveAudit(),
    ...STREAMS.map(name => stream(env, name).recent()),
  ] as const);
  const incomplete = logs.some(result => result.status === "rejected");
  if (live.status === "rejected" && logs.every(result => result.status === "rejected")) {
    throw new Error("Connection audit unavailable");
  }
  const recent = logs.flatMap(result => result.status === "fulfilled" ? result.value : []);
  return {
    live: live.status === "fulfilled" ? live.value : null,
    recent: recent.sort((a, b) => b.at - a.at),
    incomplete, asOf: Date.now(),
  };
}

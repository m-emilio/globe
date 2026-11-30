import { DurableObject } from "cloudflare:workers";
import type { FulfillmentStatus, MarketOrder } from "../marketOrders";
import { MARKET_ITEMS, isMarketSku, type MarketSku } from "./market";

export const marketSessionPattern = /^cs_(test_|live_)?[a-zA-Z0-9]{8,200}$/;
const legacyPrefix = "market:order:";

export type MarketPurchase = Pick<MarketOrder, "sessionId" | "names" | "amountTotal" | "currency" | "orderedAt"> & {
  userId: string;
  skus: MarketSku[];
};
type OrderRow = Omit<MarketOrder, "names"> & { userId: string; skus: string; names: string };
export type MarketOrderBindings = { MARKET_ORDERS?: DurableObjectNamespace<MarketOrderStore> };
export function marketOrders(env: MarketOrderBindings) {
  if (!env.MARKET_ORDERS) throw new Error("Market order store is unavailable");
  return env.MARKET_ORDERS.get(env.MARKET_ORDERS.idFromName("market-order-ledger"));
}

function readOrder(row: OrderRow) {
  return { ...row, skus: JSON.parse(row.skus) as MarketSku[], names: JSON.parse(row.names) as string[] };
}

export class MarketOrderStore extends DurableObject<{ BILLING_KV?: KVNamespace }> {
  constructor(ctx: DurableObjectState, env: { BILLING_KV?: KVNamespace }) {
    super(ctx, env);
    const sql = ctx.storage.sql;
    sql.exec(`CREATE TABLE IF NOT EXISTS orders (
      sessionId TEXT PRIMARY KEY, userId TEXT NOT NULL, skus TEXT NOT NULL, names TEXT NOT NULL,
      amountTotal INTEGER, currency TEXT, orderedAt TEXT NOT NULL, fulfillment TEXT NOT NULL,
      updatedAt TEXT NOT NULL, revision INTEGER NOT NULL
    )`);
    sql.exec("CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL)");
    sql.exec("CREATE INDEX IF NOT EXISTS order_chronology ON orders (orderedAt DESC, sessionId DESC)");
    sql.exec("CREATE INDEX IF NOT EXISTS order_owner ON orders (userId, orderedAt DESC, sessionId DESC)");
    sql.exec(`CREATE TABLE IF NOT EXISTS fulfillment_events (
      sessionId TEXT NOT NULL, revision INTEGER NOT NULL, changedAt TEXT NOT NULL,
      changedBy TEXT NOT NULL, previous TEXT NOT NULL, status TEXT NOT NULL,
      PRIMARY KEY (sessionId, revision)
    )`);
  }

  async record(purchase: MarketPurchase) {
    this.insert(purchase);
    const row = this.findRow(purchase.sessionId);
    if (!row) throw new Error("Market order was not recorded");
    return row;
  }

  private insert(purchase: MarketPurchase) {
    const { sessionId, userId, skus, names, amountTotal, currency, orderedAt } = purchase;
    this.ctx.storage.sql.exec(`INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?, ?, 'received', ?, 0)
      ON CONFLICT(sessionId) DO NOTHING`,
      sessionId, userId, JSON.stringify(skus), JSON.stringify(names), amountTotal, currency, orderedAt, orderedAt);
  }

  private findRow(sessionId: string) {
    const row = this.ctx.storage.sql.exec<OrderRow>("SELECT * FROM orders WHERE sessionId = ?", sessionId).toArray()[0];
    return row ? readOrder(row) : null;
  }

  async find(sessionId: string) {
    const existing = this.findRow(sessionId);
    if (existing) return existing;
    const legacy = await this.readLegacy(sessionId);
    return legacy ? this.record(legacy) : null;
  }

  private async readLegacy(sessionId: string): Promise<MarketPurchase | null> {
    const data = await this.env.BILLING_KV?.get(legacyPrefix + sessionId);
    if (!data) return null;
    let raw: MarketPurchase & { paymentStatus?: string; recordedAt?: string };
    try { raw = JSON.parse(data); } catch { return null; }
    if (!raw || raw.paymentStatus !== "paid" || raw.sessionId !== sessionId || !marketSessionPattern.test(sessionId) ||
        typeof raw.userId !== "string" || !/^[a-f0-9]{16,64}$/i.test(raw.userId) || !raw.recordedAt ||
        !Number.isFinite(Date.parse(raw.recordedAt)) || !Array.isArray(raw.skus)) return null;
    const skus = raw.skus.filter(isMarketSku);
    if (!skus.length) return null;
    return {
      sessionId, userId: raw.userId, skus, names: skus.map((sku) => MARKET_ITEMS[sku].name),
      amountTotal: Number.isSafeInteger(raw.amountTotal) ? raw.amountTotal : null,
      currency: typeof raw.currency === "string" && /^[a-z]{3}$/.test(raw.currency) ? raw.currency : null,
      orderedAt: new Date(raw.recordedAt).toISOString(),
    };
  }

  private async importLegacy() {
    const kv = this.env.BILLING_KV;
    if (!kv) return false;
    const sql = this.ctx.storage.sql;
    const readCursor = () => sql.exec<{ value: string }>(
      "SELECT value FROM settings WHERE name = 'legacy-order-cursor'",
    ).toArray()[0]?.value;
    const cursor = readCursor();
    if (cursor === "done") return false;
    const page = await kv.list({ prefix: legacyPrefix, limit: 24, cursor });
    const records = await Promise.all(page.keys.map(key => this.readLegacy(key.name.slice(legacyPrefix.length))));
    return this.ctx.storage.transactionSync(() => {
      if (readCursor() === cursor) {
        for (const record of records) if (record) this.insert(record);
        sql.exec(`INSERT INTO settings VALUES ('legacy-order-cursor', ?)
          ON CONFLICT(name) DO UPDATE SET value = excluded.value`, page.list_complete ? "done" : page.cursor);
      }
      return readCursor() !== "done";
    });
  }

  async list(userId: string | null, after: string | null, status: FulfillmentStatus | null) {
    const importing = await this.importLegacy();
    const cursor = after ? this.findRow(after) : null;
    const conditions: string[] = [];
    const values: string[] = [];
    if (userId) { conditions.push("userId = ?"); values.push(userId); }
    if (status) { conditions.push("fulfillment = ?"); values.push(status); }
    if (after) {
      if (!cursor || (userId && cursor.userId !== userId)) return { orders: [], next: null, importing };
      conditions.push("(orderedAt, sessionId) < (?, ?)");
      values.push(cursor.orderedAt, after);
    }
    const where = conditions.length ? "WHERE " + conditions.join(" AND ") : "";
    const rows = this.ctx.storage.sql.exec<OrderRow>(
      `SELECT * FROM orders ${where} ORDER BY orderedAt DESC, sessionId DESC LIMIT 21`, ...values,
    ).toArray();
    const orders = rows.slice(0, 20).map(readOrder);
    return { orders, next: rows.length > 20 ? orders[19]!.sessionId : null, importing };
  }

  async history(sessionId: string) {
    const order = this.findRow(sessionId);
    if (!order) return null;
    return this.ctx.storage.sql.exec<{
      revision: number; changedAt: string; changedBy: string; previous: FulfillmentStatus; status: FulfillmentStatus;
    }>(`SELECT revision, changedAt, changedBy, previous, status FROM fulfillment_events
      WHERE sessionId = ? ORDER BY revision DESC LIMIT 30`, sessionId).toArray();
  }

  async update(sessionId: string, revision: number, status: FulfillmentStatus, actor: string) {
    return this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const row = sql.exec<OrderRow>("SELECT * FROM orders WHERE sessionId = ?", sessionId).toArray()[0];
      if (!row) return "missing";
      if (row.revision !== revision) return "conflict";
      if (row.fulfillment === status) return "saved";
      const at = new Date().toISOString();
      sql.exec("UPDATE orders SET fulfillment = ?, updatedAt = ?, revision = ? WHERE sessionId = ?",
        status, at, revision + 1, sessionId);
      sql.exec("INSERT INTO fulfillment_events VALUES (?, ?, ?, ?, ?, ?)",
        sessionId, revision + 1, at, actor, row.fulfillment, status);
      return "saved";
    });
  }
}

import { DurableObject } from "cloudflare:workers";
import type { FulfillmentStatus, MarketOrder } from "../marketOrders";
import { MARKET_ITEMS, isMarketSku, type MarketSku } from "./market";

export const marketSessionPattern = /^cs_(test_|live_)?[a-zA-Z0-9]{8,200}$/;
export const inquiryIdPattern = /^inq_[a-f0-9]{32}$/;
const legacyPrefix = "market:order:";

export type MarketInquiryInput = {
  userId: string;
  productId: string;
  name: string;
  category: string;
  note: string;
  quoteOnly: boolean;
  priceCents: number | null;
  currency: string | null;
  stripeSessionId: string | null;
};

export type MarketInquiry = {
  id: string;
  userId: string;
  productId: string;
  name: string;
  category: string;
  note: string;
  quoteOnly: boolean;
  priceCents: number | null;
  currency: string | null;
  stripeSessionId: string | null;
  orderedAt: string;
  fulfillment: FulfillmentStatus;
  updatedAt: string;
  revision: number;
};

type InquiryRow = Omit<MarketInquiry, "quoteOnly"> & { quoteOnly: number };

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

function readInquiry(row: InquiryRow): MarketInquiry {
  return { ...row, quoteOnly: row.quoteOnly === 1 };
}

function newInquiryId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return `inq_${hex}`;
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
    sql.exec(`CREATE TABLE IF NOT EXISTS inquiries (
      id TEXT PRIMARY KEY, userId TEXT NOT NULL, productId TEXT NOT NULL, name TEXT NOT NULL,
      category TEXT NOT NULL, note TEXT NOT NULL, quoteOnly INTEGER NOT NULL, priceCents INTEGER,
      currency TEXT, stripeSessionId TEXT, orderedAt TEXT NOT NULL, fulfillment TEXT NOT NULL,
      updatedAt TEXT NOT NULL, revision INTEGER NOT NULL
    )`);
    sql.exec("CREATE INDEX IF NOT EXISTS inquiry_owner ON inquiries (userId, orderedAt DESC, id DESC)");
    sql.exec("CREATE UNIQUE INDEX IF NOT EXISTS inquiry_stripe ON inquiries (stripeSessionId)");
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

  async createInquiry(input: MarketInquiryInput): Promise<{ inquiry: MarketInquiry; created: boolean }> {
    const created = this.ctx.storage.transactionSync(() => {
      if (input.stripeSessionId) {
        const existing = this.findInquiryByStripe(input.stripeSessionId);
        if (existing) return { inquiry: existing, created: false };
      }
      const id = newInquiryId();
      const at = new Date().toISOString();
      this.ctx.storage.sql.exec(
        `INSERT INTO inquiries (
          id, userId, productId, name, category, note, quoteOnly, priceCents, currency,
          stripeSessionId, orderedAt, fulfillment, updatedAt, revision
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'received', ?, 0)`,
        id, input.userId, input.productId, input.name, input.category, input.note,
        input.quoteOnly ? 1 : 0, input.priceCents, input.currency, input.stripeSessionId, at, at,
      );
      const inquiry = this.findInquiry(id);
      if (!inquiry) throw new Error("Inquiry was not recorded");
      return { inquiry, created: true };
    });
    return created;
  }

  private findInquiry(id: string): MarketInquiry | null {
    const row = this.ctx.storage.sql.exec<InquiryRow>("SELECT * FROM inquiries WHERE id = ?", id).toArray()[0];
    return row ? readInquiry(row) : null;
  }

  private findInquiryByStripe(sessionId: string): MarketInquiry | null {
    const row = this.ctx.storage.sql.exec<InquiryRow>(
      "SELECT * FROM inquiries WHERE stripeSessionId = ?", sessionId,
    ).toArray()[0];
    return row ? readInquiry(row) : null;
  }

  async listInquiries(userId: string | null, limit = 40): Promise<MarketInquiry[]> {
    const cap = Math.min(Math.max(limit, 1), 50);
    const rows = userId
      ? this.ctx.storage.sql.exec<InquiryRow>(
          "SELECT * FROM inquiries WHERE userId = ? ORDER BY orderedAt DESC, id DESC LIMIT ?", userId, cap,
        ).toArray()
      : this.ctx.storage.sql.exec<InquiryRow>(
          "SELECT * FROM inquiries ORDER BY orderedAt DESC, id DESC LIMIT ?", cap,
        ).toArray();
    return rows.map(readInquiry);
  }

  async updateInquiry(id: string, revision: number, status: FulfillmentStatus) {
    return this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const row = sql.exec<InquiryRow>("SELECT * FROM inquiries WHERE id = ?", id).toArray()[0];
      if (!row) return "missing";
      if (row.revision !== revision) return "conflict";
      if (row.fulfillment === status) return "saved";
      const at = new Date().toISOString();
      sql.exec("UPDATE inquiries SET fulfillment = ?, updatedAt = ?, revision = ? WHERE id = ?",
        status, at, revision + 1, id);
      return "saved";
    });
  }
}

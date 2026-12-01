/**
 * KV-backed market reports and hardware catalog, plus quote inquiries.
 * Report destination URLs stay in BILLING_KV. Subscribers are redirected
 * through /market/executive-reports/:id, which checks access again.
 */

import { BodyLimitError } from "./boundedBody";
import {
  bodyTooLargeResponse,
  clientIp,
  getSessionUser,
  isAdminUserWithKv,
  rateLimitDurable,
  readJsonBody,
  type AuthEnv,
} from "./auth";
import {
  PRODUCT_ID,
  REPORT_ID,
  SEED_PRODUCTS,
  SEED_REPORTS,
  canonicalHttpsUrl,
  parseHardwareDraft,
  parseReportDraft,
  projectExecutiveReports,
  publicHardwareProduct,
  reportById,
  sortReports,
  type ExecReport,
  type HardwareDocument,
  type HardwareProduct,
  type ReportDocument,
} from "./marketCatalog";
import { marketOrders, type MarketOrderBindings } from "./marketOrderStore";

export type MarketDeskEnv = AuthEnv & MarketOrderBindings;

const REPORTS_KEY = "market:exec-reports:v1";
const HARDWARE_KEY = "market:hardware:v1";
const MAX_REPORTS = 400;
const MAX_PRODUCTS = 200;

type SecurityHeadersFn = (headers: Headers) => void;

function json(data: unknown, init?: ResponseInit, applySecurityHeaders?: SecurityHeadersFn) {
  const headers = new Headers(init?.headers);
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("cache-control", "no-store");
  applySecurityHeaders?.(headers);
  return new Response(JSON.stringify(data), { ...init, headers });
}

function newId(prefix: "rpt" | "hw"): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return `${prefix}_${hex}`;
}

async function readDocument<T>(env: MarketDeskEnv, key: string, seed: T, valid: (value: unknown) => value is T): Promise<T> {
  if (!env.BILLING_KV) throw new Error("kv_missing");
  const raw = await env.BILLING_KV.get(key);
  if (!raw) {
    await env.BILLING_KV.put(key, JSON.stringify(seed));
    return seed;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("catalog_corrupt");
  }
  if (!valid(parsed)) throw new Error("catalog_corrupt");
  return parsed;
}

function isReportDocument(value: unknown): value is ReportDocument {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const doc = value as ReportDocument;
  if (typeof doc.revision !== "number" || !Number.isSafeInteger(doc.revision) || doc.revision < 1) return false;
  if (!Array.isArray(doc.reports) || doc.reports.length > MAX_REPORTS) return false;
  return doc.reports.every((report) => report && REPORT_ID.test(report.id) && typeof report.url === "string" && typeof report.title === "string");
}

function isHardwareDocument(value: unknown): value is HardwareDocument {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const doc = value as HardwareDocument;
  if (typeof doc.revision !== "number" || !Number.isSafeInteger(doc.revision) || doc.revision < 1) return false;
  if (!Array.isArray(doc.products) || doc.products.length > MAX_PRODUCTS) return false;
  return doc.products.every((product) => product && PRODUCT_ID.test(product.id) && typeof product.name === "string");
}

export async function readReportDocument(env: MarketDeskEnv): Promise<ReportDocument> {
  return readDocument(env, REPORTS_KEY, SEED_REPORTS, isReportDocument);
}

export async function readHardwareDocument(env: MarketDeskEnv): Promise<HardwareDocument> {
  return readDocument(env, HARDWARE_KEY, SEED_PRODUCTS, isHardwareDocument);
}

async function writeDocument(env: MarketDeskEnv, key: string, doc: ReportDocument | HardwareDocument) {
  if (!env.BILLING_KV) throw new Error("kv_missing");
  await env.BILLING_KV.put(key, JSON.stringify(doc));
}

export async function userCanReadMarketReports(
  request: Request,
  env: MarketDeskEnv,
  user: NonNullable<Awaited<ReturnType<typeof getSessionUser>>>["user"],
): Promise<boolean> {
  if (user.marketReportAccess) return true;
  return isAdminUserWithKv(user, env, request);
}

function revisionOf(body: unknown): number | null {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  const revision = (body as { revision?: unknown }).revision;
  if (typeof revision !== "number" || !Number.isSafeInteger(revision) || revision < 1) return null;
  return revision;
}

function idOf(body: unknown): string {
  if (!body || typeof body !== "object" || Array.isArray(body)) return "";
  const id = (body as { id?: unknown }).id;
  return typeof id === "string" ? id.trim() : "";
}

async function readBody(request: Request, applySecurityHeaders?: SecurityHeadersFn): Promise<
  { ok: true; body: unknown } | { ok: false; response: Response }
> {
  try {
    return { ok: true, body: await readJsonBody(request, 16_384) };
  } catch (error) {
    if (error instanceof BodyLimitError) return { ok: false, response: bodyTooLargeResponse(applySecurityHeaders) };
    return { ok: false, response: json({ error: "invalid_payload" }, { status: 400 }, applySecurityHeaders) };
  }
}

function unavailable(error: unknown, applySecurityHeaders?: SecurityHeadersFn) {
  const code = error instanceof Error && (error.message === "kv_missing" || error.message === "catalog_corrupt")
    ? error.message
    : "catalog_unavailable";
  return json({ error: code }, { status: 503 }, applySecurityHeaders);
}

export async function executiveReportsResponse(
  request: Request,
  env: MarketDeskEnv,
  applySecurityHeaders?: SecurityHeadersFn,
): Promise<Response> {
  const limited = await rateLimitDurable(env, `market:reports:${clientIp(request)}`, 60, 60_000, applySecurityHeaders);
  if (limited) return limited;
  try {
    const doc = await readReportDocument(env);
    const session = await getSessionUser(request, env);
    const access = session ? await userCanReadMarketReports(request, env, session.user) : false;
    return json(projectExecutiveReports(doc.reports, access), { status: 200 }, applySecurityHeaders);
  } catch (error) {
    return unavailable(error, applySecurityHeaders);
  }
}

/** Server-side gate. The stored URL is returned only as a redirect Location. */
export async function openExecutiveReport(request: Request, env: MarketDeskEnv): Promise<Response> {
  const headers = { "cache-control": "private, no-store", vary: "Cookie" };
  const limited = await rateLimitDurable(env, `market:report-open:${clientIp(request)}`, 40, 60_000);
  if (limited) return limited;
  const id = /^\/market\/executive-reports\/([^/]+)$/.exec(new URL(request.url).pathname)?.[1] || "";
  if (!REPORT_ID.test(id)) return new Response("Report not found", { status: 404, headers });
  let report: ExecReport | null = null;
  try {
    report = reportById((await readReportDocument(env)).reports, id);
  } catch {
    return new Response("Reports are temporarily unavailable", { status: 503, headers });
  }
  if (!report) return new Response("Report not found", { status: 404, headers });
  const session = await getSessionUser(request, env);
  if (!session) {
    return new Response(null, { status: 303, headers: { ...headers, location: "/?signin=market-reports" } });
  }
  const destination = canonicalHttpsUrl(report.url);
  if (!destination) return new Response("Report temporarily unavailable", { status: 503, headers });
  if (!await userCanReadMarketReports(request, env, session.user)) {
    console.log(JSON.stringify({ event: "market_report_denied", reportId: id }));
    const body = request.method === "HEAD" ? null : `<!doctype html>
<html lang="en"><meta charset="utf-8"><title>Subscription required</title>
<body style="font-family:Georgia,serif;background:#0c0b09;color:#f4f0e6;margin:48px auto;max-width:36rem">
<h1>Subscription required</h1>
<p>Market executive summary reports are available with an active subscription.</p>
<p><a href="/market#executive-reports">Return to Market</a></p>
</body></html>`;
    return new Response(body, {
      status: 403,
      headers: { ...headers, "content-type": "text/html; charset=utf-8" },
    });
  }
  console.log(JSON.stringify({ event: "market_report_open", reportId: id }));
  return new Response(null, { status: 302, headers: { ...headers, location: destination, "referrer-policy": "no-referrer" } });
}

export async function hardwareCatalogResponse(
  request: Request,
  env: MarketDeskEnv,
  applySecurityHeaders?: SecurityHeadersFn,
): Promise<Response> {
  const limited = await rateLimitDurable(env, `market:hardware:${clientIp(request)}`, 60, 60_000, applySecurityHeaders);
  if (limited) return limited;
  try {
    const doc = await readHardwareDocument(env);
    const products = doc.products.filter((product) => product.active).map(publicHardwareProduct);
    return json({ products }, { status: 200 }, applySecurityHeaders);
  } catch (error) {
    return unavailable(error, applySecurityHeaders);
  }
}

export async function getActiveHardwareProduct(env: MarketDeskEnv, id: string): Promise<HardwareProduct | null> {
  if (!PRODUCT_ID.test(id)) return null;
  const doc = await readHardwareDocument(env);
  const product = doc.products.find((item) => item.id === id && item.active) ?? null;
  return product;
}

/** Best-effort stock change after a paid checkout is recorded. Quote requests do not call this. */
export async function adjustHardwareStock(env: MarketDeskEnv, id: string, delta: number): Promise<void> {
  if (!env.BILLING_KV || !PRODUCT_ID.test(id) || !Number.isSafeInteger(delta) || delta === 0) return;
  const doc = await readHardwareDocument(env);
  const product = doc.products.find((item) => item.id === id);
  if (!product || product.stock === null) return;
  const next = product.stock + delta;
  if (next < 0 || next > 1_000_000) return;
  product.stock = next;
  product.updatedAt = new Date().toISOString();
  doc.revision += 1;
  await writeDocument(env, HARDWARE_KEY, doc);
}

export async function hardwareQuoteResponse(
  request: Request,
  env: MarketDeskEnv,
  applySecurityHeaders?: SecurityHeadersFn,
): Promise<Response> {
  const limited = await rateLimitDurable(env, `market:quote:${clientIp(request)}`, 10, 60_000, applySecurityHeaders);
  if (limited) return limited;
  const session = await getSessionUser(request, env);
  if (!session) return json({ error: "login_required", message: "Sign in to request a quote." }, { status: 401 }, applySecurityHeaders);
  const parsed = await readBody(request, applySecurityHeaders);
  if (!parsed.ok) return parsed.response;
  const productId = parsed.body && typeof parsed.body === "object" && !Array.isArray(parsed.body)
    && typeof (parsed.body as { productId?: unknown }).productId === "string"
    ? (parsed.body as { productId: string }).productId.trim()
    : "";
  const noteRaw = parsed.body && typeof parsed.body === "object" && !Array.isArray(parsed.body)
    ? (parsed.body as { note?: unknown }).note
    : "";
  const note = typeof noteRaw === "string" ? noteRaw.trim().slice(0, 500) : "";
  if (noteRaw !== undefined && noteRaw !== "" && typeof noteRaw !== "string") {
    return json({ error: "invalid_note" }, { status: 400 }, applySecurityHeaders);
  }
  if (/[\u0000-\u001F]/.test(note)) return json({ error: "invalid_note" }, { status: 400 }, applySecurityHeaders);
  try {
    const product = await getActiveHardwareProduct(env, productId);
    if (!product) return json({ error: "product_not_found" }, { status: 404 }, applySecurityHeaders);
    if (product.availability === "unavailable" || product.stock === 0) {
      return json({ error: "unavailable", message: "This listing is not available." }, { status: 409 }, applySecurityHeaders);
    }
    const { inquiry } = await marketOrders(env).createInquiry({
      userId: session.user.id,
      productId: product.id,
      name: product.name,
      category: product.category,
      note,
      quoteOnly: true,
      priceCents: null,
      currency: null,
      stripeSessionId: null,
    });
    return json({
      requested: true,
      inquiry: {
        id: inquiry.id,
        name: inquiry.name,
        orderedAt: inquiry.orderedAt,
        fulfillment: inquiry.fulfillment,
      },
    }, { status: 201 }, applySecurityHeaders);
  } catch (error) {
    if (error instanceof Error && error.message === "Market order store is unavailable") {
      return json({ error: "orders_unavailable" }, { status: 503 }, applySecurityHeaders);
    }
    return unavailable(error, applySecurityHeaders);
  }
}

export type CatalogWrite =
  | { ok: true; status: number; body: unknown }
  | { ok: false; status: number; body: unknown };

export async function adminReadHardware(env: MarketDeskEnv): Promise<HardwareDocument> {
  return readHardwareDocument(env);
}

export async function adminWriteHardware(env: MarketDeskEnv, method: string, body: unknown): Promise<CatalogWrite> {
  const revision = revisionOf(body);
  if (!revision) return { ok: false, status: 400, body: { error: "invalid_revision" } };
  const doc = await readHardwareDocument(env);
  if (doc.revision !== revision) return { ok: false, status: 409, body: { error: "catalog_changed", revision: doc.revision } };
  const at = new Date().toISOString();
  if (method === "DELETE") {
    const id = idOf(body);
    if (!PRODUCT_ID.test(id)) return { ok: false, status: 400, body: { error: "invalid_product" } };
    const next = doc.products.filter((product) => product.id !== id);
    if (next.length === doc.products.length) return { ok: false, status: 404, body: { error: "product_not_found" } };
    const saved = { revision: doc.revision + 1, products: next };
    await writeDocument(env, HARDWARE_KEY, saved);
    return { ok: true, status: 200, body: saved };
  }
  const draft = parseHardwareDraft(body);
  if (!draft) return { ok: false, status: 400, body: { error: "invalid_product" } };
  if (method === "POST") {
    if (doc.products.length >= MAX_PRODUCTS) return { ok: false, status: 409, body: { error: "catalog_full" } };
    const product: HardwareProduct = { ...draft, id: newId("hw"), updatedAt: at };
    const saved = { revision: doc.revision + 1, products: [...doc.products, product] };
    await writeDocument(env, HARDWARE_KEY, saved);
    return { ok: true, status: 201, body: saved };
  }
  if (method === "PUT") {
    const id = idOf(body);
    if (!PRODUCT_ID.test(id)) return { ok: false, status: 400, body: { error: "invalid_product" } };
    const index = doc.products.findIndex((product) => product.id === id);
    if (index < 0) return { ok: false, status: 404, body: { error: "product_not_found" } };
    const products = doc.products.slice();
    products[index] = { ...draft, id, updatedAt: at };
    const saved = { revision: doc.revision + 1, products };
    await writeDocument(env, HARDWARE_KEY, saved);
    return { ok: true, status: 200, body: saved };
  }
  return { ok: false, status: 405, body: { error: "method_not_allowed" } };
}

export async function adminReadReports(env: MarketDeskEnv) {
  const doc = await readReportDocument(env);
  return { revision: doc.revision, reports: sortReports(doc.reports) };
}

export async function adminWriteReports(env: MarketDeskEnv, method: string, body: unknown): Promise<CatalogWrite> {
  const revision = revisionOf(body);
  if (!revision) return { ok: false, status: 400, body: { error: "invalid_revision" } };
  const doc = await readReportDocument(env);
  if (doc.revision !== revision) return { ok: false, status: 409, body: { error: "catalog_changed", revision: doc.revision } };
  const at = new Date().toISOString();
  if (method === "DELETE") {
    const id = idOf(body);
    if (!REPORT_ID.test(id)) return { ok: false, status: 400, body: { error: "invalid_report" } };
    const next = doc.reports.filter((report) => report.id !== id);
    if (next.length === doc.reports.length) return { ok: false, status: 404, body: { error: "report_not_found" } };
    const saved = { revision: doc.revision + 1, reports: next };
    await writeDocument(env, REPORTS_KEY, saved);
    return { ok: true, status: 200, body: { revision: saved.revision, reports: sortReports(saved.reports) } };
  }
  const draft = parseReportDraft(body);
  if (!draft) return { ok: false, status: 400, body: { error: "invalid_report" } };
  if (method === "POST") {
    if (doc.reports.length >= MAX_REPORTS) return { ok: false, status: 409, body: { error: "catalog_full" } };
    const report: ExecReport = { ...draft, id: newId("rpt"), updatedAt: at };
    const saved = { revision: doc.revision + 1, reports: [...doc.reports, report] };
    await writeDocument(env, REPORTS_KEY, saved);
    return { ok: true, status: 201, body: { revision: saved.revision, reports: sortReports(saved.reports) } };
  }
  if (method === "PUT") {
    const id = idOf(body);
    if (!REPORT_ID.test(id)) return { ok: false, status: 400, body: { error: "invalid_report" } };
    const index = doc.reports.findIndex((report) => report.id === id);
    if (index < 0) return { ok: false, status: 404, body: { error: "report_not_found" } };
    const reports = doc.reports.slice();
    reports[index] = { ...draft, id, updatedAt: at };
    const saved = { revision: doc.revision + 1, reports };
    await writeDocument(env, REPORTS_KEY, saved);
    return { ok: true, status: 200, body: { revision: saved.revision, reports: sortReports(saved.reports) } };
  }
  return { ok: false, status: 405, body: { error: "method_not_allowed" } };
}

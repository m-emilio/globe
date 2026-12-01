/** Market executive-summary reports and the hardware/service catalog.
 * Prices are never accepted from the browser. Quote-only listings have no price.
 */

export const HARDWARE_CATEGORIES = ["Smart cards", "Drones", "Readers", "Service"] as const;
export type HardwareCategory = (typeof HARDWARE_CATEGORIES)[number];

export const AVAILABILITY = ["in_stock", "limited", "quote", "unavailable"] as const;
export type HardwareAvailability = (typeof AVAILABILITY)[number];

export type HardwareProduct = {
  id: string;
  name: string;
  category: HardwareCategory;
  description: string;
  /** Null when the listing is quote-only. USD cents. Never taken from the client on checkout. */
  priceCents: number | null;
  quoteOnly: boolean;
  imageUrl: string;
  /** Null when stock is not tracked. */
  stock: number | null;
  availability: HardwareAvailability;
  active: boolean;
  updatedAt: string;
};

export type ExecReport = {
  id: string;
  /** Calendar date the night was published, YYYY-MM-DD. */
  date: string;
  title: string;
  summary: string;
  url: string;
  updatedAt: string;
};

export type ReportDocument = { revision: number; reports: ExecReport[] };
export type HardwareDocument = { revision: number; products: HardwareProduct[] };

/** Stripe Price id for the report subscription. Not a secret key. */
export const REPORTS_PRICE_ID = /^price_[A-Za-z0-9]{8,80}$/;

export function isReportsPriceId(value: string): boolean {
  return REPORTS_PRICE_ID.test(value);
}

export const REPORT_ID = /^(?:seed-daily-hub|rpt_[a-f0-9]{32})$/;
export const PRODUCT_ID = /^(?:seed-[a-z0-9-]{1,48}|hw_[a-f0-9]{32})$/;

const SEED_AT = "2026-12-01T00:00:00.000Z";

export const SEED_REPORTS: ReportDocument = {
  revision: 1,
  reports: [
    {
      id: "seed-daily-hub",
      date: "2026-12-01",
      title: "BTC, ETH, ZEC & MSTR daily report — latest + history",
      summary:
        "Nightly executive summary of BTC, ETH, Zcash, MSTR and MSTR derivatives, and the MSTC ETF. Opens the report hub with the latest night and the archive of previous reports.",
      url: "https://cursor.com/canvas/store-b45c8560-da17-4abf-92d1-b9b25ac23d5c/ad8ef530-a718-4ade-b78b-b2b2445cb3f2",
      updatedAt: SEED_AT,
    },
  ],
};

function placeholder(product: Omit<HardwareProduct, "quoteOnly" | "priceCents" | "imageUrl" | "stock" | "availability" | "active" | "updatedAt">): HardwareProduct {
  return {
    ...product,
    quoteOnly: true,
    priceCents: null,
    imageUrl: "",
    stock: null,
    availability: "quote",
    active: true,
    updatedAt: SEED_AT,
  };
}

/** Clearly labeled placeholders. Prices are left unset for an admin to fill in. */
export const SEED_PRODUCTS: HardwareDocument = {
  revision: 1,
  products: [
    placeholder({
      id: "seed-smart-card",
      name: "Contact smart card (placeholder)",
      category: "Smart cards",
      description:
        "Placeholder listing for a contact smart card. No price is published. An admin can set a price or leave the listing as contact for quote.",
    }),
    placeholder({
      id: "seed-dual-card",
      name: "Dual-interface smart card (placeholder)",
      category: "Smart cards",
      description:
        "Placeholder listing for a dual-interface smart card. No price is published. An admin can set a price or leave the listing as contact for quote.",
    }),
    placeholder({
      id: "seed-reader",
      name: "Desktop smart card reader (placeholder)",
      category: "Readers",
      description:
        "Placeholder listing for a desktop smart card reader. No price is published. An admin can set a price or leave the listing as contact for quote.",
    }),
    placeholder({
      id: "seed-drone-inspect",
      name: "Inspection quadrotor (placeholder)",
      category: "Drones",
      description:
        "Placeholder listing for an inspection quadrotor. No price is published. An admin can set a price or leave the listing as contact for quote.",
    }),
    placeholder({
      id: "seed-drone-map",
      name: "Mapping drone (placeholder)",
      category: "Drones",
      description:
        "Placeholder listing for a mapping drone airframe. No price is published. An admin can set a price or leave the listing as contact for quote.",
    }),
    placeholder({
      id: "seed-service-provision",
      name: "Field provisioning service (placeholder)",
      category: "Service",
      description:
        "Placeholder service an admin can edit: on-site smart-card or drone provisioning. No price is published until an admin sets one or keeps it as contact for quote.",
    }),
  ],
};

export const REPORTS_TEASER =
  "A daily executive summary of BTC, ETH, Zcash, MSTR and MSTR derivatives, and the MSTC ETF. Published nightly at 8:00 PM Eastern Time. An active subscription opens the latest report and the archive of previous nights.";

export function isHttpsUrl(raw: string): boolean {
  try {
    const url = new URL(raw.trim());
    if (url.protocol !== "https:") return false;
    if (url.username || url.password) return false;
    const host = url.hostname.toLowerCase();
    if (!host || host === "localhost" || host.endsWith(".local") || host.endsWith(".localhost")) return false;
    return url.href.length <= 2000;
  } catch {
    return false;
  }
}

export function canonicalHttpsUrl(raw: string): string | null {
  if (!isHttpsUrl(raw)) return null;
  return new URL(raw.trim()).href;
}

function cleanText(value: unknown, max: number, multiline: boolean): string | null {
  if (typeof value !== "string") return null;
  const text = value.trim();
  if (!text || text.length > max) return null;
  const forbidden = multiline ? /[\u0000-\u0008\u000B\u000C\u000E-\u001F]/ : /[\u0000-\u001F]/;
  if (forbidden.test(text)) return null;
  return text;
}

export function isIsoDate(value: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const [year, month, day] = value.split("-").map(Number);
  if (!year || !month || !day) return false;
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

export function isHardwareCategory(value: unknown): value is HardwareCategory {
  return typeof value === "string" && (HARDWARE_CATEGORIES as readonly string[]).includes(value);
}

export function isAvailability(value: unknown): value is HardwareAvailability {
  return typeof value === "string" && (AVAILABILITY as readonly string[]).includes(value);
}

export type HardwareDraft = Omit<HardwareProduct, "id" | "updatedAt">;

export function parseHardwareDraft(input: unknown): HardwareDraft | null {
  if (!input || typeof input !== "object" || Array.isArray(input)) return null;
  const raw = input as Record<string, unknown>;
  const name = cleanText(raw.name, 120, false);
  const description = cleanText(raw.description, 2000, true);
  if (!name || !description || !isHardwareCategory(raw.category) || !isAvailability(raw.availability)) return null;
  if (typeof raw.quoteOnly !== "boolean" || typeof raw.active !== "boolean") return null;
  let priceCents: number | null = null;
  if (raw.priceCents !== null && raw.priceCents !== undefined) {
    if (typeof raw.priceCents !== "number" || !Number.isSafeInteger(raw.priceCents) || raw.priceCents < 50 || raw.priceCents > 100_000_000) {
      return null;
    }
    priceCents = raw.priceCents;
  }
  if (raw.quoteOnly) {
    if (priceCents !== null) return null;
  } else if (priceCents === null) {
    return null;
  }
  let stock: number | null = null;
  if (raw.stock !== null && raw.stock !== undefined) {
    if (typeof raw.stock !== "number" || !Number.isSafeInteger(raw.stock) || raw.stock < 0 || raw.stock > 1_000_000) return null;
    stock = raw.stock;
  }
  const imageUrl = typeof raw.imageUrl === "string" ? raw.imageUrl.trim() : null;
  if (imageUrl === null || imageUrl.length > 2000) return null;
  if (imageUrl && !canonicalHttpsUrl(imageUrl)) return null;
  return {
    name,
    category: raw.category,
    description,
    priceCents,
    quoteOnly: raw.quoteOnly,
    imageUrl: imageUrl ? canonicalHttpsUrl(imageUrl)! : "",
    stock,
    availability: raw.availability,
    active: raw.active,
  };
}

export type ReportDraft = Omit<ExecReport, "id" | "updatedAt">;

export function parseReportDraft(input: unknown): ReportDraft | null {
  if (!input || typeof input !== "object" || Array.isArray(input)) return null;
  const raw = input as Record<string, unknown>;
  const title = cleanText(raw.title, 160, false);
  const summary = cleanText(raw.summary, 600, true);
  const date = typeof raw.date === "string" ? raw.date.trim() : "";
  const url = typeof raw.url === "string" ? canonicalHttpsUrl(raw.url) : null;
  if (!title || !summary || !isIsoDate(date) || !url) return null;
  return { date, title, summary, url };
}

export function sortReports(reports: ExecReport[]): ExecReport[] {
  return [...reports].sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : a.id < b.id ? 1 : a.id > b.id ? -1 : 0));
}

/** Public view. The destination URL is never included; subscribers receive a same-origin gate path. */
export function projectExecutiveReports(reports: ExecReport[], access: boolean) {
  const sorted = sortReports(reports);
  return {
    title: "Market Executive Summary Reports",
    schedule: "Published nightly at 8:00 PM Eastern Time.",
    teaser: REPORTS_TEASER,
    access,
    reports: access
      ? sorted.map((report) => ({
          id: report.id,
          date: report.date,
          title: report.title,
          summary: report.summary,
          href: `/market/executive-reports/${report.id}`,
        }))
      : [],
  };
}

export function publicHardwareProduct(product: HardwareProduct) {
  return {
    id: product.id,
    name: product.name,
    category: product.category,
    description: product.description,
    quoteOnly: product.quoteOnly,
    priceCents: product.quoteOnly ? null : product.priceCents,
    imageUrl: product.imageUrl,
    stock: product.stock,
    availability: product.availability,
  };
}

export function reportById(reports: ExecReport[], id: string): ExecReport | null {
  if (!REPORT_ID.test(id)) return null;
  return reports.find((report) => report.id === id) ?? null;
}

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { build } from "esbuild";

const result = await build({
  entryPoints: ["src/server/marketCatalog.ts"],
  platform: "node",
  format: "esm",
  bundle: true,
  write: false,
});
const catalog = await import("data:text/javascript;base64," + Buffer.from(result.outputFiles[0].text).toString("base64"));

const locked = catalog.projectExecutiveReports(catalog.SEED_REPORTS.reports, false);
assert.equal(locked.access, false);
assert.deepEqual(locked.reports, []);
assert.equal(JSON.stringify(locked).includes("cursor.com"), false);
assert.match(locked.teaser, /8:00 PM Eastern/);
assert.match(locked.teaser, /BTC, ETH, Zcash, MSTR/);

const open = catalog.projectExecutiveReports(catalog.SEED_REPORTS.reports, true);
assert.equal(open.reports.length, 1);
assert.equal(open.reports[0].title, "BTC, ETH, ZEC & MSTR daily report — latest + history");
assert.equal(open.reports[0].href, "/market/executive-reports/seed-daily-hub");
assert.equal(open.reports[0].url, undefined);
assert.equal(JSON.stringify(open).includes("cursor.com"), false);
assert.equal(catalog.SEED_REPORTS.reports[0].url.startsWith("https://cursor.com/canvas/"), true);

for (const product of catalog.SEED_PRODUCTS.products) {
  assert.equal(product.quoteOnly, true);
  assert.equal(product.priceCents, null);
  assert.equal(product.active, true);
  assert.match(product.name, /placeholder/i);
}
assert.deepEqual(
  [...new Set(catalog.SEED_PRODUCTS.products.map((product) => product.category))].sort(),
  ["Drones", "Readers", "Service", "Smart cards"],
);

const quote = catalog.parseHardwareDraft({
  name: "Example reader",
  category: "Readers",
  description: "Admin-entered listing.",
  quoteOnly: true,
  priceCents: null,
  imageUrl: "",
  stock: null,
  availability: "quote",
  active: false,
});
assert.equal(quote.quoteOnly, true);
assert.equal(quote.priceCents, null);
assert.equal(catalog.parseHardwareDraft({ ...quote, quoteOnly: false, priceCents: null }), null);
assert.equal(catalog.parseHardwareDraft({ ...quote, quoteOnly: true, priceCents: 1000 }), null);
assert.equal(catalog.parseHardwareDraft({ ...quote, imageUrl: "javascript:alert(1)" }), null);
const priced = catalog.parseHardwareDraft({ ...quote, quoteOnly: false, priceCents: 12500, imageUrl: "https://example.com/reader.png" });
assert.equal(priced.priceCents, 12500);
assert.equal(priced.imageUrl, "https://example.com/reader.png");

const report = catalog.parseReportDraft({
  date: "2026-12-01",
  title: "Night note",
  summary: "Short summary.",
  url: "https://cursor.com/canvas/store-b45c8560-da17-4abf-92d1-b9b25ac23d5c/ad8ef530-a718-4ade-b78b-b2b2445cb3f2",
});
assert.equal(report.date, "2026-12-01");
assert.equal(catalog.parseReportDraft({ ...report, url: "http://example.com/report" }), null);
assert.equal(catalog.parseReportDraft({ ...report, date: "2026-02-31" }), null);
assert.equal(catalog.isReportsPriceId("price_1AbcdEfghijk"), true);
assert.equal(catalog.isReportsPriceId("price_short"), false);
assert.equal(catalog.isReportsPriceId("sk_live_secret"), false);
assert.equal(catalog.isReportsPriceId("price_has space"), false);

const page = readFileSync("public/market.html", "utf8");
const order = ["services-title", "practice-title", "templates-title", "executive-reports-title", "hardware-title", "orders-title"];
let cursor = -1;
for (const id of order) {
  const at = page.indexOf(`id="${id}"`);
  assert.ok(at > cursor, id);
  cursor = at;
}
assert.match(page, /Identity and physical access/);
assert.match(page, /18 frameworks/);
assert.match(page, /market-reports\/fedramp\.docx/);
const reports = readFileSync("src/server/marketReports.ts", "utf8");
for (const file of ["hipaa", "fips", "pci-dss", "sox", "gdpr", "glba", "nerc-cip", "nist", "iso-27001", "itar", "ics-ot", "cmmc", "fedramp", "ada", "fsma", "haccp", "iso-22000", "gfsi"]) {
  assert.match(page, new RegExp(`market-reports/${file}\\.docx`));
  assert.match(reports, new RegExp(`"${file}"`));
}
for (const file of ["ada", "fsma", "haccp", "iso-22000", "gfsi"]) {
  const bytes = readFileSync(`public/market-reports/${file}.docx`);
  assert.equal(bytes.subarray(0, 2).toString(), "PK");
  assert.ok(bytes.length > 20_000, file);
}
assert.match(page, /id="cart"/);
assert.match(page, /id="market-carousel"/);
assert.match(page, /id="carousel-prev"/);
assert.match(page, /id="carousel-next"/);
assert.equal(page.includes("cursor.com"), false);

console.log("Market desk checks passed");

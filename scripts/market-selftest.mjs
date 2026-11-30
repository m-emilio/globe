import assert from "node:assert/strict";
import { build } from "esbuild";

const result = await build({
  entryPoints: ["src/server/marketQuotes.ts"], platform: "node", format: "esm", bundle: true, write: false,
});
const { getMarketQuotes } = await import("data:text/javascript;base64," +
  Buffer.from(result.outputFiles[0].text).toString("base64"));
const upstream = globalThis.fetch;
const pairs = { XXBTZUSD: { c: ["50123.45"] }, XETHZUSD: { c: ["2345.67"] }, XXMRZUSD: { c: ["123.45"] } };
try {
  globalThis.fetch = async (url, init) => {
    assert.deepEqual(new URL(url).searchParams.get("pair").split(",").sort(), ["ETHUSD", "XBTUSD", "XMRUSD"]);
    assert.equal(init.redirect, "manual");
    return Response.json({ error: [], result: pairs });
  };
  const response = await getMarketQuotes();
  const quote = await response.json();
  assert.equal(response.status, 200);
  assert.deepEqual(quote.prices, { BTC: 50123.45, ETH: 2345.67, XMR: 123.45 });
  assert.equal(quote.currency, "USD");
  assert.equal(quote.source, "Kraken");
  assert.ok(Number.isFinite(quote.fetchedAt));
  for (const invalid of [
    () => Response.json({ error: ["unavailable"], result: pairs }),
    () => Response.json({ error: [], result: { ...pairs, XXMRZUSD: { c: ["0"] } } }),
    () => Response.json({ error: [], result: {} }),
    () => new Response(null, { status: 429 }),
  ]) {
    globalThis.fetch = async () => invalid();
    const failed = await getMarketQuotes();
    assert.equal(failed.status, 503);
    assert.equal(failed.headers.get("cache-control"), "no-store");
    assert.equal((await failed.json()).prices, undefined);
  }
} finally {
  globalThis.fetch = upstream;
}
console.log("Market quote checks passed");

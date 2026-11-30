import { readBoundedText } from "./boundedBody";

const pairs = { BTC: "XXBTZUSD", ETH: "XETHZUSD", XMR: "XXMRZUSD" } as const;
const tickerUrl = "https://api.kraken.com/0/public/Ticker?pair=XBTUSD,ETHUSD,XMRUSD";

export async function getMarketQuotes(): Promise<Response> {
  try {
    const response = await fetch(tickerUrl, {
      headers: { accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) throw new Error("Upstream HTTP " + response.status);
    const body = JSON.parse(await readBoundedText(response.body, 24_576));
    if (!Array.isArray(body?.error) || body.error.length) throw new Error("Quote feed error");
    const prices: Record<string, number> = {};
    for (const [symbol, pair] of Object.entries(pairs)) {
      const close = body.result?.[pair]?.c?.[0];
      const value = Number(close);
      if (typeof close !== "string" || !Number.isFinite(value) || value <= 0) {
        throw new Error("Incomplete quote");
      }
      prices[symbol] = value;
    }
    return Response.json({ prices, fetchedAt: Date.now(), source: "Kraken", currency: "USD" }, {
      headers: { "cache-control": "public, max-age=10, s-maxage=60" },
    });
  } catch (error) {
    console.warn("Market quote fetch failed", error instanceof Error ? error.message : "Unknown feed error");
    return Response.json({ error: "quotes_unavailable" }, {
      status: 503, headers: { "cache-control": "no-store", "retry-after": "60" },
    });
  }
}

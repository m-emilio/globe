(() => {
  "use strict";
  const status = document.getElementById("quote-status");
  const symbols = ["BTC", "ETH", "XMR"];
  const storageKey = "globe-market-quotes-v1";
  const period = 60_000;
  const displayLimit = 24 * 60 * period;
  const format = new Intl.NumberFormat("en-US", { currency: "USD", style: "currency" });
  const time = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", timeZoneName: "short" });
  let last = null;
  let busy = false;
  let attempted = 0;

  function valid(quote) {
    return quote?.source === "Kraken" && quote.currency === "USD" && Number.isFinite(quote.fetchedAt) &&
      quote.fetchedAt > Date.now() - displayLimit && quote.fetchedAt <= Date.now() + period &&
      symbols.every((symbol) => Number.isFinite(quote.prices?.[symbol]) && quote.prices[symbol] > 0);
  }

  function paint(delayed) {
    if (!valid(last)) last = null;
    for (const symbol of symbols) {
      document.getElementById("quote-" + symbol.toLowerCase()).textContent = last ? format.format(last.prices[symbol]) : "—";
    }
    if (!last) { status.textContent = "Kraken · Quotes unavailable"; return; }
    const date = new Date(last.fetchedAt);
    const sameDay = date.toDateString() === new Date().toDateString();
    const stamp = (sameDay ? "" : date.toLocaleDateString() + " ") + time.format(date);
    status.textContent = "Kraken · " + (delayed || Date.now() - last.fetchedAt > period * 2 ? "Delayed · " : "Updated ") + stamp;
  }

  async function refresh() {
    if (busy || document.hidden || Date.now() - attempted < 5000) return;
    busy = true;
    attempted = Date.now();
    try {
      const response = await fetch("/api/market/quotes", { credentials: "omit", signal: AbortSignal.timeout(9000) });
      if (!response.ok) throw new Error();
      const quote = await response.json();
      if (!valid(quote)) throw new Error();
      last = quote;
      try { sessionStorage.setItem(storageKey, JSON.stringify(quote)); } catch {}
      paint(false);
    } catch { paint(true); }
    finally { busy = false; }
  }

  try { last = JSON.parse(sessionStorage.getItem(storageKey)); } catch {}
  if (valid(last)) paint(true);
  refresh();
  setInterval(refresh, period);
  document.addEventListener("visibilitychange", refresh);
})();

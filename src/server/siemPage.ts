const PAGE_CSP = [
  "default-src 'none'",
  "style-src 'unsafe-inline'",
  "style-src-attr 'unsafe-inline'",
  "script-src 'self'",
  "script-src-attr 'none'",
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join("; ");

export function siemPage(applySecurityHeaders: (headers: Headers) => void): Response {
  const headers = new Headers({
    "content-type": "text/html; charset=utf-8",
    "cache-control": "private, no-store",
    vary: "Cookie",
    "content-security-policy": PAGE_CSP,
    "referrer-policy": "no-referrer",
    "x-robots-tag": "noindex, nofollow",
  });
  applySecurityHeaders(headers);
  return new Response(`<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Blue Team SIEM · Globe</title>
<style>
  :root{color-scheme:dark;--bg:#070b10;--panel:#101820;--line:#243140;--text:#d7e4ef;--muted:#8aa0b4;--blue:#7ec8ff;--high:#ff8b7a;--med:#ffc56b;--low:#9fd0ff;--ok:#8fe3b8}
  *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:13px/1.45 ui-sans-serif,system-ui,sans-serif}
  header{display:flex;flex-wrap:wrap;gap:.6rem 1rem;align-items:center;padding:.7rem 1rem;border-bottom:1px solid var(--line)}
  h1{margin:0;font-size:1.15rem;letter-spacing:.04em;color:var(--blue)}
  nav{display:flex;gap:.35rem;flex-wrap:wrap}
  button,select,input{font:inherit;color:var(--text);background:#0c141c;border:1px solid var(--line);border-radius:.35rem}
  button{padding:.35rem .6rem;cursor:pointer}button[aria-selected="true"],button.active{background:#163044;border-color:var(--blue);color:#fff}
  main{padding:.8rem 1rem 2rem;max-width:1180px;margin:0 auto}
  .bar{display:flex;gap:.4rem;flex-wrap:wrap;margin:.4rem 0 .7rem}
  .bar input[type=search]{flex:1;min-width:12rem;padding:.4rem .55rem}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(9rem,1fr));gap:.5rem;margin:.5rem 0}
  .card{border:1px solid var(--line);border-radius:.4rem;padding:.5rem .65rem;background:var(--panel)}
  .card b{display:block;font-size:1.25rem;font-variant-numeric:tabular-nums}
  .card span,.muted{color:var(--muted)}
  .hist{display:flex;align-items:flex-end;gap:2px;height:64px;margin:.3rem 0 .6rem}
  .hist i{display:block;flex:1;min-width:2px;background:#1d6fa5;border-radius:2px 2px 0 0}
  table{width:100%;border-collapse:collapse;font-size:12px}
  th,td{border-bottom:1px solid var(--line);padding:.35rem .3rem;text-align:left;vertical-align:top}
  th{color:var(--muted);font-weight:650}
  tr.event{cursor:pointer}tr.event:hover{background:#12202c}
  pre{white-space:pre-wrap;word-break:break-word;background:#0c141c;padding:.5rem;border-radius:.35rem;max-height:16rem;overflow:auto}
  .sev-high,.sev-critical{color:var(--high)}.sev-medium{color:var(--med)}.sev-low{color:var(--low)}.sev-info{color:var(--muted)}
  .banner{border:1px solid #8a6a20;background:#2a220c;color:#ffe3a3;padding:.4rem .6rem;border-radius:.35rem;margin-bottom:.6rem}
  .status{min-height:1.2rem;color:var(--muted)}
  .replay{border:1px solid var(--line);border-radius:.4rem;padding:.55rem .7rem;margin:.2rem 0 .7rem;background:var(--panel)}
  .replay label{display:flex;flex-direction:column;gap:.15rem;min-width:9rem;flex:1}
  .replay input,.replay select{padding:.3rem .4rem}
  .switch{display:flex;align-items:center;gap:.35rem}
  ul{margin:.2rem 0;padding-left:1.1rem}
  .split{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(16rem,.8fr);gap:.7rem}
  @media(max-width:800px){.split{grid-template-columns:1fr}}
</style></head><body>
<header>
  <h1>Blue Team SIEM</h1>
  <nav aria-label="SIEM views">
    <button type="button" data-view="overview">Overview</button>
    <button type="button" data-view="explore">Explorer</button>
    <button type="button" data-view="alerts">Alerts</button>
    <button type="button" data-view="cases">Cases</button>
    <button type="button" data-view="rules">Rules</button>
  </nav>
</header>
<main id="siem-root"></main>
<p id="siem-status" class="status" role="status"></p>
<script src="/blue-team.js?v=5"></script>
</body></html>`, { status: 200, headers });
}

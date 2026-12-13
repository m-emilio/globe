import React, { useEffect, useState } from "react";
import {
  CLIENT_TYPES, SHARE_MS, type AuditSnapshot, type ConnectionEvent, type LiveConnection,
} from "../connectionAudit";
import { adminElevationHeader } from "./adminElevation";
import { authFetch } from "./pgpAuth";

type Row = ConnectionEvent | LiveConnection;

function duration(ms: number) {
  const seconds = Math.max(0, Math.floor(ms / 1000));
  if (seconds < 60) return seconds + "s";
  if (seconds < 3600) return Math.floor(seconds / 60) + "m " + seconds % 60 + "s";
  return Math.floor(seconds / 3600) + "h " + Math.floor(seconds / 60) % 60 + "m";
}

function fields(items: Record<string, string | number | boolean | null | undefined>) {
  return <dl>{Object.entries(items).map(([label, value]) =>
    <div key={label}><dt>{label}</dt>
      <dd>{typeof value === "boolean" ? (value ? "Yes" : "No") : value === 0 ? "0" : value || "Unknown"}</dd>
    </div>)}</dl>;
}

function ConnectionRow({ row, asOf }: { row: Row; asOf: number }) {
  const live = row.event === "Live";
  const shared = live ? row.shared : null;
  const device = shared?.device;
  const area = shared?.area;
  const network = [row.city, row.region, row.country].filter(Boolean).join(", ");
  return (
    <details className="audit-row">
      <summary>
        <span className="audit-row-top">
          <b data-live={live}>{row.event === "HTTP" ? row.method + " " + row.status : row.event}</b>
          <strong>{row.client}</strong>
          <span>{row.auth}</span>
          <time dateTime={new Date(row.at).toISOString()}>{new Date(row.at).toLocaleTimeString()}</time>
        </span>
        <span className="audit-sub">
          {[row.hardware, row.software, row.system, row.country, row.hosting && "Hosting network",
            row.event === "HTTP" && row.surface, shared && "Shared details"].filter(Boolean).join(" · ") || "No client hints"}
        </span>
      </summary>
      <div className="audit-body">
        <h4>Connection</h4>
        {fields({
          [live ? "Opened" : "Observed"]: new Date(row.at).toLocaleString(),
          ...(row.event === "HTTP" ? { Request: row.method + " · " + row.surface, Response: row.status } :
            { Socket: row.id.slice(0, 12), ...(row.event === "Joined" ? {} : {
              Duration: duration(row.event === "Left" ? row.duration : asOf - row.at),
            }) }),
          "Session at entry": row.auth,
          ...(row.auth === "Signed in" ? { "Account hash": row.accountRef } : {}),
          "Network hash": row.networkRef,
        })}
        <h4>Hardware & software hints</h4>
        {fields({
          "Client class": row.client, "Device family": row.hardware, Software: row.software, OS: row.system, Architecture: row.architecture,
          "Bot verification": row.verifiedBot ? "Verified by Cloudflare" : "Unconfirmed",
        })}
        <h4>Network & transport</h4>
        {fields({
          "IP estimate": network,
          "Network operator": row.networkOrganization,
          ASN: row.networkAsn ? "AS" + row.networkAsn : null,
          ...(row.hosting ? { Hosting: "Possible VPS, VPN or proxy" } : {}),
          "IP version": row.addressFamily, "Edge location": row.edge,
          "Edge TCP RTT": row.edgeTcpMs === null ? null : row.edgeTcpMs + " ms",
          HTTP: row.httpProtocol, TLS: row.tlsVersion, Cipher: row.tlsCipher,
        })}
        {live && <h4>Visitor diagnostics</h4>}
        {live && !shared && <p>No current snapshot. Refresh to check for newly shared details.</p>}
        {shared && <p>Self-reported at {new Date(shared.at).toLocaleTimeString()} · Live only</p>}
        {device && fields({
          "Logical processors": device.threads, "Approx. memory": device.memory ? device.memory + " GiB" : null,
          Touch: device.touch, "Viewport width": device.viewport ? device.viewport + " CSS px" : null,
          "Speed class": device.speed, "Data saver": device.saveData,
          "Secure context": device.secure, "Web Crypto": device.crypto, WebRTC: device.rtc, WebAssembly: device.wasm,
        })}
        {device?.speed && <p>Speed class describes network performance. The radio type is unknown.</p>}
        {area && <>
          {fields({ "Shared area": area.lat.toFixed(1) + "°, " + area.lng.toFixed(1) + "°", "Fix accuracy": area.accuracy })}
          <p>Device location rounded to 0.1°. Accuracy refers to the original fix. The OS chooses its location sources.</p>
        </>}
      </div>
    </details>
  );
}

function matches(row: Row, group: string, client: string, query: string) {
  if (client && row.client !== client) return false;
  if (group === "shared" && !(row.event === "Live" && row.shared)) return false;
  if (group === "hosting" && !row.hosting) return false;
  if (group === "verified" && !row.verifiedBot) return false;
  if (["Guest", "Signed in", "Unknown"].includes(group) && row.auth !== group) return false;
  if (!query) return true;
  const keywords = [row.id, row.networkRef, row.accountRef, row.client, row.hardware, row.software, row.system, row.architecture,
    row.city, row.region, row.country, row.edge, row.networkOrganization, row.networkAsn && "AS" + row.networkAsn,
    row.tlsVersion, row.tlsCipher, row.event === "HTTP" && row.surface, row.event === "HTTP" && row.status];
  return keywords.filter(Boolean).join(" ").toLowerCase().includes(query.trim().toLowerCase());
}

function Viewer({ expires }: { expires: string }) {
  const [snapshot, setSnapshot] = useState<AuditSnapshot | null>(null);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const [revision, setRevision] = useState(0);
  const [auto, setAuto] = useState(false);
  const [tab, setTab] = useState("live");
  const [group, setGroup] = useState("");
  const [client, setClient] = useState("");
  const [query, setQuery] = useState("");
  const [filters, setFilters] = useState(false);
  const [limit, setLimit] = useState(20);

  useEffect(() => {
    const controller = new AbortController();
    const remaining = Date.parse(expires) - Date.now();
    const clear = () => { controller.abort(); setSnapshot(null); setBusy(false); setAuto(false); };
    const expire = () => { clear(); setError("Unlock privileges again to view connections."); };
    if (!(remaining > 0)) { expire(); return; }
    const lock = window.setTimeout(expire, remaining);
    const timeout = window.setTimeout(() => {
      clear();
      setError("Connection audit timed out. Try refreshing.");
    }, 15_000);
    const onVisibility = () => {
      if (document.hidden) {
        clear();
        window.clearTimeout(timeout);
        setError("Snapshot cleared while hidden. Refresh to resume.");
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    setBusy(true);
    setError("");
    void (async () => {
      try {
        const response = await authFetch("/api/admin/audit/connections", {
          headers: adminElevationHeader(), cache: "no-store", signal: controller.signal, redirect: "error",
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.message || "Unable to read connections.");
        if (!controller.signal.aborted) setSnapshot(data);
      } catch (failure) {
        if (controller.signal.aborted) return;
        setSnapshot(null);
        setAuto(false);
        setError(failure instanceof Error ? failure.message : "Audit unavailable.");
      } finally {
        window.clearTimeout(timeout);
        if (!controller.signal.aborted) setBusy(false);
      }
    })();
    return () => {
      controller.abort();
      window.clearTimeout(timeout);
      window.clearTimeout(lock);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [expires, revision]);

  useEffect(() => {
    if (!auto || busy || !snapshot) return;
    const timer = window.setTimeout(() => setRevision(n => n + 1), 20_000);
    return () => window.clearTimeout(timer);
  }, [auto, busy, snapshot?.asOf]);

  // Remove temporary details on expiry, even if no additional refresh is requested.
  useEffect(() => {
    if (!snapshot?.live) return;
    const { live, asOf } = snapshot;
    const deadlines = live.flatMap(row => row.shared ? [row.shared.at + SHARE_MS] : []);
    if (!deadlines.length) return;
    const first = Math.min(...deadlines);
    const timer = window.setTimeout(() => {
      setSnapshot(prev => prev && prev.live ? { ...prev,
        live: prev.live.map(row => ({ ...row, shared: null })),
      } : prev);
    }, Math.max(0, Math.min(30_000, first - asOf)));
    return () => window.clearTimeout(timer);
  }, [snapshot]);

  const live = snapshot?.live;
  const guests = live?.filter(r => r.auth === "Guest").length ?? 0;
  const signed = live?.filter(r => r.auth === "Signed in").length ?? 0;
  const recent = snapshot?.recent || [];
  const http = recent.filter(row => row.event === "HTTP");
  const events = recent.filter(row => row.event !== "HTTP");
  const selected = tab === "live" ? live || [] : tab === "http" ? http : events;
  const results = selected.filter(row => matches(row, group, client, query));
  const tabs = [["live", "Online", live?.length], ["http", "HTTP", http.length], ["events", "Socket log", events.length]] as const;
  return <div className="audit-viewer">
    <div className="audit-toolbar">
      <span role="status">{busy ? "Loading connections…" : snapshot ? "Snapshot · " + new Date(snapshot.asOf).toLocaleTimeString() : error}</span>
      {snapshot && <label className="audit-refresh"><input type="checkbox" checked={auto}
        onChange={e => setAuto(e.target.checked)} /> Auto · 20s</label>}
      {snapshot && <button type="button" className="audit-filter-toggle" aria-expanded={filters}
        aria-controls="audit-filters" onClick={() => setFilters(v => !v)}>Filters{group || client || query ? " •" : ""}</button>}
      <button type="button" disabled={busy} onClick={() => setRevision(n => n + 1)}>Refresh</button>
    </div>
    {snapshot && <>
      <div className="audit-tabs" role="group" aria-label="Activity source">
        {tabs.map(([key, label, count]) =>
          <button type="button" key={key} aria-pressed={tab === key} onClick={() => {
            setTab(key);
            if (key !== "live" && group === "shared") setGroup("");
            setLimit(20);
          }}>
            <strong>{count ?? "—"}</strong>{label}
          </button>)}
      </div>
      {!live && <p role="alert">Live sockets unavailable. Refresh to try again.</p>}
      {snapshot.incomplete && <p role="alert">Some history is unavailable. Counts may be incomplete.</p>}
      <p>{tab === "live" && live
        ? guests + (guests === 1 ? " guest" : " guests") + " · " + signed + " signed in" +
          (live.length > guests + signed ? " · " + (live.length - guests - signed) + " unknown" : "") +
          " · " + live.filter(r => r.shared).length + " sharing"
        : "Recent events only. Multiple requests can come from one visitor."}</p>
      <div id="audit-filters" className="audit-filters" data-open={filters}>
        <select value={group} aria-label="Connection filter" onChange={e => { setGroup(e.target.value); setLimit(20); }}>
          <option value="">All connections</option>
          <option>Guest</option><option>Signed in</option><option>Unknown</option>
          <option value="hosting">Hosting / VPS hint</option>
          <option value="verified">Verified bots</option>
          {tab === "live" && <option value="shared">Sharing now</option>}
        </select>
        <select value={client} aria-label="Client type" onChange={e => { setClient(e.target.value); setLimit(20); }}>
          <option value="">All client types</option>
          {CLIENT_TYPES.map(name => <option key={name}>{name}</option>)}
        </select>
        <input type="search" placeholder="Search connections…" aria-label="Search connection details"
          autoComplete="off" spellCheck={false} maxLength={80} value={query}
          onChange={e => { setQuery(e.target.value); setLimit(20); }} />
      </div>
      <div className="audit-results" key={[tab, group, client, query].join(":")}>
        {results.slice(0, limit).map(row => <ConnectionRow row={row} asOf={snapshot.asOf} key={row.id + row.event} />)}
        {!results.length && <p>{selected.length ? "No matches. Try a different filter." :
          tab === "live" && !live ? "No live snapshot." : "No activity to show."}</p>}
        {results.length > limit && <button type="button" onClick={() => setLimit(n => n + 20)}>Show more · {results.length - limit} left</button>}
      </div>
      <p>Search by OS, client, region, ASN or hash. Shared details clear after 30 seconds without a refresh.
        Client hints can be spoofed. IP estimates may locate a gateway.
        Hashes use the first 12 characters of the security log digests when available.</p>
    </>}
  </div>;
}

export function AdminConnectionAudit({ expires }: { expires: string | null }) {
  const [open, setOpen] = useState(() => new URLSearchParams(location.search).get("admin") === "connections");
  return <section className="admin-connections" aria-label="Connection audit">
    <div className="audit-toolbar">
      <h3>Connection audit</h3>
      {expires && <button type="button" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "Collapse" : "View connections"}
      </button>}
    </div>
    <p>{!expires ? "Unlock with your device key to view guests and signed-in connections." :
      "Open Globe sockets and up to 200 HTTP requests and 100 socket events from the last 24 hours."}</p>
    {expires && open && <Viewer key={expires} expires={expires} />}
  </section>;
}

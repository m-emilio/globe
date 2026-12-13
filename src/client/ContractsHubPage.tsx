import React, { useEffect, useMemo, useRef, useState } from "react";
import type { SamContractsPreview, SamOpportunityPreview } from "../shared";
import { safeGlobeHref } from "./safeUrl";

export type ContractsHubStatus = "idle" | "loading" | "ready" | "error";
/** Same entitlement as Transit / Live Feed (login + Stripe when enforced). */
export type ContractsAccess = "ok" | "login_required" | "payment_required";

export type ContractsHubProps = {
  onClose: () => void;
  onViewGlobe: () => void;
  status: ContractsHubStatus;
  error: string;
  preview: SamContractsPreview | null;
  layerOn: boolean;
  access: ContractsAccess;
  checkoutBusy?: boolean;
  onSignIn: () => void;
  onBuyAccess: () => void;
  onToggleLayer: () => void;
  onSearch: (
    opts: {
      preset: string;
      q: string;
      days: number;
      setAside: string;
      naicsGroup: string;
      exactNaics: string;
      psc: string;
      state: string;
      ptype: string;
      includeAwards: boolean;
      force?: boolean;
    },
    oneTimeKey?: string,
  ) => void;
  formatUpdatedAt: (iso: string) => string;
};

function OppCard({
  opp,
  onFocus,
}: {
  opp: SamOpportunityPreview;
  onFocus?: () => void;
}) {
  const href = safeGlobeHref(opp.url);
  return (
    <article className="contracts-opp-card">
      <div className="contracts-opp-head">
        <h3>{opp.title}</h3>
        {opp.setAsideCode ? (
          <span className="contracts-badge contracts-badge-sb">
            {opp.setAsideCode}
          </span>
        ) : null}
      </div>
      <p className="contracts-opp-meta">
        {opp.solicitationNumber ? (
          <>
            Sol #: <code>{opp.solicitationNumber}</code>
            {" · "}
          </>
        ) : null}
        {opp.type ? <>{opp.type} · </> : null}
        Posted: {opp.postedDate || "—"}
        {opp.responseDeadline ? <> · Due: {opp.responseDeadline}</> : null}
      </p>
      {opp.department ? (
        <p className="contracts-opp-dept">{opp.department}</p>
      ) : null}
      <div className="contracts-opp-tags">
        {opp.naics ? (
          <span className="contracts-tag">
            NAICS {opp.naics}
            {opp.naicsLabel ? ` · ${opp.naicsLabel}` : ""}
          </span>
        ) : null}
        {opp.psc ? <span className="contracts-tag">PSC {opp.psc}</span> : null}
        {opp.setAside ? (
          <span className="contracts-tag">{opp.setAside}</span>
        ) : null}
        {opp.placeLabel ? (
          <span className="contracts-tag contracts-tag-geo">
            📍 {opp.placeLabel}
          </span>
        ) : (
          <span className="contracts-tag muted">No map location</span>
        )}
      </div>
      {opp.descriptionExcerpt ? (
        <p className="contracts-opp-desc">{opp.descriptionExcerpt}</p>
      ) : null}
      <div className="contracts-opp-actions">
        {opp.lat != null && opp.lng != null && onFocus ? (
          <button type="button" className="un-hub-linkish" onClick={onFocus}>
            Show on globe
          </button>
        ) : null}
        {href ? (
          <a
            href={href}
            target="_blank"
            rel="noopener noreferrer"
            className="un-hub-linkish"
          >
            Open on SAM.gov
          </a>
        ) : null}
      </div>
    </article>
  );
}

const NAICS_CODES = [
  ["518210", "Hosting and data processing"],
  ["541512", "Computer systems design"],
  ["541519", "Other computer services"],
  ["513210", "Software publishers (2022)"],
  ["511210", "Software publishers (2017)"],
  ["561621", "Security systems services"],
  ["334290", "Communications equipment"],
  ["334118", "Terminals and peripherals"],
  ["541690", "Technical consulting"],
  ["541511", "Custom programming"],
  ["541513", "Facilities management"],
  ["541611", "Admin and general consulting"],
  ["611420", "Computer training"],
  ["334111", "Electronic computers"],
  ["541330", "Engineering services"],
  ["541715", "R&D, engineering sciences"],
  ["541990", "Other professional services"],
  ["561210", "Facilities support"],
  ["517311", "Wired telecom carriers"],
  ["611430", "Professional training"],
  ["928110", "National security"],
  ["928120", "International affairs"],
] as const;
const PSC_CODES = [
  ["DJ10", "Security and compliance as a service"],
  ["D310", "Cyber security and data backup"],
  ["D307", "IT strategy and architecture"],
  ["D302", "Systems development"],
  ["D306", "Systems analysis"],
  ["D308", "Programming"],
  ["D305", "Cloud / teleprocessing"],
  ["D316", "IT network management"],
  ["D399", "Other IT and telecom"],
] as const;

const PAGE_SIZE = 12;

// Quote CSV cells and neutralize spreadsheet formulas in provider-supplied text.
function downloadResults(rows: SamOpportunityPreview[]) {
  const cell = (value: string) => {
    const text = /^[\s]*[=+\-@]|^[\t\r\n]/.test(value) ? "'" + value : value;
    return '"' + text.replaceAll('"', '""') + '"';
  };
  const fields = [
    ["Title", "title"], ["Solicitation", "solicitationNumber"], ["Notice type", "type"],
    ["Posted", "postedDate"], ["Due", "responseDeadline"], ["NAICS", "naics"],
    ["PSC", "psc"], ["Set-aside", "setAside"], ["Agency", "department"],
    ["Place of performance", "placeLabel"], ["SAM.gov", "url"],
  ] as const;
  const csv = [
    fields.map(([label]) => cell(label)).join(","),
    ...rows.map((row) => fields.map(([, key]) => cell(row[key] ?? "")).join(",")),
  ].join("\r\n");
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "sam-opportunities.csv";
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
}

export function ContractsHubPage({
  onClose, onViewGlobe, status, error, preview, layerOn, access,
  checkoutBusy, onSignIn, onBuyAccess, onToggleLayer, onSearch, formatUpdatedAt,
}: ContractsHubProps) {
  const locked = access !== "ok";
  const busy = status === "loading";
  const catalog = preview?.catalog;
  const presets = catalog?.presets ?? {
    pki: "Public Key Infrastructure (PKI)",
    cyber: "Cybersecurity & zero trust",
    software: "Software design & engineering",
    awards: "Awards & small business notices",
  };
  const groups = catalog?.groups ?? {
    fk_pki: { label: "PKI / identity / cyber" },
    fk_core: { label: "Software & systems design" },
    fk_all: { label: "All FederalKey NAICS" },
  };
  const setAsides = catalog?.setAsides ?? {
    any: "Any", ANY_SB: "Any small business", SBA: "Small business",
    "8A": "8(a)", HZC: "HUBZone", SDVOSBC: "SDVOSB", WOSB: "WOSB",
  };
  const filters = preview?.filters;
  const [preset, setPreset] = useState(preview?.preset || "pki");
  const [q, setQ] = useState(filters?.q || "");
  const [days, setDays] = useState(filters?.days || 30);
  const [setAside, setSetAside] = useState(filters?.setAside || "");
  const [naicsGroup, setNaicsGroup] = useState(filters?.naicsGroup ?? "fk_pki");
  const [includeAwards, setIncludeAwards] = useState(filters?.includeAwards ?? true);
  const [exactNaics, setExactNaics] = useState(filters?.exactNaics ?? "");
  const [psc, setPsc] = useState(filters?.psc ?? "");
  const [state, setState] = useState(filters?.state ?? "");
  const [ptype, setPtype] = useState(filters?.ptype ?? "");
  const [filterLocal, setFilterLocal] = useState("");
  const [requestedPage, setRequestedPage] = useState(0);
  const [useOneTimeKey, setUseOneTimeKey] = useState(false);
  const [lastKeySource, setLastKeySource] = useState<"once" | "configured" | null>(null);
  const form = useRef<HTMLFormElement>(null);
  const keyInput = useRef<HTMLInputElement>(null);
  const keyAvailable = !locked && window.isSecureContext;
  const specificSearch = Boolean(exactNaics || psc || state || ptype);

  useEffect(() => {
    const clearKey = () => {
      if (keyInput.current) keyInput.current.value = "";
    };
    window.addEventListener("pagehide", clearKey);
    return () => window.removeEventListener("pagehide", clearKey);
  }, []);

  useEffect(() => {
    if (useOneTimeKey) keyInput.current?.focus();
  }, [useOneTimeKey]);

  const results = useMemo(() => {
    const term = filterLocal.trim().toLowerCase();
    return (preview?.opportunities ?? []).filter((opp) =>
      [opp.title, opp.solicitationNumber, opp.department, opp.naics, opp.psc, opp.placeLabel]
        .some((value) => value?.toLowerCase().includes(term)),
    );
  }, [preview, filterLocal]);

  const pages = Math.max(1, Math.ceil(results.length / PAGE_SIZE));
  const page = Math.min(requestedPage, pages - 1);
  const clearKey = () => {
    if (keyInput.current) keyInput.current.value = "";
    setUseOneTimeKey(false);
  };
  const resetFilters = () => {
    setPreset("pki");
    setQ("");
    setDays(30);
    setSetAside("");
    setNaicsGroup("fk_pki");
    setIncludeAwards(true);
    setExactNaics("");
    setPsc("");
    setState("");
    setPtype("");
    setFilterLocal("");
    setRequestedPage(0);
    clearKey();
  };
  const runSearch = (force: boolean) => {
    if (locked || busy || !form.current?.reportValidity()) return;
    const field = keyInput.current;
    const key = keyAvailable && useOneTimeKey ? field?.value.trim() : undefined;
    if (useOneTimeKey && !key) return;
    if (field) field.value = "";
    setLastKeySource(key ? "once" : "configured");
    setRequestedPage(0);
    onSearch({ preset, q, days, setAside, naicsGroup, includeAwards, exactNaics, psc, state, ptype, force }, key);
  };

  return (
    <div className="un-hub contracts-hub" role="dialog" aria-modal="true" aria-label="Federal contracting opportunities">
      <header className="un-hub-header contracts-desk-header">
        <div className="un-hub-header-main">
          <button type="button" className="un-hub-back" onClick={onClose} aria-label="Close contracting hub">←</button>
          <div>
            <h1>Contracting</h1>
            <p>SAM.gov Opportunity Desk</p>
          </div>
        </div>
        <div className="contracts-actions">
          {keyAvailable && (
            <button type="button" className="un-hub-globe-btn" aria-expanded={useOneTimeKey}
              disabled={busy} onClick={() => { setUseOneTimeKey(true); keyInput.current?.focus(); }}>
              Swap API key
            </button>
          )}
          <button type="button" className="un-hub-globe-btn" onClick={onViewGlobe}>Globe</button>
        </div>
      </header>

      <div className="un-hub-scroll contracts-hub-scroll">
        {locked ? (
          <section className="un-hub-card contracts-gate-card">
            <h2>{access === "login_required" ? "Sign in to search" : "Unlock Contracting"}</h2>
            <p className="un-hub-card-desc">
              {access === "login_required"
                ? "Use your device key to access the Contracting desk."
                : "Stripe access ($20) unlocks Contracting, Transit, Nearby maps, Live Feed, and support chat."}
            </p>
            <div className="contracts-actions">
              {access === "login_required" ? (
                <button type="button" className="un-hub-master on" onClick={onSignIn}>Sign in</button>
              ) : (
                <button type="button" className="un-hub-master on" disabled={checkoutBusy} onClick={onBuyAccess}>
                  {checkoutBusy ? "Opening Stripe…" : "Buy Stripe access ($20)"}
                </button>
              )}
              <a className="un-hub-linkish" href="https://sam.gov/opportunities" target="_blank" rel="noopener noreferrer">Browse on SAM.gov</a>
            </div>
          </section>
        ) : null}

        <div className="contracts-desk-grid">
          <section className="un-hub-card contracts-desk-search">
            <div className="un-hub-card-head">
              <h2>Opportunity search</h2>
              <span className="un-hub-status" role="status">
                {locked ? "Access required" : busy ? "Searching…" : lastKeySource === "once" ? "One-time search" : "Configured key"}
              </span>
            </div>
            <form ref={form} className="contracts-desk-form" autoComplete="off"
              onSubmit={(event) => { event.preventDefault(); runSearch(false); }}>
              {useOneTimeKey && keyAvailable && (
                <div className="contracts-key-panel">
                  <label className="contracts-field">
                    <span>SAM.gov API key</span>
                    <input ref={keyInput} type="password" required minLength={16} maxLength={256}
                      pattern={"[A-Za-z0-9._\\x2D]+"} autoComplete="off" autoCapitalize="none" spellCheck={false}
                      disabled={busy} aria-describedby="sam-key-help" />
                  </label>
                  <p id="sam-key-help">The key is sent for this search and cleared on submission.</p>
                  <button type="button" className="un-hub-chip" disabled={busy} onClick={clearKey}>Use configured key</button>
                </div>
              )}
              <label className="contracts-field contracts-keywords">
                <span>Title keywords</span>
                <input type="search" maxLength={120} value={q} onChange={(event) => setQ(event.target.value)} placeholder="PKI, zero trust, SIEM" />
              </label>
              <label className="contracts-field">
                <span>NAICS code</span>
                <input inputMode="numeric" maxLength={6} pattern="[0-9]{6}" value={exactNaics} onChange={(event) => setExactNaics(event.target.value)} placeholder="541512" />
              </label>
              <label className="contracts-field">
                <span>PSC</span>
                <input maxLength={4} pattern="[A-Z0-9]{4}" value={psc} onChange={(event) => setPsc(event.target.value.toUpperCase())} placeholder="DJ10" />
              </label>
              <label className="contracts-field">
                <span>State</span>
                <input maxLength={2} pattern="[A-Z]{2}" value={state} onChange={(event) => setState(event.target.value.toUpperCase())} placeholder="NY" />
              </label>
              <label className="contracts-field">
                <span>Notice type</span>
                <select value={ptype} onChange={(event) => setPtype(event.target.value)}>
                  <option value="">All types</option>
                  <option value="o">Solicitation</option>
                  <option value="p">Presolicitation</option>
                  <option value="k">Combined synopsis</option>
                  <option value="r">Sources sought</option>
                  <option value="s">Special notice</option>
                  <option value="a">Award notice</option>
                </select>
              </label>
              <label className="contracts-field">
                <span>Lookback days</span>
                <input type="number" required min={1} max={180} value={days}
                  onChange={(event) => setDays(Number(event.target.value))} />
              </label>
              <label className="contracts-field">
                <span>Set-aside</span>
                <select value={setAside || "any"} onChange={(event) => setSetAside(event.target.value === "any" ? "" : event.target.value)}>
                  {Object.entries(setAsides).map(([code, label]) => <option key={code} value={code}>{label}</option>)}
                </select>
              </label>
              <label className="contracts-field">
                <span>Sector preset</span>
                <select value={preset} disabled={specificSearch} onChange={(event) => setPreset(event.target.value)}>
                  {Object.entries(presets).map(([code, label]) => <option key={code} value={code}>{label}</option>)}
                </select>
              </label>
              <label className="contracts-field">
                <span>NAICS group</span>
                <select value={naicsGroup} disabled={specificSearch} onChange={(event) => setNaicsGroup(event.target.value)}>
                  <option value="">None</option>
                  {Object.entries(groups).map(([code, group]) => <option key={code} value={code}>{group.label}</option>)}
                </select>
              </label>
              <label className="contracts-check">
                <input type="checkbox" checked={includeAwards} disabled={Boolean(ptype)} onChange={(event) => setIncludeAwards(event.target.checked)} />
                <span>Include award notices</span>
              </label>
              <div className="contracts-actions contracts-desk-form-actions">
                <button type="submit" className="un-hub-master on" disabled={locked || busy}>
                  {busy ? "Searching…" : useOneTimeKey ? "Search with this key" : "Search SAM.gov"}
                </button>
                <button type="button" className="un-hub-chip" disabled={locked || busy} onClick={() => runSearch(true)}>Force refresh</button>
                <button type="button" className="un-hub-chip" disabled={busy} onClick={resetFilters}>Clear filters</button>
              </div>
            </form>
            {error && !locked && <p className="contracts-error" role="alert">{error}</p>}
          </section>

          <aside className="un-hub-card contracts-desk-matrix" aria-label="Contract code matrix">
            {([["NAICS matrix", NAICS_CODES], ["PSC classification", PSC_CODES]] as const).map(([title, codes]) => (
              <details key={title} open={title === "NAICS matrix" || undefined}>
                <summary>{title}</summary>
                <div className="contracts-code-list">
                  {codes.map(([code, label]) => {
                    const isNaics = title === "NAICS matrix";
                    const selected = (isNaics ? exactNaics : psc) === code;
                    return (
                      <button type="button" key={code} disabled={locked || busy} aria-pressed={selected}
                        onClick={() => (isNaics ? setExactNaics : setPsc)(selected ? "" : code)}>
                        <strong>{code}</strong><span>{label}</span>
                      </button>
                    );
                  })}
                </div>
              </details>
            ))}
          </aside>

          <section className="un-hub-card contracts-desk-results" aria-label="Contract opportunity results">
            <div className="un-hub-card-head">
              <h2>Results <span className="contracts-count">{results.length}</span></h2>
              <span className="un-hub-status">{preview?.updatedAt ? formatUpdatedAt(preview.updatedAt) : ""}</span>
            </div>
            {preview && <p className="un-hub-card-desc">{preview.queryLabel}</p>}
            <div className="contracts-actions contracts-result-actions">
              <label className="contracts-field">
                <span>Filter loaded results</span>
                <input type="search" value={filterLocal} onChange={(event) => { setFilterLocal(event.target.value); setRequestedPage(0); }} />
              </label>
              <button type="button" className="un-hub-chip" disabled={results.length === 0} onClick={() => downloadResults(results)}>Export CSV</button>
              <button type="button" className="un-hub-chip" disabled={!preview?.markerCount} aria-pressed={layerOn} onClick={onToggleLayer}>
                {layerOn && preview?.markerCount ? `Hide ${preview.markerCount} globe pins` : "Show globe pins"}
              </button>
            </div>
            {results.length ? (
              <>
                <div className="contracts-opp-list">
                  {results.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map((opp) => (
                    <OppCard key={opp.id} opp={opp} onFocus={() => { if (!layerOn) onToggleLayer(); onViewGlobe(); }} />
                  ))}
                </div>
                {pages > 1 && (
                  <div className="contracts-actions contracts-pagination" role="group" aria-label="Loaded results pages">
                    <button type="button" className="un-hub-chip" disabled={page === 0} onClick={() => setRequestedPage(page - 1)}>Previous</button>
                    <span>Page {page + 1} of {pages}</span>
                    <button type="button" className="un-hub-chip" disabled={page === pages - 1} onClick={() => setRequestedPage(page + 1)}>Next</button>
                  </div>
                )}
              </>
            ) : (
              <p className="un-hub-card-desc">{locked ? "Sign in to view results." : busy ? "Waiting for SAM.gov…" : preview ? "No opportunities match these filters." : "Submit a search to load opportunities."}</p>
            )}
            {preview?.notes?.length ? (
              <details className="contracts-notes">
                <summary>Search details</summary>
                <ul>{preview.notes.map((note, index) => <li key={index}>{note}</li>)}</ul>
              </details>
            ) : null}
            <p className="contracts-source">
              <a href="https://open.gsa.gov/api/get-opportunities-public-api/" target="_blank" rel="noopener noreferrer">SAM.gov Opportunities API</a>
            </p>
          </section>
        </div>
      </div>
    </div>
  );
}

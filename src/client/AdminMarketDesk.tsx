import React, { useEffect, useState } from "react";
import { authFetch } from "./pgpAuth";
import { adminElevationHeader } from "./adminElevation";

type Category = "Smart cards" | "Drones" | "Readers" | "Service";
type Availability = "in_stock" | "limited" | "quote" | "unavailable";

type Product = {
  id: string;
  name: string;
  category: Category;
  description: string;
  priceCents: number | null;
  quoteOnly: boolean;
  imageUrl: string;
  stock: number | null;
  availability: Availability;
  active: boolean;
};

type Report = {
  id: string;
  date: string;
  title: string;
  summary: string;
  url: string;
};

const categories: Category[] = ["Smart cards", "Drones", "Readers", "Service"];
const availability: Availability[] = ["in_stock", "limited", "quote", "unavailable"];

const emptyProduct = {
  id: "",
  name: "",
  category: "Service" as Category,
  description: "",
  quoteOnly: true,
  price: "",
  imageUrl: "",
  stock: "",
  availability: "quote" as Availability,
  active: true,
};

function centsToPrice(cents: number | null): string {
  if (cents == null) return "";
  return (cents / 100).toFixed(2);
}

function priceToCents(raw: string): number | null {
  const text = raw.trim();
  if (!text) return null;
  if (!/^\d{1,7}(\.\d{1,2})?$/.test(text)) return null;
  const [dollars, fraction = ""] = text.split(".");
  return Number(dollars) * 100 + Number((fraction + "00").slice(0, 2));
}

export function AdminMarketDesk({ elevated }: { elevated: boolean }) {
  const [revision, setRevision] = useState(0);
  const [products, setProducts] = useState<Product[]>([]);
  const [reportRevision, setReportRevision] = useState(0);
  const [reports, setReports] = useState<Report[]>([]);
  const [draft, setDraft] = useState(emptyProduct);
  const [report, setReport] = useState({ id: "", date: "", title: "", summary: "", url: "" });
  const [account, setAccount] = useState("");
  const [priceId, setPriceId] = useState("");
  const [priceNote, setPriceNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  useEffect(() => { void loadPrice(); }, []);

  async function loadPrice() {
    const response = await authFetch("/api/admin/market-reports-price", { cache: "no-store" });
    if (!response.ok) return;
    const body = await response.json();
    setPriceId(typeof body.priceId === "string" ? body.priceId : "");
    const active = typeof body.activePriceId === "string" ? body.activePriceId : "";
    if (body.source === "admin") setPriceNote(body.stripeReady ? "Checkout uses this saved price. Stripe will confirm it on save." : "Checkout uses this saved price. The Stripe secret key is not set, so it is stored without a live check.");
    else if (body.source === "env" && active) setPriceNote("Nothing is saved here. Checkout falls back to the Worker secret " + active + ".");
    else setPriceNote("No Price id yet. Subscribe stays closed until you save one or set the Worker secret.");
  }

  async function loadCatalog() {
    const [catalog, archive] = await Promise.all([
      authFetch("/api/admin/market-catalog", { cache: "no-store" }),
      authFetch("/api/admin/market-reports", { cache: "no-store" }),
    ]);
    if (!catalog.ok || !archive.ok) throw new Error("The market desk could not load.");
    const catalogBody = await catalog.json();
    const archiveBody = await archive.json();
    setRevision(catalogBody.revision);
    setProducts(catalogBody.products);
    setReportRevision(archiveBody.revision);
    setReports(archiveBody.reports);
  }

  async function load() {
    setBusy(true);
    setMessage("");
    try { await loadCatalog(); }
    catch (error) { setMessage(error instanceof Error ? error.message : "The market desk could not load."); }
    finally { setBusy(false); }
  }

  function productPayload() {
    const priceCents = draft.quoteOnly ? null : priceToCents(draft.price);
    if (!draft.quoteOnly && priceCents == null) throw new Error("Enter a price in dollars, or mark the listing contact for quote.");
    return {
      revision,
      id: draft.id || undefined,
      name: draft.name,
      category: draft.category,
      description: draft.description,
      quoteOnly: draft.quoteOnly,
      priceCents,
      imageUrl: draft.imageUrl,
      stock: draft.stock.trim() === "" ? null : Number(draft.stock),
      availability: draft.availability,
      active: draft.active,
    };
  }

  async function saveProduct() {
    setBusy(true);
    setMessage("");
    try {
      const result = await authFetch("/api/admin/market-catalog", {
        method: draft.id ? "PUT" : "POST",
        headers: { "content-type": "application/json", ...adminElevationHeader() },
        body: JSON.stringify(productPayload()),
      });
      if (result.status === 403) setMessage("Unlock admin privileges with your device key, then save again.");
      else if (result.status === 409) {
        await loadCatalog();
        setMessage("The catalog changed. Review the latest listings, then save again.");
      } else if (result.ok) {
        setDraft(emptyProduct);
        setMessage(draft.id ? "Listing updated. It appears on /market when active." : "Listing added. It appears on /market when active.");
        await loadCatalog();
      } else setMessage("The listing could not be saved.");
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "The listing could not be saved.");
    } finally { setBusy(false); }
  }

  async function removeProduct(product: Product) {
    if (!window.confirm("Delete " + product.name + "?")) return;
    setBusy(true);
    setMessage("");
    try {
      const result = await authFetch("/api/admin/market-catalog", {
        method: "DELETE",
        headers: { "content-type": "application/json", ...adminElevationHeader() },
        body: JSON.stringify({ revision, id: product.id }),
      });
      if (result.status === 403) setMessage("Unlock admin privileges with your device key, then try again.");
      else if (result.ok) {
        setMessage("Listing deleted.");
        await loadCatalog();
      } else setMessage("The listing could not be deleted.");
    } catch {
      setMessage("The listing could not be deleted.");
    } finally { setBusy(false); }
  }

  async function saveReport() {
    setBusy(true);
    setMessage("");
    try {
      const result = await authFetch("/api/admin/market-reports", {
        method: report.id ? "PUT" : "POST",
        headers: { "content-type": "application/json", ...adminElevationHeader() },
        body: JSON.stringify({ revision: reportRevision, ...report, id: report.id || undefined }),
      });
      if (result.status === 403) setMessage("Unlock admin privileges with your device key, then save again.");
      else if (result.status === 409) {
        await loadCatalog();
        setMessage("The report list changed. Review it, then save again.");
      } else if (result.ok) {
        setReport({ id: "", date: "", title: "", summary: "", url: "" });
        setMessage("Report saved. Subscribers open it from /market.");
        await loadCatalog();
      } else setMessage("The report could not be saved. Check the date, summary, and https URL.");
    } catch {
      setMessage("The report could not be saved.");
    } finally { setBusy(false); }
  }

  async function removeReport(item: Report) {
    if (!window.confirm("Delete this report entry?")) return;
    setBusy(true);
    setMessage("");
    try {
      const result = await authFetch("/api/admin/market-reports", {
        method: "DELETE",
        headers: { "content-type": "application/json", ...adminElevationHeader() },
        body: JSON.stringify({ revision: reportRevision, id: item.id }),
      });
      if (result.ok) {
        setMessage("Report entry deleted.");
        await loadCatalog();
      } else setMessage(result.status === 403 ? "Unlock admin privileges with your device key, then try again." : "The report could not be deleted.");
    } catch {
      setMessage("The report could not be deleted.");
    } finally { setBusy(false); }
  }

  async function savePrice(clear: boolean) {
    setBusy(true);
    setMessage("");
    try {
      const result = await authFetch("/api/admin/market-reports-price", {
        method: "POST",
        headers: { "content-type": "application/json", ...adminElevationHeader() },
        body: JSON.stringify({ priceId: clear ? "" : priceId.trim() }),
      });
      const payload = await result.json().catch(() => ({}));
      if (result.status === 403) setMessage("Unlock admin privileges with your device key, then save again.");
      else if (result.ok) {
        setMessage(payload.message || "Price id saved.");
        await loadPrice();
      } else setMessage(payload.message || "The Price id could not be saved.");
    } catch {
      setMessage("The Price id could not be saved.");
    } finally { setBusy(false); }
  }

  async function setAccess(grant: boolean) {
    setBusy(true);
    setMessage("");
    const value = account.trim();
    const body = /^[a-f0-9]{16,64}$/i.test(value)
      ? { userId: value, fingerprint: value }
      : { fingerprint: value };
    try {
      const result = await authFetch(grant ? "/api/admin/grant-market-reports" : "/api/admin/revoke-market-reports", {
        method: "POST",
        headers: { "content-type": "application/json", ...adminElevationHeader() },
        body: JSON.stringify(body),
      });
      const payload = await result.json().catch(() => ({}));
      if (result.status === 403) setMessage("Unlock admin privileges with your device key, then try again.");
      else if (result.ok) setMessage(payload.message || (grant ? "Access granted." : "Access revoked."));
      else setMessage(payload.message || "The account could not be updated.");
    } catch {
      setMessage("The account could not be updated.");
    } finally { setBusy(false); }
  }

  return (
    <section className="admin-market-desk" aria-labelledby="admin-market-desk-title">
      <h2 id="admin-market-desk-title" className="auth-section-title">Market catalog</h2>
      <p className="auth-modal-copy">
        Add hardware and services, and publish executive-summary report links.
        Quote-only listings have no price. The report subscription uses a recurring Stripe Price id saved below.
        The Stripe secret key and webhook secret stay in Wrangler and are not shown here.
      </p>
      {!elevated && <p className="auth-modal-copy">Unlock privileges above before saving.</p>}
      <div className="auth-modal-actions">
        <button type="button" disabled={busy} onClick={() => void load()}>{products.length || reports.length ? "Refresh catalog" : "Load catalog"}</button>
      </div>
      <p className="auth-modal-copy" role="status">{busy ? "Working…" : message}</p>

      <h3 className="auth-section-title" id="admin-reports-price-title">Stripe subscription price</h3>
      <p className="auth-modal-copy" id="admin-reports-price-note">{priceNote || "Loading the saved Price id…"}</p>
      <label htmlFor="admin-reports-price">Recurring Price id
        <input id="admin-reports-price" value={priceId} placeholder="price_..." autoComplete="off" spellCheck={false} disabled={busy || !elevated} onChange={(event) => setPriceId(event.target.value)} />
      </label>
      <div className="auth-modal-actions auth-row">
        <button type="button" disabled={busy || !elevated || !/^price_[A-Za-z0-9]{8,80}$/.test(priceId.trim())} onClick={() => void savePrice(false)}>Save Price id</button>
        <button type="button" className="auth-switch" disabled={busy || !elevated || !priceId.trim()} onClick={() => void savePrice(true)}>Clear saved price</button>
      </div>

      <h3 className="auth-section-title">Hardware and services</h3>
      <div className="admin-market-form">
        <label>Name<input value={draft.name} disabled={busy || !elevated} onChange={(event) => setDraft({ ...draft, name: event.target.value })} /></label>
        <label>Category
          <select value={draft.category} disabled={busy || !elevated} onChange={(event) => setDraft({ ...draft, category: event.target.value as Category })}>
            {categories.map((item) => <option key={item}>{item}</option>)}
          </select>
        </label>
        <label>Description<textarea value={draft.description} disabled={busy || !elevated} onChange={(event) => setDraft({ ...draft, description: event.target.value })} /></label>
        <label>Image URL<input value={draft.imageUrl} placeholder="https://" disabled={busy || !elevated} onChange={(event) => setDraft({ ...draft, imageUrl: event.target.value })} /></label>
        <label className="admin-check"><input type="checkbox" checked={draft.quoteOnly} disabled={busy || !elevated} onChange={(event) => setDraft({ ...draft, quoteOnly: event.target.checked, price: event.target.checked ? "" : draft.price })} /> Contact for quote</label>
        <label>Price in USD<input value={draft.price} inputMode="decimal" placeholder="Leave empty for a quote" disabled={busy || !elevated || draft.quoteOnly} onChange={(event) => setDraft({ ...draft, price: event.target.value })} /></label>
        <label>Stock<input value={draft.stock} inputMode="numeric" placeholder="Blank if not tracked" disabled={busy || !elevated} onChange={(event) => setDraft({ ...draft, stock: event.target.value })} /></label>
        <label>Availability
          <select value={draft.availability} disabled={busy || !elevated} onChange={(event) => setDraft({ ...draft, availability: event.target.value as Availability })}>
            {availability.map((item) => <option key={item} value={item}>{item.replace("_", " ")}</option>)}
          </select>
        </label>
        <label className="admin-check"><input type="checkbox" checked={draft.active} disabled={busy || !elevated} onChange={(event) => setDraft({ ...draft, active: event.target.checked })} /> Active on /market</label>
        <div className="auth-modal-actions auth-row">
          <button type="button" disabled={busy || !elevated} onClick={() => void saveProduct()}>{draft.id ? "Save listing" : "Add listing"}</button>
          {draft.id && <button type="button" className="auth-switch" disabled={busy} onClick={() => setDraft(emptyProduct)}>Cancel edit</button>}
        </div>
      </div>
      {products.map((product) => (
        <article className="admin-market-row" key={product.id}>
          <strong>{product.name}</strong> {!product.active && <span>Hidden</span>}
          <p>{product.category} · {product.quoteOnly || product.priceCents == null ? "Contact for quote" : "$" + centsToPrice(product.priceCents)} · {product.availability.replace("_", " ")}</p>
          <div className="auth-modal-actions auth-row">
            <button type="button" disabled={busy || !elevated} onClick={() => setDraft({
              id: product.id,
              name: product.name,
              category: product.category,
              description: product.description,
              quoteOnly: product.quoteOnly,
              price: centsToPrice(product.priceCents),
              imageUrl: product.imageUrl,
              stock: product.stock == null ? "" : String(product.stock),
              availability: product.availability,
              active: product.active,
            })}>Edit</button>
            <button type="button" disabled={busy || !elevated} onClick={() => void removeProduct(product)}>Delete</button>
          </div>
        </article>
      ))}

      <h3 className="auth-section-title">Executive summary reports</h3>
      <div className="admin-market-form">
        <label>Date<input type="date" value={report.date} disabled={busy || !elevated} onChange={(event) => setReport({ ...report, date: event.target.value })} /></label>
        <label>Title<input value={report.title} disabled={busy || !elevated} onChange={(event) => setReport({ ...report, title: event.target.value })} /></label>
        <label>Short summary<textarea value={report.summary} disabled={busy || !elevated} onChange={(event) => setReport({ ...report, summary: event.target.value })} /></label>
        <label>Report URL<input value={report.url} placeholder="https://" disabled={busy || !elevated} onChange={(event) => setReport({ ...report, url: event.target.value })} /></label>
        <div className="auth-modal-actions auth-row">
          <button type="button" disabled={busy || !elevated} onClick={() => void saveReport()}>{report.id ? "Save report" : "Add report"}</button>
          {report.id && <button type="button" className="auth-switch" disabled={busy} onClick={() => setReport({ id: "", date: "", title: "", summary: "", url: "" })}>Cancel edit</button>}
        </div>
      </div>
      {reports.map((item) => (
        <article className="admin-market-row" key={item.id}>
          <strong>{item.title}</strong>
          <p>{item.date} · {item.summary}</p>
          <div className="auth-modal-actions auth-row">
            <button type="button" disabled={busy || !elevated} onClick={() => setReport(item)}>Edit</button>
            <button type="button" disabled={busy || !elevated} onClick={() => void removeReport(item)}>Delete</button>
          </div>
        </article>
      ))}

      <h3 className="auth-section-title">Report subscription</h3>
      <p className="auth-modal-copy">Grant or revoke access for an account id or fingerprint. This does not change Transit.</p>
      <label>Account id or fingerprint
        <input value={account} disabled={busy || !elevated} onChange={(event) => setAccount(event.target.value)} />
      </label>
      <div className="auth-modal-actions auth-row">
        <button type="button" disabled={busy || !elevated || account.trim().length < 6} onClick={() => void setAccess(true)}>Grant report access</button>
        <button type="button" className="auth-switch" disabled={busy || !elevated || account.trim().length < 6} onClick={() => void setAccess(false)}>Revoke report access</button>
      </div>
    </section>
  );
}

import React, { useState } from "react";
import { fulfillmentLabels, type FulfillmentStatus, type MarketOrder } from "../marketOrders";
import { authFetch } from "./pgpAuth";
import { adminElevationHeader } from "./adminElevation";

type AdminOrder = MarketOrder & { userId: string };
type Inquiry = {
  id: string;
  name: string;
  category: string;
  quoteOnly: boolean;
  priceCents: number | null;
  currency: string | null;
  orderedAt: string;
  fulfillment: FulfillmentStatus;
  revision: number;
  userId: string;
};
type OrderPage = { orders: AdminOrder[]; inquiries?: Inquiry[]; next: string | null; importing: boolean };
type Change = { revision: number; changedAt: string; changedBy: string; previous: FulfillmentStatus; status: FulfillmentStatus };

const statuses = Object.keys(fulfillmentLabels) as FulfillmentStatus[];

export function AdminMarketOrders({ elevated }: { elevated: boolean }) {
  const [status, setStatus] = useState<FulfillmentStatus | "">("");
  const [page, setPage] = useState<OrderPage | null>(null);
  const [changes, setChanges] = useState<Record<string, FulfillmentStatus>>({});
  const [history, setHistory] = useState<{ sessionId: string; events: Change[] } | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  async function readPage(filter: FulfillmentStatus | "", after?: string) {
    const params = new URLSearchParams();
    if (filter) params.set("status", filter);
    if (after) params.set("after", after);
    const result = await authFetch("/api/admin/market-orders?" + params, { cache: "no-store" });
    if (!result.ok) throw new Error("Market orders could not load.");
    const nextPage: OrderPage = await result.json();
    setPage((previous) => after && previous ? { ...nextPage, orders: [...previous.orders, ...nextPage.orders] } : nextPage);
    if (!after) {
      setChanges({});
      setHistory(null);
    }
  }

  async function load(filter: FulfillmentStatus | "", after?: string) {
    setBusy(true);
    setMessage("");
    try {
      await readPage(filter, after);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Market orders could not load.");
    } finally {
      setBusy(false);
    }
  }

  async function loadHistory(sessionId: string) {
    setBusy(true);
    setMessage("");
    try {
      const response = await authFetch("/api/admin/market-orders?order=" + encodeURIComponent(sessionId));
      if (!response.ok) throw new Error();
      const { events } = await response.json();
      setHistory({ sessionId, events });
    } catch {
      setMessage("Fulfillment history could not load.");
    } finally {
      setBusy(false);
    }
  }

  async function save(order: AdminOrder, nextStatus: FulfillmentStatus) {
    setBusy(true);
    setMessage("");
    try {
      const result = await authFetch("/api/admin/market-orders", {
        method: "POST",
        headers: { "content-type": "application/json", ...adminElevationHeader() },
        body: JSON.stringify({ sessionId: order.sessionId, revision: order.revision, status: nextStatus }),
      });
      if (result.status === 409) {
        await readPage(status);
        setMessage("Another admin updated this order. The latest status is shown.");
      } else if (result.status === 403) {
        setMessage("Unlock admin privileges with your device key, then save again.");
      } else if (result.ok) {
        setMessage("Fulfillment status saved.");
        try { await readPage(status); }
        catch { setMessage("Fulfillment status saved. Refresh the list to see the update."); }
      } else {
        setMessage("The status could not be saved. Refresh the list and try again.");
      }
    } catch {
      setMessage("The result could not be confirmed. Refresh the list before retrying.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="admin-market-orders" aria-labelledby="admin-market-title">
      <h2 id="admin-market-title" className="auth-section-title">Market orders</h2>
      <p className="auth-modal-copy">
        Review paid purchases and update fulfillment. Refunds are handled in Stripe.
      </p>
      {!elevated && <p className="auth-modal-copy">Unlock privileges above to change fulfillment.</p>}
      <div className="auth-modal-actions auth-row">
        <label htmlFor="admin-market-filter">Fulfillment</label>
        <select id="admin-market-filter" value={status} disabled={busy} onChange={(event) => {
          const nextStatus = event.target.value as FulfillmentStatus | "";
          setStatus(nextStatus);
          setPage(null);
          void load(nextStatus);
        }}>
          <option value="">All statuses</option>
          {statuses.map((item) => <option key={item} value={item}>{fulfillmentLabels[item]}</option>)}
        </select>
        <button type="button" disabled={busy} onClick={() => void load(status)}>{page ? "Refresh orders" : "Load orders"}</button>
      </div>
      <p className="auth-modal-copy" role="status">
        {busy ? "Working…" : message || (page?.importing ? "Earlier purchases are being added." : page?.orders.length === 0 ? "No orders match." : "")}
      </p>
      {page?.orders.map((order) => {
        const nextStatus = changes[order.sessionId] ?? order.fulfillment;
        return (
          <article className="admin-market-row" key={order.sessionId}>
            <strong>{order.names.join(" + ")}</strong>
            <p>{order.currency && order.amountTotal !== null
              ? new Intl.NumberFormat(undefined, { style: "currency", currency: order.currency }).format(order.amountTotal / 100)
              : "Amount unavailable"} · {new Date(order.orderedAt).toLocaleDateString()}</p>
            <p>Account <code>{order.userId}</code></p>
            <p>Stripe checkout <code>{order.sessionId}</code></p>
            <p>Fulfillment updated {new Date(order.updatedAt).toLocaleString()}</p>
            <div className="auth-modal-actions auth-row">
              <label htmlFor={"order-" + order.sessionId}>Fulfillment</label>
              <select id={"order-" + order.sessionId} value={nextStatus} disabled={busy || !elevated}
                onChange={(event) => setChanges({ ...changes, [order.sessionId]: event.target.value as FulfillmentStatus })}>
                {statuses.map((item) => <option key={item} value={item}>{fulfillmentLabels[item]}</option>)}
              </select>
              <button type="button" disabled={busy || !elevated || nextStatus === order.fulfillment}
                onClick={() => void save(order, nextStatus)}>Save status</button>
              {order.revision > 0 && <button type="button" disabled={busy}
                onClick={() => history?.sessionId === order.sessionId ? setHistory(null) : void loadHistory(order.sessionId)}>
                {history?.sessionId === order.sessionId ? "Hide history" : "View history"}
              </button>}
            </div>
            {history?.sessionId === order.sessionId && <ol aria-label="Recent fulfillment changes">
              {history.events.map((event) => <li key={event.revision}>
                {fulfillmentLabels[event.previous]} → {fulfillmentLabels[event.status]} ·{" "}
                {new Date(event.changedAt).toLocaleString()} · <code>{event.changedBy}</code>
              </li>)}
            </ol>}
          </article>
        );
      })}
      {page?.inquiries && page.inquiries.length > 0 && <>
        <h3 className="auth-section-title">Quote and hardware requests</h3>
        {page.inquiries.map((inquiry) => {
          const nextStatus = changes[inquiry.id] ?? inquiry.fulfillment;
          return (
            <article className="admin-market-row" key={inquiry.id}>
              <strong>{inquiry.name}</strong>
              <p>{inquiry.category} · {inquiry.quoteOnly || inquiry.priceCents == null ? "Contact for quote" : new Intl.NumberFormat(undefined, { style: "currency", currency: inquiry.currency || "USD" }).format(inquiry.priceCents / 100)}</p>
              <p>Account <code>{inquiry.userId}</code></p>
              <div className="auth-modal-actions auth-row">
                <label htmlFor={"inquiry-" + inquiry.id}>Fulfillment</label>
                <select id={"inquiry-" + inquiry.id} value={nextStatus} disabled={busy || !elevated}
                  onChange={(event) => setChanges({ ...changes, [inquiry.id]: event.target.value as FulfillmentStatus })}>
                  {statuses.map((item) => <option key={item} value={item}>{fulfillmentLabels[item]}</option>)}
                </select>
                <button type="button" disabled={busy || !elevated || nextStatus === inquiry.fulfillment}
                  onClick={() => void save({ sessionId: inquiry.id, revision: inquiry.revision, names: [inquiry.name] } as AdminOrder, nextStatus)}>Save status</button>
              </div>
            </article>
          );
        })}
      </>}
      {page?.next && !page.importing && <div className="auth-modal-actions">
        <button type="button" disabled={busy} onClick={() => void load(status, page.next ?? undefined)}>Load more orders</button>
      </div>}
    </section>
  );
}

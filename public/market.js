(() => {
  "use strict";
  const byId = (id) => document.getElementById(id);
  const dialog = byId("cart");
  const openButton = byId("open-cart");
  const checkout = byId("checkout");
  const signIn = byId("sign-in");
  const status = byId("market-status");
  const catalogList = byId("catalog-list");
  const cartKey = "globe-market-cart";
  const orderKey = "globe-market-pending-order";
  const orderIdPattern = /^cs_(test_|live_)?[a-zA-Z0-9]{8,200}$/;
  const usd = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", minimumFractionDigits: 0, maximumFractionDigits: 2 });
  const money = (cents) => usd.format(cents / 100);
  let catalog = [];
  let catalogState = "loading";
  let cart = [];
  let signedIn = null;
  let busy = false;
  let checkingOrder = false;
  let orderNeedsSignIn = false;
  let pendingOrder = "";
  const addButtons = new Map();
  let ordersLoaded = false;
  let ordersBusy = false;
  let nextOrder = null;
  const fulfillment = { received: "Order received", in_progress: "In progress", completed: "Completed", canceled: "Canceled" };

  function node(tag, text, className) {
    const result = document.createElement(tag);
    result.textContent = text;
    if (className) result.className = className;
    return result;
  }

  function stored(key) {
    try { return sessionStorage.getItem(key); } catch { return null; }
  }

  function save(key, value) {
    try {
      if (value === null) sessionStorage.removeItem(key);
      else sessionStorage.setItem(key, value);
    } catch { /* The cart remains usable in memory when storage is unavailable. */ }
  }

  function openCart() {
    if (!dialog.open) dialog.showModal();
  }

  function message(text, error = false) {
    status.textContent = text;
    status.classList.toggle("bad", error);
  }

  function paintCart() {
    const lines = byId("cart-lines");
    lines.replaceChildren();
    const items = cart.map((id) => catalog.find((item) => item.id === id)).filter(Boolean);
    byId("count").textContent = String(items.length);
    byId("cart-empty").hidden = items.length > 0 || Boolean(pendingOrder);
    byId("cart-empty").textContent = catalogState === "ready" ? "Your cart is empty." :
      catalogState === "loading" ? "Loading your cart…" : "Reload services to view your saved cart.";
    byId("subtotal-row").hidden = !items.length;
    byId("subtotal").textContent = money(items.reduce((sum, item) => sum + item.amountCents, 0));
    for (const item of items) {
      const line = document.createElement("li");
      const remove = node("button", "Remove", "remove");
      remove.type = "button";
      remove.disabled = busy || checkingOrder;
      remove.setAttribute("aria-label", "Remove " + (item.title || item.name));
      remove.addEventListener("click", () => {
        cart = cart.filter((id) => id !== item.id);
        save(cartKey, JSON.stringify(cart));
        if (!pendingOrder) message("");
        paintCart();
        byId("cart-update").textContent = (item.title || item.name) + " removed.";
        (lines.querySelector("button") || dialog.querySelector("form button")).focus();
      });
      line.append(node("strong", item.title || item.name), node("span", money(item.amountCents)), remove);
      lines.append(line);
    }
    for (const [id, button] of addButtons) {
      const selected = cart.includes(id);
      button.textContent = selected ? "View in cart" : "Add to cart";
      button.classList.toggle("in-cart", selected);
    }
    signIn.hidden = !orderNeedsSignIn && (!items.length || signedIn !== false || Boolean(pendingOrder));
    checkout.hidden = !items.length || signedIn === false || Boolean(pendingOrder);
    checkout.disabled = busy || signedIn === null;
    checkout.textContent = busy ? "Opening Stripe…" : signedIn === null ? "Checking sign-in…" :
      signedIn === "unavailable" ? "Retry sign-in check" : "Check out with Stripe";
    byId("retry-order").hidden = !pendingOrder || orderNeedsSignIn || checkingOrder;
    byId("dismiss-order").hidden = !pendingOrder || checkingOrder;
  }

  function serviceCard(item) {
    const card = node("article", "", "listing");
    const price = node("p", money(item.amountCents), "price");
    price.append(node("small", "USD"));
    const add = node("button", "Add to cart", "action");
    add.type = "button";
    addButtons.set(item.id, add);
    add.addEventListener("click", () => {
      if (cart.includes(item.id)) { openCart(); return; }
      cart.push(item.id);
      save(cartKey, JSON.stringify(cart));
      if (!pendingOrder) message("");
      paintCart();
      byId("cart-update").textContent = (item.title || item.name) + " added to cart.";
    });
    const details = document.createElement("details");
    const data = document.createElement("dl");
    const timing = node("dd", "");
    const contact = node("a", "Ask about availability and a delivery estimate");
    contact.href = "mailto:emilio@federalkey.org?subject=" + encodeURIComponent((item.title || item.name) + " scope and turnaround");
    timing.append(contact, " for your scope before booking.");
    data.append(node("dt", "In scope"), node("dd", item.scope || item.summary));
    if (item.deliverable) data.append(node("dt", "What you receive"), node("dd", item.deliverable));
    data.append(node("dt", "Turnaround"), timing);
    details.append(node("summary", "Scope and delivery"), data);
    const actions = node("div", "", "service-actions");
    actions.append(add);
    if (item.id === "auditing") {
      const samples = node("a", "View report templates");
      samples.href = "#templates";
      actions.append(samples);
    }
    card.append(node("h2", item.title || item.name), node("p", item.audience || item.summary, "audience"), price, actions, details);
    return card;
  }

  async function loadCatalog() {
    try {
      const response = await fetch("/api/billing/market-catalog", { headers: { accept: "application/json" } });
      if (!response.ok) throw new Error();
      const { items } = await response.json();
      if (!Array.isArray(items)) throw new Error();
      catalog = items.filter((item) => item && typeof item.id === "string" && typeof item.name === "string" &&
        typeof item.summary === "string" && Number.isSafeInteger(item.amountCents) && item.amountCents > 0);
      if (!catalog.length) throw new Error();
      catalogState = "ready";
      let saved;
      try { saved = JSON.parse(stored(cartKey) || "[]"); } catch { saved = []; }
      cart = Array.isArray(saved) ? [...new Set(saved)].filter((id) => catalog.some((item) => item.id === id)) : [];
      addButtons.clear();
      catalogList.replaceChildren(...catalog.map(serviceCard));
      paintCart();
      return true;
    } catch {
      catalogState = "unavailable";
      paintCart();
      const retry = node("button", "Reload services", "plain");
      retry.addEventListener("click", () => location.reload());
      catalogList.replaceChildren(node("p", "Service prices are temporarily unavailable."), retry);
      return false;
    }
  }

  async function loadSession() {
    signedIn = null;
    paintCart();
    try {
      const response = await fetch("/api/auth/me", { credentials: "same-origin", cache: "no-store" });
      if (!response.ok && response.status !== 401) throw new Error();
      const session = response.ok ? await response.json() : null;
      signedIn = session?.authenticated === true;
      byId("market-admin").hidden = !(signedIn && session.isAdmin);
    } catch {
      signedIn = "unavailable";
    }
    paintCart();
    paintMemberAccess();
  }

  function paintMemberAccess() {
    const member = signedIn === true;
    if (!member) byId("market-admin").hidden = true;
    byId("template-list").hidden = !member;
    byId("template-access").hidden = member;
    byId("template-sign-in").hidden = signedIn !== false;
    byId("orders-sign-in").hidden = signedIn !== false;
    const text = signedIn === false ? "Use your Globe identity to continue." :
      signedIn === "unavailable" ? "Globe could not check your session. Reload to try again." :
      "Checking your Globe session…";
    byId("template-status").textContent = text;
    if (!member) {
      byId("orders-status").textContent = text;
      byId("order-list").replaceChildren();
      byId("orders-more").hidden = true;
      ordersLoaded = false;
    } else if (!ordersLoaded && !pendingOrder) {
      void loadOrders();
    }
  }

  function orderEntry(order) {
    const entry = document.createElement("li");
    const price = order.currency && Number.isSafeInteger(order.amountTotal)
      ? new Intl.NumberFormat(undefined, { style: "currency", currency: order.currency }).format(order.amountTotal / 100)
      : "—";
    entry.append(
      node("strong", order.names.join(" + ")),
      node("strong", price),
      node("span", new Date(order.orderedAt).toLocaleDateString() + " · " + order.sessionId.slice(-12), "order-meta"),
      node("span", fulfillment[order.fulfillment], "order-state"),
    );
    return entry;
  }

  async function loadOrders(after = null) {
    if (ordersBusy) return;
    ordersBusy = true;
    const label = byId("orders-status");
    const more = byId("orders-more");
    const list = byId("order-list");
    more.disabled = true;
    nextOrder = after;
    label.textContent = "Loading orders…";
    try {
      const response = await fetch("/api/market/orders" + (after ? "?after=" + encodeURIComponent(after) : ""), { cache: "no-store" });
      if (response.status === 401) {
        signedIn = false;
        paintCart();
        paintMemberAccess();
        return;
      }
      if (!response.ok) throw new Error();
      const page = await response.json();
      if (!after) list.replaceChildren();
      list.append(...page.orders.map(orderEntry));
      ordersLoaded = true;
      nextOrder = page.importing ? null : page.next;
      label.textContent = page.importing ? "Earlier purchases are being added to your history." :
        list.childElementCount ? "" : "You have no paid market orders yet.";
      more.hidden = !nextOrder && !page.importing;
      more.textContent = page.importing ? "Check for earlier purchases" : "Load more";
    } catch {
      label.textContent = "Order history could not load.";
      more.hidden = false;
      more.textContent = "Try again";
    } finally {
      ordersBusy = false;
      more.disabled = false;
    }
  }

  byId("orders-more").addEventListener("click", () => void loadOrders(nextOrder));

  function stripeUrl(value) {
    try {
      const url = new URL(value);
      return url.protocol === "https:" && !url.username && !url.password && !url.port &&
        ["checkout.stripe.com", "buy.stripe.com"].includes(url.hostname) ? url.href : null;
    } catch { return null; }
  }

  checkout.addEventListener("click", async () => {
    if (!cart.length || busy || pendingOrder) return;
    if (signedIn === "unavailable") {
      await loadSession();
      message(signedIn === "unavailable" ? "Globe could not check your session. Try again." : "");
      return;
    }
    busy = true;
    message("");
    paintCart();
    try {
      const response = await fetch("/api/billing/market-checkout", {
        method: "POST", credentials: "same-origin",
        headers: { accept: "application/json", "content-type": "application/json" },
        body: JSON.stringify({ items: cart }),
      });
      if (response.status === 401) {
        signedIn = false;
        message("Sign in to continue with your saved cart.");
        paintMemberAccess();
        return;
      }
      const body = await response.json();
      const url = stripeUrl(body?.url);
      if (!response.ok || !url) throw new Error();
      location.assign(url);
    } catch {
      message("Stripe checkout could not open. Your selections are saved. Try again.", true);
    } finally { busy = false; paintCart(); }
  });

  async function confirmOrder() {
    if (!pendingOrder || checkingOrder) return;
    checkingOrder = true;
    message("Checking your payment…");
    paintCart();
    try {
      const response = await fetch("/api/billing/market-order?session_id=" + encodeURIComponent(pendingOrder), {
        credentials: "same-origin", cache: "no-store",
      });
      if (response.status === 401) {
        signedIn = false;
        orderNeedsSignIn = true;
        message("Sign in with the Globe account that started checkout.");
        return;
      }
      if (response.status === 403 || response.status === 400) {
        pendingOrder = "";
        save(orderKey, null);
        history.replaceState(null, "", "/market#cart");
        message(response.status === 403 ? "This order belongs to a different Globe account. Open the original return link with that account." :
          "This checkout reference could not be verified.", true);
        return;
      }
      const order = await response.json();
      if (!response.ok || order.paid !== true) throw new Error();
      const names = Array.isArray(order.names) ? order.names.filter((name) => typeof name === "string") : [];
      const amount = Number.isSafeInteger(order.amountTotal) ? " " + money(order.amountTotal) : "";
      message("Payment confirmed" + amount + (names.length ? " for " + names.join(", ") : "") + ".");
      if (Array.isArray(order.skus)) cart = cart.filter((id) => !order.skus.includes(id));
      save(cartKey, JSON.stringify(cart));
      pendingOrder = "";
      orderNeedsSignIn = false;
      save(orderKey, null);
      history.replaceState(null, "", "/market#cart");
    } catch {
      message("Payment confirmation is pending. Check again before starting another checkout.", true);
    } finally {
      checkingOrder = false;
      paintCart();
      if (signedIn === true) void loadOrders();
      else paintMemberAccess();
    }
  }

  openButton.addEventListener("click", openCart);
  dialog.addEventListener("close", () => {
    if (location.hash === "#cart") history.replaceState(null, "", location.pathname + location.search);
    openButton.focus();
  });
  byId("retry-order").addEventListener("click", confirmOrder);
  byId("dismiss-order").addEventListener("click", () => {
    pendingOrder = "";
    orderNeedsSignIn = false;
    save(orderKey, null);
    history.replaceState(null, "", "/market#cart");
    message("Payment status is unconfirmed. Check your receipt before starting another checkout.");
    paintCart();
  });
  async function start() {
    const params = new URLSearchParams(location.search);
    const outcome = params.get("checkout");
    const savedOrder = stored(orderKey);
    const id = outcome === "success" ? params.get("session_id") : savedOrder;
    if (id && orderIdPattern.test(id)) {
      pendingOrder = id;
      save(orderKey, id);
    }
    if (outcome || location.hash === "#cart" || pendingOrder) openCart();
    if (outcome === "cancel") {
      message("Checkout canceled. Your selections are saved.");
      history.replaceState(null, "", "/market#cart");
    } else if (outcome === "success" && !pendingOrder) {
      message("The checkout return is missing a valid session.", true);
    }
    const [ready] = await Promise.all([loadCatalog(), loadSession()]);
    if (ready && pendingOrder) await confirmOrder();
  }
  start();
})();

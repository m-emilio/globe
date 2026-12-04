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
  let reportsRequest = 0;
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
    void loadReports();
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

  function inquiryEntry(item) {
    const entry = document.createElement("li");
    const price = item.quoteOnly || !Number.isSafeInteger(item.priceCents) ? "Contact for quote" : money(item.priceCents);
    const when = Number.isFinite(Date.parse(item.orderedAt)) ? new Date(item.orderedAt).toLocaleDateString() : "";
    entry.append(
      node("strong", typeof item.name === "string" ? item.name : "Quote request"),
      node("strong", price),
      node("span", [when, item.category, "Quote request"].filter(Boolean).join(" · "), "order-meta"),
      node("span", fulfillment[item.fulfillment] || "Order received", "order-state"),
    );
    return entry;
  }

  function reportHref(value) {
    return typeof value === "string" && /^\/market\/executive-reports\/(?:seed-daily-hub|rpt_[a-f0-9]{32})$/.test(value) ? value : null;
  }

  function httpsUrl(value) {
    try {
      const url = new URL(value);
      return url.protocol === "https:" && !url.username && !url.password ? url.href : null;
    } catch { return null; }
  }

  async function loadReports() {
    const request = ++reportsRequest;
    const status = byId("reports-status");
    const list = byId("report-list");
    const signIn = byId("reports-sign-in");
    const subscribe = byId("reports-subscribe");
    signIn.hidden = signedIn !== false;
    subscribe.hidden = true;
    list.hidden = true;
    list.replaceChildren();
    if (signedIn === null) {
      status.textContent = "Checking your Globe session…";
      return;
    }
    try {
      const response = await fetch("/api/market/executive-reports", { credentials: "same-origin", cache: "no-store" });
      if (!response.ok) throw new Error();
      const body = await response.json();
      if (request !== reportsRequest) return;
      if (typeof body.teaser === "string" && body.teaser) byId("executive-reports-teaser").textContent = body.teaser;
      if (body.access === true && Array.isArray(body.reports)) {
        status.textContent = body.reports.length ? "Your subscription includes the latest report and the archive." : "No reports have been published yet.";
        body.reports.forEach((report, index) => {
          const href = reportHref(report && report.href);
          if (!href || typeof report.title !== "string") return;
          const item = document.createElement("li");
          if (index === 0) item.append(node("span", "Latest", "latest"));
          const link = document.createElement("a");
          link.href = href;
          link.textContent = report.title;
          link.rel = "noopener noreferrer";
          const meta = node("span", "", "report-meta");
          const date = typeof report.date === "string" ? report.date : "";
          const summary = typeof report.summary === "string" ? report.summary : "";
          meta.textContent = [date, summary].filter(Boolean).join(" — ");
          item.append(link, meta);
          list.append(item);
        });
        list.hidden = list.childElementCount === 0;
        return;
      }
      subscribe.hidden = signedIn !== true;
      status.textContent = signedIn === true
        ? "A subscription is required to open the latest report and the archive."
        : signedIn === "unavailable"
          ? "Globe could not check your session. Reload to try again."
          : "Sign in to subscribe. The report archive stays closed until then.";
    } catch {
      if (request === reportsRequest) status.textContent = "Reports could not load. Reload to try again.";
    }
  }

  function hardwareNote(text, error) {
    const status = byId("hardware-status");
    status.textContent = text;
    status.classList.toggle("bad", Boolean(error));
  }

  function hardwareCard(product) {
    const card = node("article", "", "listing");
    const image = httpsUrl(product.imageUrl);
    if (image) {
      const photo = document.createElement("img");
      photo.className = "product-photo";
      photo.src = image;
      photo.alt = "";
      card.append(photo);
    }
    const price = node("p", product.quoteOnly || !Number.isSafeInteger(product.priceCents) ? "Contact for quote" : money(product.priceCents), "price");
    if (!product.quoteOnly && Number.isSafeInteger(product.priceCents)) price.append(node("small", "USD"));
    const actions = node("div", "", "product-actions");
    const unavailable = product.availability === "unavailable" || product.stock === 0;
    if (unavailable) {
      actions.append(node("span", "Unavailable", "quote-tag"));
    } else if (product.quoteOnly || !Number.isSafeInteger(product.priceCents)) {
      const quote = node("button", "Request quote", "action");
      quote.type = "button";
      quote.addEventListener("click", () => void requestQuote(product, quote));
      actions.append(quote);
    } else {
      const buy = node("button", "Check out with Stripe", "action");
      buy.type = "button";
      buy.addEventListener("click", () => void buyHardware(product, buy));
      const quote = node("button", "Request quote", "plain");
      quote.type = "button";
      quote.addEventListener("click", () => void requestQuote(product, quote));
      actions.append(buy, quote);
    }
    card.append(
      node("p", product.category || "Hardware", "kicker"),
      node("h2", product.name),
      node("p", product.description || "", "product-copy"),
      price,
    );
    if (product.stock != null) card.append(node("p", product.stock + " in stock", "report-meta"));
    card.append(actions);
    return card;
  }

  async function loadHardware() {
    const list = byId("hardware-list");
    try {
      const response = await fetch("/api/market/hardware", { headers: { accept: "application/json" } });
      if (!response.ok) throw new Error();
      const body = await response.json();
      const products = Array.isArray(body.products) ? body.products.filter((item) => item && typeof item.id === "string" && typeof item.name === "string") : [];
      list.replaceChildren(...(products.length ? products.map(hardwareCard) : [node("p", "No hardware or services are listed right now.")]));
    } catch {
      const retry = node("button", "Reload hardware", "plain");
      retry.type = "button";
      retry.addEventListener("click", () => void loadHardware());
      list.replaceChildren(node("p", "Hardware listings are temporarily unavailable."), retry);
    }
  }

  async function requestQuote(product, button) {
    if (signedIn !== true) {
      location.assign("/?signin=market-hardware");
      return;
    }
    button.disabled = true;
    hardwareNote("");
    try {
      const response = await fetch("/api/market/hardware-quote", {
        method: "POST", credentials: "same-origin",
        headers: { accept: "application/json", "content-type": "application/json" },
        body: JSON.stringify({ productId: product.id }),
      });
      if (response.status === 401) {
        signedIn = false;
        hardwareNote("Sign in to request a quote.", true);
        paintMemberAccess();
        return;
      }
      if (!response.ok) throw new Error();
      hardwareNote("Quote requested for " + product.name + ". It is listed under Your orders.");
      ordersLoaded = false;
      if (signedIn === true) void loadOrders();
    } catch {
      hardwareNote("The quote request could not be saved. Try again.", true);
    } finally { button.disabled = false; }
  }

  async function buyHardware(product, button) {
    if (signedIn !== true) {
      location.assign("/?signin=market-hardware");
      return;
    }
    button.disabled = true;
    hardwareNote("");
    try {
      const response = await fetch("/api/billing/market-hardware-checkout", {
        method: "POST", credentials: "same-origin",
        headers: { accept: "application/json", "content-type": "application/json" },
        body: JSON.stringify({ productId: product.id }),
      });
      const body = await response.json().catch(() => ({}));
      if (response.status === 401) {
        signedIn = false;
        hardwareNote("Sign in to check out.", true);
        paintMemberAccess();
        return;
      }
      if (response.status === 503 || body.error === "stripe_not_configured") {
        hardwareNote("Card checkout is not open for this listing. Request a quote instead.", true);
        return;
      }
      const url = stripeUrl(body.url);
      if (!response.ok || !url) throw new Error();
      location.assign(url);
    } catch {
      hardwareNote("Stripe checkout could not open. You can request a quote instead.", true);
    } finally { button.disabled = false; }
  }

  byId("reports-subscribe").addEventListener("click", async () => {
    const button = byId("reports-subscribe");
    button.disabled = true;
    byId("reports-status").textContent = "Opening subscription checkout…";
    try {
      const response = await fetch("/api/billing/market-reports-checkout", {
        method: "POST", credentials: "same-origin", headers: { accept: "application/json" },
      });
      const body = await response.json().catch(() => ({}));
      if (response.status === 401) {
        location.assign("/?signin=market-reports");
        return;
      }
      if (body.error === "reports_price_not_configured" || response.status === 503) {
        byId("reports-status").textContent = "Card subscription is not open yet. Contact FederalKey and an admin can grant access.";
        return;
      }
      if (body.error === "already_subscribed") {
        await loadReports();
        return;
      }
      const url = stripeUrl(body.url);
      if (!response.ok || !url) throw new Error();
      location.assign(url);
    } catch {
      byId("reports-status").textContent = "Subscription checkout could not open. Try again, or ask an admin to grant access.";
    } finally { button.disabled = false; }
  });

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
      if (!after && Array.isArray(page.inquiries)) list.append(...page.inquiries.map(inquiryEntry));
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
  const carousel = setupCarousel();

  function setupCarousel() {
    const root = byId("market-carousel");
    const viewport = byId("carousel-viewport");
    const track = byId("carousel-track");
    const bar = byId("carousel-bar");
    const menu = byId("catalog-menu");
    const menuPanel = menu.querySelector(".catalog-menu-panel");
    const toggle = byId("catalog-menu-toggle");
    const current = byId("catalog-current");
    const tabs = byId("carousel-dots");
    const status = byId("carousel-status");
    const slides = [...track.children];
    const labels = {
      catalog: "Auditing & Practice",
      templates: "Templates & Reports",
      hardware: "Hardware & Software",
      orders: "Orders",
    };
    if (!slides.length) return { sync() {} };
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const pageScroll = window.matchMedia("(max-width: 760px), (max-height: 480px)");
    let index = 0;
    let timer = 0;
    let hover = false;
    let focusInside = false;
    let engaged = false;
    let swiped = false;
    document.body.classList.add("carousel-ready");
    slides.forEach((slide, i) => {
      const tab = document.createElement("button");
      tab.type = "button";
      tab.id = "carousel-tab-" + slide.id;
      tab.setAttribute("role", "tab");
      tab.setAttribute("aria-controls", slide.id);
      tab.textContent = labels[slide.id] || "Section";
      tab.addEventListener("click", () => choose(i));
      tabs.append(tab);
      slide.setAttribute("role", "tabpanel");
      slide.setAttribute("aria-labelledby", tab.id);
    });
    function held() {
      return hover || focusInside || engaged || menu.open || dialog.open;
    }
    function arm() {
      window.clearInterval(timer);
      timer = 0;
      if (reduce || held()) return;
      timer = window.setInterval(() => show(index + 1, false), 8000);
    }
    function show(next, user, target) {
      index = (next + slides.length) % slides.length;
      track.style.setProperty("--slide-offset", (-index * 100) + "%");
      slides.forEach((slide, i) => {
        const on = i === index;
        slide.inert = !on;
        slide.setAttribute("aria-hidden", on ? "false" : "true");
        const tab = tabs.children[i];
        tab.setAttribute("aria-selected", on ? "true" : "false");
        tab.tabIndex = on ? 0 : -1;
      });
      const slide = slides[index];
      const label = labels[slide.id] || "Section";
      current.textContent = label;
      if (user || target) engaged = true;
      if (user) {
        const hash = "#" + (target || slide).id;
        if (location.hash !== hash) history.replaceState(null, "", location.pathname + location.search + hash);
        status.textContent = label + ".";
      }
      if (target && target !== slide) {
        const top = target.getBoundingClientRect().top;
        if (pageScroll.matches) {
          window.scrollBy(0, top - bar.offsetHeight - 8);
        } else {
          slide.scrollTop += top - slide.getBoundingClientRect().top - 8;
        }
      } else if (user || target) {
        slide.scrollTop = 0;
        if (pageScroll.matches && root.getBoundingClientRect().top < 0) root.scrollIntoView({ block: "start" });
      }
      if (user && target) {
        target.tabIndex = -1;
        target.focus({ preventScroll: true });
      }
      arm();
    }
    function fitMenu() {
      if (!menu.open) return;
      const space = window.innerHeight - menuPanel.getBoundingClientRect().top - 8;
      menuPanel.style.setProperty("--catalog-menu-space", Math.max(44, space) + "px");
    }
    function closeMenu(restoreFocus = false) {
      if (!menu.open) return;
      menu.open = false;
      if (restoreFocus) toggle.focus({ preventScroll: true });
    }
    function choose(next) {
      show(next, true);
      closeMenu(true);
    }
    function showHash(hash, user) {
      const target = byId(hash.slice(1));
      const found = slides.indexOf(target?.closest(".slide"));
      if (found < 0) return false;
      show(found, user, target);
      return true;
    }
    function sync() {
      return showHash(location.hash, false);
    }
    byId("carousel-prev").addEventListener("click", () => choose(index - 1));
    byId("carousel-next").addEventListener("click", () => choose(index + 1));
    menu.addEventListener("toggle", () => { fitMenu(); arm(); });
    window.addEventListener("resize", fitMenu);
    menu.addEventListener("focusout", (event) => {
      if (event.relatedTarget && !menu.contains(event.relatedTarget)) closeMenu();
    });
    root.addEventListener("mouseenter", () => { hover = true; arm(); });
    root.addEventListener("mouseleave", () => { hover = false; arm(); });
    root.addEventListener("focusin", () => { focusInside = true; arm(); });
    root.addEventListener("focusout", (event) => {
      if (!root.contains(event.relatedTarget)) {
        focusInside = false;
        arm();
      }
    });
    root.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && menu.open) {
        event.preventDefault();
        closeMenu(true);
        return;
      }
      const tag = event.target && event.target.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || event.target.isContentEditable) return;
      const onTab = tabs.contains(event.target);
      let next;
      if (event.key === "ArrowRight" || (onTab && event.key === "ArrowDown")) next = index + 1;
      else if (event.key === "ArrowLeft" || (onTab && event.key === "ArrowUp")) next = index - 1;
      else if (onTab && event.key === "Home") next = 0;
      else if (onTab && event.key === "End") next = slides.length - 1;
      else return;
      event.preventDefault();
      show(next, true);
      if (onTab) tabs.children[index].focus();
    });
    let startX = 0;
    let startY = 0;
    let tracking = false;
    document.addEventListener("pointerdown", () => { swiped = false; }, true);
    viewport.addEventListener("pointerdown", (event) => {
      if (!event.isPrimary) { tracking = false; return; }
      if (event.pointerType === "mouse" && event.button !== 0) return;
      if (event.pointerType !== "mouse" && !engaged) {
        engaged = true;
        arm();
      }
      tracking = true;
      startX = event.clientX;
      startY = event.clientY;
    });
    window.addEventListener("pointerup", (event) => {
      if (!tracking) return;
      tracking = false;
      const dx = event.clientX - startX;
      const dy = event.clientY - startY;
      if (Math.abs(dx) < 56 || Math.abs(dx) < Math.abs(dy) * 1.2) return;
      swiped = true;
      closeMenu();
      show(index + (dx < 0 ? 1 : -1), true);
    });
    window.addEventListener("pointercancel", () => { tracking = false; });
    document.addEventListener("click", (event) => {
      if (!menu.contains(event.target)) closeMenu();
      if (swiped) {
        swiped = false;
        event.preventDefault();
        event.stopPropagation();
        return;
      }
      const link = event.target.closest && event.target.closest("a[href^='#']");
      if (!link || event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      if (showHash(link.getAttribute("href"), true)) event.preventDefault();
    }, true);
    window.addEventListener("hashchange", sync);
    const watchDialog = new MutationObserver(() => arm());
    watchDialog.observe(dialog, { attributes: true, attributeFilter: ["open"] });
    if (!sync()) show(0, false);
    return { sync };
  }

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
    const reportsOutcome = params.get("reports");
    if (reportsOutcome === "cancel") {
      byId("reports-status").textContent = "Subscription checkout was canceled.";
      history.replaceState(null, "", "/market#executive-reports");
    }
    const [ready] = await Promise.all([loadCatalog(), loadSession(), loadHardware()]);
    if (reportsOutcome === "success") {
      const reportSession = params.get("session_id");
      if (reportSession && orderIdPattern.test(reportSession)) {
        try {
          const claimed = await fetch("/api/billing/market-reports-order?session_id=" + encodeURIComponent(reportSession), {
            credentials: "same-origin", cache: "no-store",
          });
          if (claimed.ok) byId("reports-status").textContent = "Subscription confirmed.";
        } catch { /* The reports list still refreshes from the account flag. */ }
        await loadReports();
      }
      history.replaceState(null, "", "/market#executive-reports");
    }
    if (ready && pendingOrder) await confirmOrder();
    carousel.sync();
  }
  start();
})();

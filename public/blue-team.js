(function () {
  var state = { view: "overview", q: "", range: "1h", cursor: null, tail: false, timer: 0, lastTs: 0, tailBusy: false, liveEvents: [] };
  var root = document.getElementById("siem-root");
  var status = document.getElementById("siem-status");
  var storageKey = "globe-admin-elevation";

  function token() {
    try {
      var raw = sessionStorage.getItem(storageKey);
      var parsed = raw ? JSON.parse(raw) : null;
      return parsed && /^[a-f0-9]{64}$/.test(parsed.token) ? parsed.token : "";
    } catch (error) {
      return "";
    }
  }

  function esc(value) {
    return String(value ?? "").replace(/[&<>"']/g, function (char) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[char];
    });
  }

  function setStatus(text) { if (status) status.textContent = text; }

  function rangeBounds() {
    var now = Date.now();
    var span = { "15m": 900000, "1h": 3600000, "24h": 86400000, "7d": 604800000, "30d": 2592000000 }[state.range] || 3600000;
    return { from: now - span, to: now };
  }

  function queryString(extra) {
    var bounds = rangeBounds();
    var params = new URLSearchParams();
    params.set("from", String(bounds.from));
    params.set("to", String(bounds.to));
    if (state.q) params.set("q", state.q);
    if (extra) Object.keys(extra).forEach(function (key) { params.set(key, extra[key]); });
    return params.toString();
  }

  function api(path) {
    return fetch(path, { credentials: "same-origin", headers: { accept: "application/json" } }).then(function (response) {
      return response.json().then(function (data) {
        if (!response.ok) throw new Error(data && data.message ? data.message : "HTTP " + response.status);
        return data;
      });
    });
  }

  function act(body) {
    var elev = token();
    if (!elev) {
      setStatus("Unlock privileges in Admin on this tab, then open Blue Team from that panel.");
      return Promise.reject(new Error("elevation"));
    }
    return fetch("/api/admin/blue-team/act", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json", "x-admin-elevation": elev },
      body: JSON.stringify(body),
    }).then(function (response) {
      return response.json().then(function (data) {
        if (!response.ok) throw new Error(data && data.message ? data.message : "HTTP " + response.status);
        return data;
      });
    });
  }

  function banner(data) {
    return data && data.fixture === "TEST" ? '<p class="banner">TEST DATA. Not loaded from the Worker.</p>' : "";
  }

  function short(hash) {
    return /^[a-f0-9]{64}$/.test(hash) ? hash.slice(0, 12) : "";
  }

  function when(ts) {
    if (!ts) return "";
    return new Date(ts).toISOString().replace("T", " ").slice(0, 19) + "Z";
  }

  function bars(buckets) {
    if (!buckets || !buckets.length) return '<p class="muted">No events in this range.</p>';
    var max = buckets.reduce(function (n, row) { return Math.max(n, row.count); }, 0);
    if (!max) return '<p class="muted">No events in this range.</p>';
    return '<div class="hist" aria-hidden="true">' + buckets.map(function (row) {
      var height = Math.max(2, Math.round((row.count / max) * 64));
      return '<i style="height:' + height + 'px" title="' + esc(when(row.t) + " · " + row.count) + '"></i>';
    }).join("") + "</div>";
  }

  function list(rows, empty) {
    if (!rows || !rows.length) return "<p class=\"muted\">" + esc(empty) + "</p>";
    return "<ul>" + rows.map(function (row) {
      return "<li><code>" + esc(short(row.key) || row.key) + "</code> " + esc(row.count) + "</li>";
    }).join("") + "</ul>";
  }

  function toolbar() {
    return '<form class="bar" id="siem-query">' +
      '<select name="range" aria-label="Time range">' +
      ["15m", "1h", "24h", "7d", "30d"].map(function (item) {
        return '<option value="' + item + '"' + (state.range === item ? " selected" : "") + ">" + item + "</option>";
      }).join("") +
      "</select>" +
      '<input type="search" name="q" value="' + esc(state.q) + '" placeholder="category:auth outcome:fail country:RU" aria-label="Search">' +
      '<button type="submit">Search</button>' +
      '<button type="button" data-tail="' + (state.tail ? "pause" : "start") + '">' + (state.tail ? "Pause tail" : "Live tail") + "</button>" +
      '<a href="/api/admin/blue-team/export?' + queryString({ format: "csv" }) + '">CSV</a>' +
      '<a href="/api/admin/blue-team/export?' + queryString({ format: "json" }) + '">JSON</a>' +
      "</form>";
  }

  function renderOverview(data) {
    root.innerHTML = banner(data) + '<div class="cards">' +
      card("Events", data.events, data.events === 0 ? "No events in this range." : "In the selected range") +
      card("Events/sec", data.eventsPerSec === null ? "—" : data.eventsPerSec, data.eventsPerSec === null ? "No events in this range." : "Count divided by the range") +
      card("Auth fail rate", data.authFailRate === null ? "—" : data.authFailRate, data.authTotal ? data.authFail + " of " + data.authTotal : "No auth events in this range.") +
      card("Retention", data.retentionDays + "d", "Stored event horizon") +
      "</div><div class=\"split\"><section><h2>Top categories</h2>" + list(data.categories, "No events in this range.") +
      "<h2>Countries</h2>" + list(data.countries, "No country codes in this range.") +
      "<h2>ASNs</h2>" + list(data.asns, "No ASNs in this range.") +
      "</section><section><h2>Network hashes</h2>" + list(data.networks, "No hashed networks in this range.") +
      "<h2>Open alerts</h2>" + list(data.openAlerts, "No open alerts.") +
      "<h2>Rule hits</h2>" + list(data.ruleHits, "No rule hits in this range.") +
      "</section></div>";
  }

  function card(label, value, note) {
    return '<div class="card"><span>' + esc(label) + '</span><b>' + esc(value) + "</b><span>" + esc(note) + "</span></div>";
  }

  function renderEvents(events, extra) {
    if (!events || !events.length) return (extra || "") + "<p class=\"muted\">No events in this range.</p>";
    var rows = events.map(function (event) {
      return '<tr class="event" data-event="' + esc(event.id) + '"><td>' + esc(when(event.ts)) +
        '</td><td class="sev-' + esc(event.severity) + '">' + esc(event.severity) +
        "</td><td>" + esc(event.category) + "</td><td>" + esc(event.action) +
        "</td><td>" + esc(event.outcome) + "</td><td>" + esc(event.status) +
        "</td><td>" + esc(event.path) + "</td><td><code>" + esc(short(event.network)) + "</code></td></tr>" +
        '<tr hidden data-raw="' + esc(event.id) + '"><td colspan="8"><pre>' + esc(JSON.stringify(event, null, 2)) + "</pre></td></tr>";
    }).join("");
    return (extra || "") + '<div style="overflow-x:auto"><table><thead><tr><th>Time</th><th>Sev</th><th>Category</th><th>Action</th><th>Outcome</th><th>Status</th><th>Path</th><th>Network</th></tr></thead><tbody>' +
      rows + "</tbody></table></div>";
  }

  function renderExplore(search, hist) {
    state.liveEvents = (search.events || []).slice(0, 100);
    var next = search.next ? '<button type="button" data-cursor="' + esc(search.next) + '">Older</button>' : "";
    root.innerHTML = banner(search) + toolbar() + bars(hist.buckets) + renderEvents(state.liveEvents) + next;
  }

  function renderAlerts(data) {
    var alerts = data.alerts || [];
    if (data.alert) {
      root.innerHTML = banner(data) + "<p><button type=\"button\" data-view=\"alerts\">Back</button></p><h2>" + esc(data.alert.title) +
        "</h2><p>" + esc(data.alert.summary) + "</p><p class=\"muted\">" + esc(data.alert.rule) + " · " + esc(data.alert.technique) +
        " · " + esc(data.alert.status) + "</p>" +
        '<form class="bar" data-alert="' + esc(data.alert.id) + '">' +
        '<select name="status">' + ["new", "acknowledged", "investigating", "closed"].map(function (item) {
          return '<option' + (data.alert.status === item ? " selected" : "") + ">" + item + "</option>";
        }).join("") + "</select>" +
        '<input name="assignee" value="' + esc(data.alert.assignee || "") + '" placeholder="Assignee" maxlength="40">' +
        '<input name="notes" value="' + esc(data.alert.notes || "") + '" placeholder="Notes" maxlength="500">' +
        '<button type="submit">Save</button></form>' +
        '<p><button type="button" data-case="' + esc(data.alert.id) + '">Open case</button> ' +
        (data.alert.network ? '<button type="button" data-hold="' + esc(data.alert.network) + '">Pause sign-in 15 min</button> ' : "") +
        (data.alert.network ? '<button type="button" data-pivot="network:' + esc(data.alert.network) + '">Search this hash</button>' : "") +
        "</p>" + renderEvents(data.events);
      return;
    }
    if (!alerts.length) {
      root.innerHTML = banner(data) + "<p class=\"muted\">No alerts.</p>";
      return;
    }
    root.innerHTML = banner(data) + '<table><thead><tr><th>Time</th><th>Sev</th><th>Rule</th><th>Status</th><th>Network</th></tr></thead><tbody>' +
      alerts.map(function (alert) {
        return '<tr class="event" data-alert="' + esc(alert.id) + '"><td>' + esc(when(alert.ts)) +
          '</td><td class="sev-' + esc(alert.severity) + '">' + esc(alert.severity) +
          "</td><td>" + esc(alert.title) + "</td><td>" + esc(alert.status) +
          "</td><td><code>" + esc(short(alert.network)) + "</code></td></tr>";
      }).join("") + "</tbody></table>";
  }

  function renderCases(data) {
    if (data.case) {
      root.innerHTML = banner(data) + "<h2>" + esc(data.case.title) + "</h2><ol>" +
        (data.timeline || []).map(function (row) {
          return "<li><span class=\"muted\">" + esc(when(row.ts)) + "</span> " + esc(row.kind) + " — " + esc(row.text) + "</li>";
        }).join("") + "</ol>" +
        '<form class="bar" data-note="' + esc(data.case.id) + '"><input name="text" maxlength="500" placeholder="Timeline note"><button type="submit">Add</button></form>';
      return;
    }
    var cases = data.cases || [];
    root.innerHTML = banner(data) + (cases.length ? "<ul>" + cases.map(function (row) {
      return '<li><button type="button" data-case-open="' + esc(row.id) + '">' + esc(row.title) + "</button> <span class=\"muted\">" + esc(row.status) + "</span></li>";
    }).join("") + "</ul>" : "<p class=\"muted\">No cases.</p>");
  }

  function renderRules(data) {
    var rules = data.rules || [];
    root.innerHTML = banner(data) + (rules.length ? "<ul>" + rules.map(function (rule) {
      return "<li><strong>" + esc(rule.title) + "</strong> <span class=\"sev-" + esc(rule.severity) + "\">" + esc(rule.severity) +
        "</span> <code>" + esc(rule.technique) + "</code><br><span class=\"muted\">" + esc(rule.summary) +
        "</span><br><button type=\"button\" data-rule=\"" + esc(rule.id) + "\" data-enabled=\"" + (rule.enabled ? "0" : "1") + "\">" +
        (rule.enabled ? "Enabled" : "Disabled") + "</button></li>";
    }).join("") + "</ul>" : "<p class=\"muted\">No rules are defined.</p>") +
      '<form class="bar" id="siem-retention"><label>Retention days <input name="days" type="number" min="1" max="30" value="30"></label><button type="submit">Save</button></form>';
  }

  function show(view) {
    state.view = view;
    document.querySelectorAll("[data-view]").forEach(function (button) {
      if (button.tagName === "BUTTON") button.setAttribute("aria-selected", button.getAttribute("data-view") === view ? "true" : "false");
    });
    setStatus("Loading…");
    var bounds = queryString();
    var task;
    if (view === "overview") task = api("/api/admin/blue-team/overview?" + bounds).then(renderOverview);
    else if (view === "explore") task = Promise.all([
      api("/api/admin/blue-team/search?" + bounds),
      api("/api/admin/blue-team/histogram?" + bounds),
    ]).then(function (pair) { renderExplore(pair[0], pair[1]); });
    else if (view === "alerts") task = api("/api/admin/blue-team/alerts").then(renderAlerts);
    else if (view === "cases") task = api("/api/admin/blue-team/cases").then(renderCases);
    else task = api("/api/admin/blue-team/rules").then(renderRules);
    task.then(function () { setStatus(""); }).catch(function (error) {
      root.innerHTML = "<p>" + esc(error.message || "The SIEM could not be loaded.") + "</p>";
      setStatus("");
    });
  }

  function tailOnce() {
    if (!state.tail || state.tailBusy || state.view !== "explore") return;
    state.tailBusy = true;
    api("/api/admin/blue-team/tail?after=" + state.lastTs).then(function (data) {
      var events = data.events || [];
      if (!events.length || !state.tail || state.view !== "explore") return;
      state.lastTs = events[events.length - 1].ts || state.lastTs;
      var seen = {};
      state.liveEvents.forEach(function (event) { seen[event.id] = true; });
      var fresh = events.filter(function (event) { return event && event.id && !seen[event.id]; });
      if (!fresh.length) return;
      state.liveEvents = fresh.reverse().concat(state.liveEvents).slice(0, 100);
      var table = root.querySelector("table");
      var wrap = table && table.parentElement;
      if (wrap) wrap.outerHTML = renderEvents(state.liveEvents);
      else root.insertAdjacentHTML("beforeend", renderEvents(state.liveEvents));
    }).catch(function (error) {
      if (error && /too quickly|429/.test(error.message || "")) {
        state.tail = false;
        clearInterval(state.timer);
        setStatus(error.message);
      }
    }).then(function () { state.tailBusy = false; });
  }

  document.addEventListener("click", function (event) {
    var node = event.target.closest ? event.target.closest("[data-view],[data-event],[data-alert],[data-tail],[data-cursor],[data-case],[data-hold],[data-pivot],[data-rule],[data-case-open]") : null;
    if (!node) return;
    if (node.hasAttribute("data-view") && node.tagName === "BUTTON") {
      if (node.getAttribute("data-view") !== "explore") {
        state.tail = false;
        clearInterval(state.timer);
      }
      show(node.getAttribute("data-view"));
      return;
    }
    if (node.hasAttribute("data-event")) {
      var raw = root.querySelector('[data-raw="' + node.getAttribute("data-event") + '"]');
      if (raw) raw.hidden = !raw.hidden;
      return;
    }
    if (node.hasAttribute("data-alert")) {
      api("/api/admin/blue-team/alerts?id=" + encodeURIComponent(node.getAttribute("data-alert"))).then(renderAlerts).catch(function (error) { setStatus(error.message); });
      return;
    }
    if (node.hasAttribute("data-tail")) {
      state.tail = node.getAttribute("data-tail") === "start";
      clearInterval(state.timer);
      if (state.tail) {
        state.lastTs = Date.now();
        state.timer = setInterval(tailOnce, 2000);
        if (state.view !== "explore") show("explore");
        else {
          var button = root.querySelector("[data-tail]");
          if (button) {
            button.setAttribute("data-tail", "pause");
            button.textContent = "Pause tail";
          }
        }
      } else {
        var pause = root.querySelector("[data-tail]");
        if (pause) {
          pause.setAttribute("data-tail", "start");
          pause.textContent = "Live tail";
        }
      }
      return;
    }
    if (node.hasAttribute("data-cursor")) {
      api("/api/admin/blue-team/search?" + queryString({ cursor: node.getAttribute("data-cursor") })).then(function (data) {
        renderExplore(data, { buckets: [] });
      }).catch(function (error) { setStatus(error.message); });
      return;
    }
    if (node.hasAttribute("data-pivot")) {
      state.q = node.getAttribute("data-pivot");
      show("explore");
      return;
    }
    if (node.hasAttribute("data-case") && !node.hasAttribute("data-case-open")) {
      act({ op: "case", alert: node.getAttribute("data-case"), title: "Case" }).then(function (data) {
        api("/api/admin/blue-team/cases?id=" + encodeURIComponent(data.id)).then(renderCases);
      }).catch(function (error) { if (error.message !== "elevation") setStatus(error.message); });
      return;
    }
    if (node.hasAttribute("data-case-open")) {
      api("/api/admin/blue-team/cases?id=" + encodeURIComponent(node.getAttribute("data-case-open"))).then(renderCases).catch(function (error) { setStatus(error.message); });
      return;
    }
    if (node.hasAttribute("data-hold")) {
      act({ op: "hold", network: node.getAttribute("data-hold"), minutes: 15 }).then(function () {
        setStatus("Sign-in pause stored for 15 minutes.");
      }).catch(function (error) { if (error.message !== "elevation") setStatus(error.message); });
      return;
    }
    if (node.hasAttribute("data-rule")) {
      act({ op: "rule", id: node.getAttribute("data-rule"), enabled: node.getAttribute("data-enabled") === "1" }).then(function () {
        show("rules");
      }).catch(function (error) { if (error.message !== "elevation") setStatus(error.message); });
    }
  });

  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    event.preventDefault();
    if (form.id === "siem-query") {
      state.q = new FormData(form).get("q") || "";
      state.range = new FormData(form).get("range") || "1h";
      state.q = String(state.q);
      state.range = String(state.range);
      show("explore");
      return;
    }
    if (form.hasAttribute("data-alert")) {
      var fields = new FormData(form);
      act({
        op: "alert",
        id: form.getAttribute("data-alert"),
        status: String(fields.get("status") || "new"),
        assignee: String(fields.get("assignee") || ""),
        notes: String(fields.get("notes") || ""),
      }).then(function () { setStatus("Alert saved."); }).catch(function (error) {
        if (error.message !== "elevation") setStatus(error.message);
      });
      return;
    }
    if (form.hasAttribute("data-note")) {
      act({ op: "note", case: form.getAttribute("data-note"), text: String(new FormData(form).get("text") || "") }).then(function () {
        api("/api/admin/blue-team/cases?id=" + encodeURIComponent(form.getAttribute("data-note"))).then(renderCases);
      }).catch(function (error) { if (error.message !== "elevation") setStatus(error.message); });
      return;
    }
    if (form.id === "siem-retention") {
      act({ op: "retention", days: Number(new FormData(form).get("days")) }).then(function (data) {
        setStatus("Retention set to " + data.days + " days.");
      }).catch(function (error) { if (error.message !== "elevation") setStatus(error.message); });
    }
  });

  var params = new URLSearchParams(location.search);
  if (params.get("q")) state.q = params.get("q");
  if (params.get("range")) state.range = params.get("range");
  show(params.get("view") || "overview");
})();

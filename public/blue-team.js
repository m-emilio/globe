(function () {
  var storageKey = "globe-admin-elevation";

  function elevationToken() {
    try {
      var raw = sessionStorage.getItem(storageKey);
      if (!raw) return "";
      var parsed = JSON.parse(raw);
      if (!parsed || typeof parsed.token !== "string" || !/^[a-f0-9]{64}$/.test(parsed.token)) return "";
      return parsed.token;
    } catch (error) {
      return "";
    }
  }

  function setStatus(text) {
    var el = document.getElementById("blue-action-status");
    if (el) el.textContent = text;
  }

  document.addEventListener("click", function (event) {
    var target = event.target;
    var button = target && target.closest ? target.closest("[data-blue-action]") : null;
    if (!button) return;
    event.preventDefault();
    var token = elevationToken();
    if (!token) {
      setStatus("Unlock privileges in Admin on this tab, then open Blue Team from that panel. A new tab does not receive the elevation token.");
      return;
    }
    var action = button.getAttribute("data-blue-action");
    var network = button.getAttribute("data-network") || "";
    var body = { action: action, network: network };
    if (action === "hold") body.minutes = Number(button.getAttribute("data-minutes"));
    button.disabled = true;
    fetch("/api/admin/blue-team", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "content-type": "application/json",
        "x-admin-elevation": token,
      },
      body: JSON.stringify(body),
    }).then(function (response) {
      return response.json().then(function (data) {
        if (!response.ok) {
          var message = data && typeof data.message === "string" ? data.message : "HTTP " + response.status;
          throw new Error(message);
        }
        location.reload();
      });
    }).catch(function (error) {
      button.disabled = false;
      setStatus(error && error.message ? String(error.message).slice(0, 200) : "The sign-in pause was not changed.");
    });
  });
})();

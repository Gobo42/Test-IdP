(() => {
  const status = document.querySelector("#dashboard-status");
  if (!status) return;
  const text = (id, value) => {
    const node = document.querySelector(`#${id}`);
    if (node) node.textContent = String(value);
  };
  const render = (state) => {
    text("loaded-users", state.loaded_users);
    text("groups", state.groups);
    text("claims", state.claims);
    text("loaded-sps", state.loaded_sps);
    text("disabled-sps", state.disabled_sps);
    text("active-sessions", state.active_sessions);
    const metrics = state.activity;
    text("successful-logins", metrics.counters.successful_logins);
    text("failed-logins", metrics.counters.failed_logins);
    text("session-reuses", metrics.counters.session_reuses);
    text("sp-requests", metrics.counters.sp_requests_received);
    text("sp-validated", metrics.counters.sp_requests_validated);
    text("valid-request-signatures", metrics.counters.valid_request_signatures);
    text("invalid-request-signatures", metrics.counters.invalid_request_signatures);
    text("unsigned-requests", metrics.counters.unsigned_requests);
    text("saml-handoffs", metrics.counters.saml_handoffs);
    text("saml-failures", metrics.counters.saml_failures);
    text("unique-users", metrics.unique_users);
    text("unique-sps", metrics.unique_sps);
    const list = document.querySelector("#recent-activity");
    if (!list) return;
    const events = Array.isArray(metrics.events) ? metrics.events : [];
    list.replaceChildren();
    if (events.length === 0) {
      const empty = document.createElement("li");
      empty.className = "empty";
      empty.textContent = "No authentication activity since restart.";
      list.appendChild(empty);
      return;
    }
    for (const event of events) {
      const row = document.createElement("li");
      row.className = `activity-${event.kind}`;
      const timestamp = document.createElement("time");
      timestamp.dateTime = event.at;
      timestamp.textContent = new Date(event.at).toISOString().slice(11, 19);
      row.append(timestamp, ` ${event.summary}`);
      list.appendChild(row);
    }
  };
  let attempts = 0;
  const connect = () => {
    const scheme = window.location.protocol === "https:" ? "wss:" : "ws:";
    status.textContent = "Connecting…";
    status.className = "status status-waiting";
    const socket = new WebSocket(`${scheme}//${window.location.host}/admin/dashboard/ws`);
    socket.addEventListener("open", () => {
      attempts = 0;
      status.textContent = "● Live";
      status.className = "status status-live";
    });
    socket.addEventListener("message", (message) => render(JSON.parse(message.data)));
    socket.addEventListener("close", () => {
      attempts += 1;
      const delay = Math.min(30000, 1000 * 2 ** Math.min(attempts - 1, 5));
      status.textContent = `Reconnecting in ${Math.ceil(delay / 1000)}s`;
      status.className = "status status-error";
      window.setTimeout(connect, delay);
    });
  };
  connect();
})();

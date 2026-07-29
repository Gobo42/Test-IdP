(() => {
  const output = document.querySelector("#log-output");
  const status = document.querySelector("#log-status");
  const stream = document.body.dataset.logStream;
  if (!output || !status || !stream) return;

  let attempts = 0;
  const append = (line) => {
    const row = document.createElement("div");
    row.textContent = line;
    output.appendChild(row);
    while (output.childElementCount > 2000) {
      output.firstElementChild.remove();
    }
    output.scrollTop = output.scrollHeight;
  };

  const connect = () => {
    output.replaceChildren();
    const scheme = window.location.protocol === "https:" ? "wss:" : "ws:";
    const socket = new WebSocket(
      `${scheme}//${window.location.host}/admin/logs/ws?stream=${encodeURIComponent(stream)}`,
    );
    status.textContent = "Connecting…";
    status.className = "status status-waiting";
    socket.addEventListener("open", () => {
      attempts = 0;
      status.textContent = `Live ${stream} log`;
      status.className = "status status-live";
    });
    socket.addEventListener("message", (event) => {
      const message = JSON.parse(event.data);
      if ((message.kind === "tail" || message.kind === "event") && typeof message.line === "string") {
        append(message.line);
      }
    });
    socket.addEventListener("close", () => {
      attempts += 1;
      const delay = Math.min(30000, 1000 * 2 ** Math.min(attempts - 1, 5));
      status.textContent = `Disconnected; reconnecting in ${Math.ceil(delay / 1000)} seconds`;
      status.className = "status status-error";
      window.setTimeout(connect, delay);
    });
  };

  connect();
})();

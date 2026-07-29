const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

class FakeElement {
  constructor() {
    this.children = [];
    this.className = "";
    this.dataset = {};
    this.dateTime = "";
    this.textContent = "";
  }

  append(...children) {
    this.children.push(...children);
  }

  appendChild(child) {
    this.children.push(child);
    return child;
  }

  replaceChildren(...children) {
    this.children = children;
  }

  get childElementCount() {
    return this.children.length;
  }

  get firstElementChild() {
    return this.children[0];
  }
}

function runScript(name, elements, bodyDataset = {}) {
  const sockets = [];
  const timers = [];
  class FakeWebSocket {
    constructor(url) {
      this.url = url;
      this.listeners = new Map();
      sockets.push(this);
    }

    addEventListener(kind, listener) {
      this.listeners.set(kind, listener);
    }

    emit(kind, value = {}) {
      this.listeners.get(kind)(value);
    }
  }
  const document = {
    body: { dataset: bodyDataset },
    createElement: () => new FakeElement(),
    querySelector: (selector) => elements.get(selector) || null,
  };
  const window = {
    location: { host: "idp.example.test", protocol: "https:" },
    setTimeout: (callback, delay) => timers.push({ callback, delay }),
  };
  const source = fs.readFileSync(path.join(__dirname, "static", name), "utf8");
  vm.runInNewContext(source, {
    document,
    encodeURIComponent,
    JSON,
    Map,
    Math,
    String,
    WebSocket: FakeWebSocket,
    window,
  });
  return { sockets, timers };
}

test("dashboard treats a null events field as an empty activity feed", () => {
  const status = new FakeElement();
  const recent = new FakeElement();
  const elements = new Map([
    ["#dashboard-status", status],
    ["#recent-activity", recent],
  ]);
  const runtime = runScript("dashboard.js", elements);

  const state = {
    activity: {
      counters: {
        failed_logins: 0,
        invalid_request_signatures: 0,
        saml_failures: 0,
        saml_handoffs: 0,
        session_reuses: 0,
        sp_requests_received: 0,
        sp_requests_validated: 0,
        successful_logins: 0,
        unsigned_requests: 0,
        valid_request_signatures: 0,
      },
      events: null,
      unique_sps: 0,
      unique_users: 0,
    },
  };
  assert.doesNotThrow(() => runtime.sockets[0].emit("message", { data: JSON.stringify(state) }));
  assert.equal(recent.children.length, 1);
  assert.equal(recent.children[0].className, "empty");
  assert.equal(recent.children[0].textContent, "No authentication activity since restart.");
});

test("dashboard replaces all three AuthnRequest signature counters", () => {
  const status = new FakeElement();
  const valid = new FakeElement();
  const invalid = new FakeElement();
  const unsigned = new FakeElement();
  const elements = new Map([
    ["#dashboard-status", status],
    ["#valid-request-signatures", valid],
    ["#invalid-request-signatures", invalid],
    ["#unsigned-requests", unsigned],
  ]);
  const runtime = runScript("dashboard.js", elements);
  const state = {
    activity: {
      counters: {
        failed_logins: 0,
        invalid_request_signatures: 7,
        saml_failures: 0,
        saml_handoffs: 0,
        session_reuses: 0,
        sp_requests_received: 0,
        sp_requests_validated: 0,
        successful_logins: 0,
        unsigned_requests: 11,
        valid_request_signatures: 5,
      },
      events: [],
      unique_sps: 0,
      unique_users: 0,
    },
  };

  runtime.sockets[0].emit("message", { data: JSON.stringify(state) });
  assert.equal(valid.textContent, "5");
  assert.equal(invalid.textContent, "7");
  assert.equal(unsigned.textContent, "11");
});

test("log connection status moves through waiting, live, error, and waiting classes", () => {
  const output = new FakeElement();
  const status = new FakeElement();
  const elements = new Map([
    ["#log-output", output],
    ["#log-status", status],
  ]);
  const runtime = runScript("logs.js", elements, { logStream: "auth" });

  assert.equal(status.textContent, "Connecting…");
  assert.equal(status.className, "status status-waiting");
  assert.equal(runtime.sockets[0].url, "wss://idp.example.test/admin/logs/ws?stream=auth");

  runtime.sockets[0].emit("open");
  assert.equal(status.textContent, "Live auth log");
  assert.equal(status.className, "status status-live");

  runtime.sockets[0].emit("close");
  assert.equal(status.textContent, "Disconnected; reconnecting in 1 seconds");
  assert.equal(status.className, "status status-error");
  assert.equal(runtime.timers[0].delay, 1000);

  runtime.timers[0].callback();
  assert.equal(runtime.sockets.length, 2);
  assert.equal(status.textContent, "Connecting…");
  assert.equal(status.className, "status status-waiting");
});

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

class FakeElement {
  constructor(dataset = {}) {
    this.dataset = dataset;
    this.listeners = new Map();
    this.open = false;
    this.textContent = "";
    this.value = "";
    this.focused = false;
  }

  addEventListener(kind, listener) {
    if (!this.listeners.has(kind)) this.listeners.set(kind, []);
    this.listeners.get(kind).push(listener);
  }

  emit(kind, event = {}) {
    for (const listener of this.listeners.get(kind) || []) {
      listener({ preventDefault() {}, ...event });
    }
  }

  focus() {
    this.focused = true;
  }

  showModal() {
    this.open = true;
  }

  close() {
    this.open = false;
    this.emit("close");
  }

  setAttribute(name) {
    if (name === "open") this.open = true;
  }

  removeAttribute(name) {
    if (name === "open") this.open = false;
  }
}

function runNameIDHelp() {
  const input = new FakeElement();
  input.value = "urn:submitted:raw";
  const source = new FakeElement();
  source.value = "username";
  const guidance = new FakeElement();
  const dialog = new FakeElement();
  const opener = new FakeElement();
  const closer = new FakeElement();
  const unspecified = new FakeElement({
    nameidFormatValue: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
  });
  const persistent = new FakeElement({
    nameidFormatValue: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
  });
  const transient = new FakeElement({
    nameidFormatValue: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
  });
  const single = new Map([
    ["[data-nameid-format-input]", input],
    ["[data-nameid-source]", source],
    ["[data-nameid-guidance]", guidance],
    ["[data-nameid-format-dialog]", dialog],
    ["[data-nameid-dialog-open]", opener],
    ["[data-nameid-dialog-close]", closer],
  ]);
  const controls = [unspecified, persistent, transient];
  const document = {
    querySelector: (selector) => single.get(selector) || null,
    querySelectorAll: (selector) =>
      selector === "[data-nameid-format-value]" ? controls : [],
  };
  const script = fs.readFileSync(
    path.join(__dirname, "static", "nameid-help.js"),
    "utf8",
  );
  vm.runInNewContext(script, { document });
  return {
    input,
    source,
    guidance,
    dialog,
    opener,
    closer,
    unspecified,
    persistent,
    transient,
  };
}

test("format helpers replace only the raw format and guide persistent sources", () => {
  const ui = runNameIDHelp();

  ui.unspecified.emit("click");
  assert.equal(
    ui.input.value,
    "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
  );
  assert.equal(ui.source.value, "username");

  ui.persistent.emit("click");
  assert.equal(
    ui.input.value,
    "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
  );
  assert.equal(ui.source.value, "username");
  assert.match(ui.guidance.textContent, /Name Identifier/);

  ui.source.value = "nameIdentifier";
  ui.source.emit("change");
  assert.equal(ui.guidance.textContent, "");
});

test("common-format dialog applies a value and restores focus without losing fields", () => {
  const ui = runNameIDHelp();
  const originalSource = ui.source.value;

  ui.opener.emit("click");
  assert.equal(ui.dialog.open, true);
  assert.equal(ui.dialog.focused, true);

  ui.transient.emit("click");
  assert.equal(
    ui.input.value,
    "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
  );
  assert.equal(ui.dialog.open, false);
  assert.equal(ui.opener.focused, true);
  assert.equal(ui.source.value, originalSource);

  ui.opener.focused = false;
  ui.opener.emit("click");
  ui.closer.emit("click");
  assert.equal(ui.dialog.open, false);
  assert.equal(ui.opener.focused, true);
});

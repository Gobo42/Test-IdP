const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

class Control {
  constructor(value = "") {
    this.value = value;
    this.attributes = {};
    this.listeners = new Map();
    this.focused = false;
  }
  addEventListener(kind, listener) { this.listeners.set(kind, listener); }
  emit(kind, event = {}) {
    event.preventDefault ||= () => {};
    this.listeners.get(kind)?.(event);
  }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  focus() { this.focused = true; }
}

function makeRow(name, claim = true) {
  const row = new Control();
  row.classList = { add() {}, remove() {} };
  row.draggable = false;
  row.name = new Control(name);
  row.comment = new Control("");
  row.original = new Control(name);
  row.removeControl = new Control();
  row.handle = claim ? new Control() : null;
  row.querySelector = (selector) => ({
    '[name="name"]': row.name,
    '[name="comment"]': row.comment,
    '[name="original_name"]': row.original,
    "[data-remove-row]": row.removeControl,
    "[data-drag-handle]": row.handle,
  })[selector] || null;
  row.cloneNode = () => makeRow("", claim);
  row.getBoundingClientRect = () => ({ top: 0, height: 20 });
  row.remove = () => {
    const index = row.parent.children.indexOf(row);
    row.parent.children.splice(index, 1);
  };
  Object.defineProperty(row, "nextSibling", {
    get: () => row.parent.children[row.parent.children.indexOf(row) + 1] || null,
  });
  return row;
}

class RowBody {
  constructor(rows) {
    this.children = rows;
    rows.forEach((row) => { row.parent = this; });
  }
  querySelectorAll() { return [...this.children]; }
  appendChild(row) { row.parent = this; this.children.push(row); return row; }
  insertBefore(row, reference) {
    const current = this.children.indexOf(row);
    if (current >= 0) this.children.splice(current, 1);
    const target = reference == null ? this.children.length : this.children.indexOf(reference);
    this.children.splice(target, 0, row);
    row.parent = this;
  }
}

function runtime(initialNames = ["admins"], kind = "group") {
  const claim = kind === "claim";
  const rows = initialNames.map((name) => makeRow(name, claim));
  const body = new RowBody(rows);
  const form = new Control();
  form.dataset = { identityKind: kind };
  const add = new Control();
  const status = new Control();
  const templateRow = makeRow("", claim);
  const template = { content: { firstElementChild: templateRow } };
  const selectors = new Map([
    ["[data-identity-table-form]", form],
    ["[data-identity-rows]", body],
    ["[data-row-template]", template],
    ["[data-add-row]", add],
    ["#identity-table-status", status],
  ]);
  const documentListeners = new Map();
  const document = {
    querySelector: (selector) => selectors.get(selector) || null,
    addEventListener: (event, listener) => documentListeners.set(event, listener),
    emit: (event) => documentListeners.get(event)?.(),
  };
  const source = fs.readFileSync(
    path.join(__dirname, "static", "identity-tables.js"), "utf8",
  );
  vm.runInNewContext(source, { document });
  return { add, body, document, status };
}

function submittedRows(body) {
  return body.children.map((row) => ({
    original_name: row.original.value,
    name: row.name.value,
    comment: row.comment.value,
  }));
}

test("add and remove change only ordered browser rows", () => {
  const app = runtime();
  app.add.emit("click");
  assert.deepEqual(app.body.children.map((row) => row.name.value),
    ["admins", ""]);
  const added = app.body.children[1];
  assert.equal(added.name.focused, true);
  added.removeControl.emit("click");
  assert.deepEqual(app.body.children.map((row) => row.name.value),
    ["admins"]);
  assert.match(app.status.textContent, /removed/i);
});

test("remove moves focus to the next row or the Add control", () => {
  const app = runtime(["admins", "operators"]);
  app.body.children[0].removeControl.emit("click");
  assert.equal(app.body.children[0].name.focused, true);

  app.body.children[0].removeControl.emit("click");
  assert.equal(app.add.focused, true);
});

test("row labels include ordinals and update after a name edit", () => {
  const app = runtime(["department", ""], "claim");
  const added = app.body.children[1];
  assert.equal(added.removeControl.attributes["aria-label"],
    "Remove claim row 2: new claim");
  assert.equal(added.handle.attributes["aria-label"],
    "Reorder claim row 2: new claim");

  added.name.value = "manager";
  added.name.emit("input");
  assert.equal(added.removeControl.attributes["aria-label"],
    "Remove claim row 2: manager");
  assert.equal(added.handle.attributes["aria-label"],
    "Reorder claim row 2: manager");
});

test("pointer completion outside the handle disarms row dragging", () => {
  const app = runtime(["department"], "claim");
  const row = app.body.children[0];
  row.handle.emit("pointerdown");
  assert.equal(row.draggable, true);
  app.document.emit("pointerup");
  assert.equal(row.draggable, false);

  row.handle.emit("pointerdown");
  app.document.emit("pointercancel");
  assert.equal(row.draggable, false);
});

test("keyboard handle changes claim row submission order", () => {
  const app = runtime(["department", "manager"], "claim");
  const manager = app.body.children[1];
  manager.comment.value = "Manager";
  manager.handle.emit("keydown", { key: "ArrowUp" });
  assert.deepEqual(submittedRows(app.body), [
    { original_name: "manager", name: "manager", comment: "Manager" },
    { original_name: "department", name: "department", comment: "" },
  ]);
  assert.equal(manager.handle.focused, true);
});

test("drag handle changes claim row submission order", () => {
  const app = runtime(["department", "manager"], "claim");
  const department = app.body.children[0];
  const manager = app.body.children[1];
  manager.handle.emit("pointerdown");
  manager.emit("dragstart", { preventDefault() {} });
  department.emit("dragover", { preventDefault() {}, clientY: -1 });
  department.emit("drop", { preventDefault() {}, clientY: -1 });
  manager.emit("dragend");
  assert.deepEqual(app.body.children.map((row) => row.name.value),
    ["manager", "department"]);
});

test("no-op drag does not announce a reorder", () => {
  const app = runtime(["department", "manager"], "claim");
  const manager = app.body.children[1];
  manager.handle.emit("pointerdown");
  manager.emit("dragstart", { preventDefault() {} });
  manager.emit("drop", { preventDefault() {}, clientY: 1 });
  manager.emit("dragend");
  assert.doesNotMatch(app.status.textContent || "", /reordered/i);
});

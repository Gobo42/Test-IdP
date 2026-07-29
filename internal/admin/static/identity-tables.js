(() => {
  const form = document.querySelector("[data-identity-table-form]");
  if (!form) return;
  const rowBody = document.querySelector("[data-identity-rows]");
  const template = document.querySelector("[data-row-template]");
  const addButton = document.querySelector("[data-add-row]");
  const status = document.querySelector("#identity-table-status");
  const kind = form.dataset.identityKind;
  let draggedRow = null;
  let draggedStartIndex = -1;
  let armedRow = null;

  const rows = () => [...rowBody.querySelectorAll("[data-identity-row]")];
  const announce = (message) => {
    if (status) status.textContent = message;
  };
  const rowName = (row) => row.querySelector('[name="name"]').value.trim();
  const disarmDrag = () => {
    if (armedRow) armedRow.draggable = false;
    armedRow = null;
  };
  document.addEventListener("pointerup", disarmDrag);
  document.addEventListener("pointercancel", disarmDrag);
  const setLabels = () => {
    rows().forEach((row, index) => {
      const number = index + 1;
      const name = rowName(row) || `new ${kind}`;
      row.querySelector('[name="name"]')
        .setAttribute("aria-label", `${kind} row ${number} name`);
      row.querySelector('[name="comment"]')
        .setAttribute("aria-label", `${kind} row ${number} entry comment`);
      row.querySelector("[data-remove-row]")
        .setAttribute("aria-label", `Remove ${kind} row ${number}: ${name}`);
      const handle = row.querySelector("[data-drag-handle]");
      if (handle) {
        handle.setAttribute("aria-label", `Reorder ${kind} row ${number}: ${name}`);
      }
    });
  };
  const moveByKeyboard = (row, direction) => {
    const ordered = rows();
    const index = ordered.indexOf(row);
    const targetIndex = index + direction;
    if (targetIndex < 0 || targetIndex >= ordered.length) return;
    const target = ordered[targetIndex];
    if (direction < 0) {
      rowBody.insertBefore(row, target);
    } else {
      rowBody.insertBefore(target, row);
    }
    setLabels();
    row.querySelector("[data-drag-handle]").focus();
    announce(`${rowName(row) || `New ${kind}`} moved to row ${targetIndex + 1}.`);
  };
  const placeDraggedRow = (target, event) => {
    if (!draggedRow || draggedRow === target) return;
    const bounds = target.getBoundingClientRect();
    const after = event.clientY >= bounds.top + bounds.height / 2;
    rowBody.insertBefore(draggedRow, after ? target.nextSibling : target);
  };
  const wire = (row) => {
    row.querySelector('[name="name"]').addEventListener("input", setLabels);
    row.querySelector("[data-remove-row]").addEventListener("click", () => {
      const name = rowName(row) || `New ${kind}`;
      const ordered = rows();
      const index = ordered.indexOf(row);
      const adjacent = ordered[index + 1] || ordered[index - 1];
      const focusTarget = adjacent
        ? adjacent.querySelector('[name="name"]')
        : addButton;
      row.remove();
      setLabels();
      focusTarget.focus();
      announce(`${name} row removed. Save to persist this change.`);
    });

    const handle = row.querySelector("[data-drag-handle]");
    if (!handle) return;
    handle.addEventListener("keydown", (event) => {
      if (event.key !== "ArrowUp" && event.key !== "ArrowDown") return;
      event.preventDefault();
      moveByKeyboard(row, event.key === "ArrowUp" ? -1 : 1);
    });
    handle.addEventListener("pointerdown", () => {
      disarmDrag();
      armedRow = row;
      row.draggable = true;
    });
    row.addEventListener("dragstart", (event) => {
      if (!row.draggable) {
        event.preventDefault();
        return;
      }
      draggedRow = row;
      draggedStartIndex = rows().indexOf(row);
      row.classList.add("dragging");
    });
    row.addEventListener("dragover", (event) => {
      if (!draggedRow) return;
      event.preventDefault();
    });
    row.addEventListener("drop", (event) => {
      if (!draggedRow) return;
      event.preventDefault();
      placeDraggedRow(row, event);
    });
    row.addEventListener("dragend", () => {
      row.draggable = false;
      row.classList.remove("dragging");
      if (draggedRow && rows().indexOf(draggedRow) !== draggedStartIndex) {
        setLabels();
        announce(`${rowName(draggedRow) || `New ${kind}`} reordered. Save to persist this change.`);
      }
      draggedRow = null;
      draggedStartIndex = -1;
      if (armedRow === row) armedRow = null;
    });
  };

  rows().forEach(wire);
  setLabels();
  addButton.addEventListener("click", () => {
    const row = template.content.firstElementChild.cloneNode(true);
    rowBody.appendChild(row);
    wire(row);
    setLabels();
    row.querySelector('[name="name"]').focus();
    announce(`New ${kind} row added. Save to persist this change.`);
  });
})();

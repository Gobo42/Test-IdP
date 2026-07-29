(() => {
  const input = document.querySelector("[data-nameid-format-input]");
  if (!input) return;
  const source = document.querySelector("[data-nameid-source]");
  const guidance = document.querySelector("[data-nameid-guidance]");
  const dialog = document.querySelector("[data-nameid-format-dialog]");
  const openButton = document.querySelector("[data-nameid-dialog-open]");
  const closeButton = document.querySelector("[data-nameid-dialog-close]");
  const persistent =
    "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
  let opener = null;

  const renderGuidance = () => {
    if (!guidance || !source) return;
    guidance.textContent =
      input.value === persistent && source.value !== "nameIdentifier"
        ? "Persistent format requires Name Identifier as the NameID value source."
        : "";
  };

  const restoreFocus = () => {
    if (opener) opener.focus();
  };

  const closeDialog = () => {
    if (!dialog) return;
    if (typeof dialog.close === "function" && dialog.open) {
      dialog.close();
      return;
    }
    dialog.removeAttribute("open");
    restoreFocus();
  };

  for (const control of document.querySelectorAll(
    "[data-nameid-format-value]",
  )) {
    control.addEventListener("click", () => {
      input.value = control.dataset.nameidFormatValue;
      renderGuidance();
      if (dialog && dialog.open) closeDialog();
    });
  }

  if (source) source.addEventListener("change", renderGuidance);
  input.addEventListener("input", renderGuidance);

  if (dialog && openButton) {
    openButton.addEventListener("click", () => {
      opener = openButton;
      if (typeof dialog.showModal === "function") {
        dialog.showModal();
      } else {
        dialog.setAttribute("open", "");
      }
      dialog.focus();
    });
    dialog.addEventListener("close", restoreFocus);
    dialog.addEventListener("cancel", (event) => {
      event.preventDefault();
      closeDialog();
    });
  }
  if (closeButton) closeButton.addEventListener("click", closeDialog);
  renderGuidance();
})();

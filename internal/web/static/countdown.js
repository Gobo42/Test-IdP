(() => {
  const form = document.querySelector("[data-saml-post-form]");
  const output = document.querySelector("[data-countdown]");
  if (!form || !output) return;
  let remaining = Number(form.dataset.countdownSeconds || "10");
  output.textContent = String(remaining);
  const timer = window.setInterval(() => {
    remaining -= 1;
    output.textContent = String(Math.max(remaining, 0));
    if (remaining <= 0) {
      window.clearInterval(timer);
      form.requestSubmit();
    }
  }, 1000);
})();

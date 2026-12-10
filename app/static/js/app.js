// makiMail front-end. No inline handlers anywhere: everything is bound here so CSP can forbid inline scripts.
(function () {
  "use strict";
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content;

  async function post(url, data) {
    const body = new URLSearchParams(data || {});
    const res = await fetch(url, {
      method: "POST",
      headers: { "X-CSRFToken": csrf, "X-Requested-With": "fetch" },
      body,
      credentials: "same-origin",
    });
    if (!res.ok) throw new Error("HTTP " + res.status);
    return res.json();
  }

  // Theme toggle (persisted per user server-side)
  const toggle = document.getElementById("theme-toggle");
  if (toggle) {
    toggle.addEventListener("click", async () => {
      const root = document.documentElement;
      const next = root.dataset.theme === "dark" ? "light" : "dark";
      root.dataset.theme = next;
      try { await post("/settings/theme", { theme: next }); } catch (e) { /* UI already switched */ }
    });
  }

  // Clickable mail rows (ignore clicks on checkbox / star)
  document.querySelectorAll(".mail-row[data-href]").forEach((row) => {
    row.addEventListener("click", (e) => {
      if (e.target.closest("[data-stop]")) return;
      window.location.href = row.dataset.href;
    });
  });

  // Star toggle without reload
  document.querySelectorAll("[data-star]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const on = btn.classList.contains("on");
      try {
        await post(`/mail/item/${btn.dataset.star}/${on ? "unstar" : "star"}`);
        btn.classList.toggle("on");
      } catch (err) { console.error(err); }
    });
  });

  // Select all
  const all = document.getElementById("select-all");
  if (all) {
    all.addEventListener("change", () => {
      document.querySelectorAll('input[name="ids"]').forEach((c) => (c.checked = all.checked));
    });
  }

  // Confirmation for destructive buttons
  document.querySelectorAll("[data-confirm]").forEach((el) => {
    el.addEventListener("click", (e) => {
      if (!window.confirm(el.dataset.confirm)) e.preventDefault();
    });
  });

  // Auto-submit selects (audit filter)
  document.querySelectorAll("select[data-autosubmit]").forEach((s) => {
    s.addEventListener("change", () => s.form.submit());
  });

  // Flash dismiss + auto-hide success messages
  document.querySelectorAll(".flash").forEach((f) => {
    f.querySelector(".flash-close")?.addEventListener("click", () => f.remove());
    if (f.classList.contains("flash-success")) setTimeout(() => f.remove(), 4000);
  });

  // Show chosen attachment names
  const fileInput = document.querySelector('.file-pick input[type="file"]');
  const names = document.getElementById("file-names");
  if (fileInput && names) {
    fileInput.addEventListener("change", () => {
      names.textContent = Array.from(fileInput.files).map((f) => f.name).join(", ");
    });
  }

  // Keyboard: "c" = compose, "/" = search
  document.addEventListener("keydown", (e) => {
    if (e.target.matches("input, textarea, select") || e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === "c") window.location.href = "/mail/compose";
    if (e.key === "/") { e.preventDefault(); document.querySelector(".search input")?.focus(); }
  });
})();

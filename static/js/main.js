/* Shared helpers + the URL analyzer on the home page. */
"use strict";

window.PhishUI = {
  el(tag, options, children) {
    const node = document.createElement(tag);
    const opts = options || {};
    if (opts.className) node.className = opts.className;
    if (opts.text !== undefined) node.textContent = opts.text;
    if (opts.attrs) Object.keys(opts.attrs).forEach((k) => node.setAttribute(k, opts.attrs[k]));
    (children || []).forEach((child) => { if (child) node.appendChild(child); });
    return node;
  },
  formatTime(iso) {
    const date = new Date(iso);
    return Number.isNaN(date.getTime())
      ? iso
      : date.toLocaleString([], { dateStyle: "medium", timeStyle: "medium" });
  },
};

(function initAnalyzer() {
  const form = document.getElementById("analyze-form");
  if (!form) return;

  const { el, formatTime } = window.PhishUI;
  const input = document.getElementById("url-input");
  const button = document.getElementById("analyze-btn");
  const spinner = button.querySelector(".spinner-border");
  const buttonText = button.querySelector(".btn-text");
  const errorBox = document.getElementById("url-error");
  const panel = document.getElementById("result");

  function showError(message) {
    errorBox.textContent = message;
    errorBox.hidden = false;
    input.setAttribute("aria-invalid", "true");
  }
  function clearError() {
    errorBox.hidden = true;
    errorBox.textContent = "";
    input.removeAttribute("aria-invalid");
  }
  function setLoading(isLoading) {
    button.disabled = isLoading;
    spinner.classList.toggle("d-none", !isLoading);
    buttonText.textContent = isLoading ? "Analyzing…" : "Analyze URL";
  }

  function buildAnatomy(urlText) {
    const box = el("p", { className: "anatomy" });
    try {
      // The URL class only parses text. It does not contact the address.
      const parsed = new URL(urlText);
      const afterHost = parsed.pathname + parsed.search;
      box.appendChild(el("span", { className: "a-scheme", text: parsed.protocol + "//" }));
      if (parsed.username) box.appendChild(el("span", { className: "a-rest", text: parsed.username + "@" }));
      box.appendChild(el("span", { className: "a-host", text: parsed.host }));
      box.appendChild(el("span", { className: "a-rest", text: afterHost === "/" ? "" : afterHost }));
    } catch (err) {
      box.textContent = urlText;
    }
    return box;
  }

  function formatFeature(value) {
    return Number.isInteger(value) ? String(value) : value.toFixed(3);
  }

  function renderResult(data) {
    const isPhishing = data.classification === "Potentially Phishing";
    const percent = Math.round(data.phishing_probability * 1000) / 10;

    panel.replaceChildren();
    panel.className = "result-panel " + (isPhishing ? "result-danger" : "result-ok");

    panel.appendChild(el("div", { className: "result-head" }, [
      el("div", {}, [
        el("p", { className: "result-label", text: "Result" }),
        el("h2", { className: "result-title", text: data.classification }),
      ]),
      el("span", { className: "risk-pill risk-" + data.risk_level.toLowerCase(), text: data.risk_level + " risk" }),
    ]));

    if (data.decision_note) {
      panel.appendChild(el("p", { className: "decision-note", text: data.decision_note }));
    }

    panel.appendChild(buildAnatomy(data.url));

    const fill = el("div", { className: "meter-fill" });
    fill.style.width = percent + "%";
    panel.appendChild(el("div", { className: "meter-wrap" }, [
      el("div", {
        className: "meter",
        attrs: { role: "meter", "aria-label": "Phishing probability", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(percent) },
      }, [fill]),
      el("div", { className: "meter-caption" }, [
        el("span", { text: "Phishing probability (model score)" }),
        el("strong", { text: percent + "%" }),
      ]),
      el("p", { className: "meter-note", text: "The score is the share of Random Forest trees that voted for phishing. It is an estimate, not a guarantee." }),
    ]));

    panel.appendChild(el("dl", { className: "meta-grid" }, [
      el("div", {}, [el("dt", { text: "Scan ID" }), el("dd", { text: "#" + data.scan_id })]),
      el("div", {}, [el("dt", { text: "Scanned at" }), el("dd", { text: formatTime(data.scanned_at) })]),
      el("div", {}, [el("dt", { text: "Classification" }), el("dd", { text: data.classification })]),
    ]));

    if (data.notes && data.notes.length) {
      panel.appendChild(el("ul", { className: "note-list" }, data.notes.map((n) => el("li", { text: n }))));
    }

    panel.appendChild(el("h3", { className: "result-sub", text: "What was noticed in this URL" }));
    panel.appendChild(el("ul", { className: "indicator-list" }, data.indicators.map((item) =>
      el("li", {}, [
        el("span", { className: "dot dot-" + item.signal, attrs: { "aria-hidden": "true" } }),
        el("div", {}, [
          el("p", { className: "indicator-title", text: item.title }),
          el("p", { className: "indicator-detail", text: item.detail }),
        ]),
      ])
    )));

    const names = Object.keys(data.features);
    const rows = names.map((name) => el("tr", {}, [el("td", { text: name }), el("td", { className: "text-end", text: formatFeature(data.features[name]) })]));
    panel.appendChild(el("details", { className: "tech-details" }, [
      el("summary", { text: "Technical details: " + names.length + " extracted features" }),
      el("div", { className: "table-responsive" }, [
        el("table", { className: "table table-sm feature-table mb-0" }, [el("tbody", {}, rows)]),
      ]),
    ]));

    panel.appendChild(el("p", { className: "disclaimer", text: data.disclaimer }));

    panel.hidden = false;
    const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    panel.scrollIntoView({ behavior: calm ? "auto" : "smooth", block: "nearest" });
  }

  document.querySelectorAll(".chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      input.value = chip.dataset.url;
      clearError();
      input.focus();
    });
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearError();
    const url = input.value.trim();
    if (!url) {
      showError("Enter a URL to analyze.");
      input.focus();
      return;
    }

    setLoading(true);
    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
      let data = null;
      try { data = await response.json(); } catch (parseError) { /* keep null */ }

      if (!response.ok) {
        panel.hidden = true;
        showError((data && data.error) || "The server returned an error (" + response.status + "). Please try again.");
        return;
      }
      renderResult(data);
    } catch (networkError) {
      panel.hidden = true;
      showError("Could not reach the server. Check that it is still running, then try again.");
    } finally {
      setLoading(false);
    }
  });
})();

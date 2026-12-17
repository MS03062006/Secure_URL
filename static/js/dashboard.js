/* Dashboard: loads session scans and the saved model report, then draws charts. */
"use strict";

(function initDashboard() {
  const { el, formatTime } = window.PhishUI;
  const colors = { ok: "#34d399", danger: "#fb7185", warn: "#fbbf24", cyan: "#22d3ee", blue: "#3b82f6", line: "#22314f", muted: "#9aabc8" };

  Chart.defaults.color = colors.muted;
  Chart.defaults.font.family = '"IBM Plex Sans", system-ui, sans-serif';
  Chart.defaults.borderColor = colors.line;

  const charts = {};
  function draw(key, canvasId, config) {
    if (charts[key]) charts[key].destroy();
    charts[key] = new Chart(document.getElementById(canvasId), config);
  }
  function toggle(id, show) { document.getElementById(id).hidden = !show; }
  function percent(value) { return (value * 100).toFixed(1) + "%"; }

  function renderStats(stats) {
    document.getElementById("kpi-total").textContent = stats.total;
    document.getElementById("kpi-phishing").textContent = stats.phishing;
    document.getElementById("kpi-legit").textContent = stats.legitimate;

    const hasData = stats.total > 0;
    toggle("empty-distribution", !hasData);
    toggle("empty-risk", !hasData);
    document.getElementById("chart-distribution").parentElement.hidden = !hasData;
    document.getElementById("chart-risk").parentElement.hidden = !hasData;
    if (!hasData) return;

    draw("dist", "chart-distribution", {
      type: "doughnut",
      data: { labels: ["Legitimate", "Potentially phishing"],
              datasets: [{ data: [stats.legitimate, stats.phishing], backgroundColor: [colors.ok, colors.danger], borderColor: "#101a30", borderWidth: 3 }] },
      options: { maintainAspectRatio: false, cutout: "62%", plugins: { legend: { position: "bottom" } } },
    });
    draw("risk", "chart-risk", {
      type: "bar",
      data: { labels: ["Low", "Medium", "High"],
              datasets: [{ label: "Scans", data: [stats.risk.Low, stats.risk.Medium, stats.risk.High],
                           backgroundColor: [colors.ok, colors.warn, colors.danger], borderRadius: 6 }] },
      options: { maintainAspectRatio: false, plugins: { legend: { display: false } },
                 scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } },
    });
  }

  function renderRecent(records) {
    const body = document.getElementById("recent-body");
    body.replaceChildren();
    toggle("empty-recent", records.length === 0);
    records.forEach((r) => {
      const isPhishing = r.classification === "Potentially Phishing";
      const urlCell = el("td", { className: "url-cell", text: r.url, attrs: { title: r.url } });
      body.appendChild(el("tr", {}, [
        el("td", { text: "#" + r.scan_id }),
        urlCell,
        el("td", {}, [el("span", { className: "badge-result " + (isPhishing ? "badge-danger" : "badge-ok"), text: r.classification })]),
        el("td", { text: r.risk_level }),
        el("td", { text: formatTime(r.scanned_at) }),
      ]));
    });
  }

  function renderModel(info) {
    const report = info.report;
    if (!report) {
      const box = document.getElementById("model-empty");
      box.textContent = "No evaluation report found. Train the model with: python -m ml.train_model";
      box.hidden = false;
      toggle("model-report", false);
      return;
    }
    toggle("model-empty", false);
    toggle("model-report", true);

    const d = report.dataset || {};
    document.getElementById("model-meta").textContent =
      "Trained " + formatTime(report.trained_at) + " on " + (d.train_rows || "?").toLocaleString() +
      " URLs and tested on " + (d.test_rows || "?").toLocaleString() + " unseen URLs (" + (d.split_method || "split") + "). " +
      "Phishing is the positive class.";

    const m = report.metrics || {};
    const cards = [["Accuracy", m.accuracy], ["Precision", m.precision], ["Recall", m.recall], ["F1-score", m.f1_score], ["ROC AUC", m.roc_auc]];
    const holder = document.getElementById("metric-cards");
    holder.replaceChildren();
    cards.forEach(([label, value]) => {
      holder.appendChild(el("div", { className: "col-6 col-md-4 col-xl" }, [
        el("div", { className: "metric-card" }, [
          el("p", { className: "m-label", text: label }),
          el("p", { className: "m-value", text: value === undefined ? "n/a" : (label === "ROC AUC" ? value.toFixed(4) : percent(value)) }),
        ]),
      ]));
    });

    const c = report.confusion_matrix;
    const table = document.getElementById("confusion-table");
    table.replaceChildren();
    if (c) {
      const cell = (n, kind) => el("td", { className: kind }, [el("span", { className: "cell-count", text: n.toLocaleString() })]);
      table.appendChild(el("thead", {}, [el("tr", {}, [el("th", { text: "" }), el("th", { text: "Predicted legitimate" }), el("th", { text: "Predicted phishing" })])]));
      table.appendChild(el("tbody", {}, [
        el("tr", {}, [el("th", { text: "Actually legitimate" }), cell(c.true_negative, "cell-good"), cell(c.false_positive, "cell-bad")]),
        el("tr", {}, [el("th", { text: "Actually phishing" }), cell(c.false_negative, "cell-bad"), cell(c.true_positive, "cell-good")]),
      ]));
    }

    const top = report.feature_importance || [];
    if (top.length) {
      draw("importance", "chart-importance", {
        type: "bar",
        data: { labels: top.map((f) => f.feature),
                datasets: [{ label: "Importance", data: top.map((f) => f.importance), backgroundColor: colors.blue, borderRadius: 4 }] },
        options: { indexAxis: "y", maintainAspectRatio: false, plugins: { legend: { display: false } } },
      });
    }
  }

  async function load() {
    try {
      const [dash, model] = await Promise.all([
        fetch("/api/dashboard-data").then((r) => r.json()),
        fetch("/api/model-info").then((r) => r.json()),
      ]);
      renderStats(dash.stats);
      renderRecent(dash.recent);
      renderModel(model);
    } catch (err) {
      const box = document.getElementById("model-empty");
      box.textContent = "Could not load dashboard data. Check that the server is running.";
      box.hidden = false;
    }
  }

  document.getElementById("refresh-btn").addEventListener("click", load);
  load();
})();

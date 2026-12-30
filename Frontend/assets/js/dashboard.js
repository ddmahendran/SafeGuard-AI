(function () {
  "use strict";

  var el = {
    total: document.getElementById("statTotal"),
    scam: document.getElementById("statScam"),
    bullying: document.getElementById("statBullying"),
    safe: document.getElementById("statSafe"),
    activity: document.getElementById("dashActivity"),
    chartArea: document.getElementById("chartArea"),
    chart: document.getElementById("dashChart"),
    chartMessage: document.getElementById("chartMessage"),
    sources: document.getElementById("dashSources"),
    retry: document.getElementById("dashRetry")
  };

  var chart = null;
  var loadedOnce = false;

  function esc(s) {
    return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;")
      .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  function chipFor(result) {
    var r = String(result || "").toUpperCase();
    if (r === "SCAM") return { cls: "danger", text: "Possible scam" };
    if (r === "LEGITIMATE") return { cls: "safe", text: "Looks safe" };
    if (r.indexOf("CRITICAL") !== -1) return { cls: "danger", text: "Critical risk" };
    if (r.indexOf("HIGH") !== -1) return { cls: "danger", text: "High risk" };
    if (r.indexOf("MEDIUM") !== -1) return { cls: "warning", text: "Medium risk" };
    if (r.indexOf("LOW") !== -1) return { cls: "safe", text: "Low risk" };
    if (r.indexOf("UNVERIFIED") !== -1) return { cls: "neutral", text: "Unverified" };
    return { cls: "neutral", text: result || "Unknown" };
  }

  function typeLabel(t) {
    var map = { text: "Message", file: "File", url: "URL", qr: "QR" };
    return map[t] || (t ? String(t).charAt(0).toUpperCase() + String(t).slice(1) : "Scan");
  }

  function preview(s) {
    var text = s.input_text || s.details || "";
    text = String(text);
    return text.length > 90 ? text.slice(0, 90) + "..." : text;
  }

  function fmtDateTime(iso) {
    if (!iso) return "-";
    var d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    var now = new Date();
    var days = Math.floor((now - d) / 86400000);
    var time = d.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
    var dateStr = d.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
    if (days === 0) return "Today, " + time;
    if (days === 1) return "Yesterday, " + time;
    return dateStr + ", " + time;
  }

  function shortDay(iso) {
    var d = new Date(iso + "T00:00:00");
    if (isNaN(d.getTime())) return iso;
    return d.toLocaleDateString(undefined, { weekday: "short", day: "numeric" });
  }

  function parseFlags(details) {
    var d = String(details || "");
    var scam = 0, bully = 0;
    var m1 = /scam\s*=\s*([01])/.exec(d);
    var m2 = /cyberbullying\s*=\s*([01])/.exec(d);
    if (m1) scam = parseInt(m1[1], 10);
    if (m2) bully = parseInt(m2[1], 10);
    return { scam: scam, bully: bully };
  }

  function classifyScan(s) {
    var type = String(s.type || "").toLowerCase();
    var isMessage = (type === "text" || type === "file");

    if (isMessage) {
      var f = parseFlags(s.details);
      if (f.scam === 1 && f.bully === 1) return { cls: "danger", text: "Scam & cyberbullying" };
      if (f.scam === 1) return { cls: "danger", text: "Possible scam" };
      if (f.bully === 1) return { cls: "warning", text: "Cyberbullying detected" };
    }

    return chipFor(s.result);
  }

  function activityRow(s) {
    var ch = classifyScan(s);
    return "<tr><td><strong>" + esc(preview(s)) + "</strong></td><td>" + esc(typeLabel(s.type)) +
      "</td><td><span class=\"result-chip " + ch.cls + "\">" + esc(ch.text) + "</span></td><td>" +
      esc(fmtDateTime(s.date)) + "</td></tr>";
  }

  function renderSources(d) {
    function part(label, total, hi, me, lo, oth) {
      return "<span>" + label + ": <b>" + total + "</b>" +
        (total ? " <span class=\"muted\">(high " + hi + " · medium " + me + " · low " + lo +
          (oth ? " · other " + oth : "") + ")</span>" : "") + "</span>";
    }
    el.sources.innerHTML =
      part("URL scans", d.url, d.url_high, d.url_medium, d.url_low, d.url_other) +
      part("QR scans", d.qr, d.qr_high, d.qr_medium, d.qr_low, d.qr_other);
  }

  function renderChart(last7) {
    if (typeof Chart === "undefined") {
      el.chart.style.display = "none";
      el.chartMessage.style.display = "flex";
      el.chartMessage.textContent = "Chart library unavailable to load the graph.";
      return;
    }
    var labels = last7.map(function (x) { return shortDay(x.date); });
    var totals = last7.map(function (x) { return x.total; });
    var flagged = last7.map(function (x) { return x.flagged; });

    if (chart) { chart.destroy(); chart = null; }
    el.chart.style.display = "block";
    el.chartMessage.style.display = "none";

    chart = new Chart(el.chart, {
      data: {
        labels: labels,
        datasets: [
          {
            type: "bar",
            label: "Total scans",
            data: totals,
            backgroundColor: "#3977e8",
            borderRadius: 4,
            order: 2
          },
          {
            type: "line",
            label: "Flagged items",
            data: flagged,
            borderColor: "#c77b18",
            backgroundColor: "#c77b18",
            fill: false,
            tension: 0.25,
            pointRadius: 3,
            order: 1
          }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: "index", intersect: false },
        plugins: {
          legend: { position: "bottom", labels: { boxWidth: 10, font: { size: 10 } } }
        },
        scales: {
          y: { beginAtZero: true, ticks: { precision: 0, font: { size: 10 } }, grid: { color: "#eef1f6" } },
          x: { ticks: { font: { size: 10 } }, grid: { display: false } }
        }
      }
    });
  }

  function showLoading() {
    el.total.textContent = "…";
    el.scam.textContent = "…";
    el.bullying.textContent = "…";
    el.safe.textContent = "…";
    el.activity.innerHTML = "<tr><td colspan=\"4\" class=\"muted\" style=\"text-align:center\">Loading activity...</td></tr>";
    el.chart.style.display = "none";
    el.chartMessage.style.display = "flex";
    el.chartMessage.textContent = "Loading chart...";
  }

  function showError(message) {
    el.total.textContent = "—";
    el.scam.textContent = "—";
    el.bullying.textContent = "—";
    el.safe.textContent = "—";
    el.activity.innerHTML = "<tr><td colspan=\"4\" class=\"muted\" style=\"text-align:center\">Unable to load recent activity.</td></tr>";
    el.chart.style.display = "none";
    el.chartMessage.style.display = "flex";
    el.chartMessage.innerHTML = "<div><strong>Could not load dashboard data.</strong><br><span class=\"muted\">" +
      esc(message) + "</span><br><button id=\"dashRetryBtn\" class=\"btn\" style=\"margin-top:10px\">Retry</button></div>";
    var btn = document.getElementById("dashRetryBtn");
    if (btn) btn.addEventListener("click", loadAll);
  }

  function renderEmpty() {
    el.total.textContent = "0";
    el.scam.textContent = "0";
    el.bullying.textContent = "0";
    el.safe.textContent = "0";
    el.activity.innerHTML = "<tr><td colspan=\"4\" class=\"muted\" style=\"text-align:center\">No scan activity yet. Your latest scans will appear here.</td></tr>";
    el.chart.style.display = "none";
    el.chartMessage.style.display = "flex";
    el.chartMessage.textContent = "No scans in the last 7 days. New scans will populate this chart.";
    el.sources.innerHTML = "<span>URL scans: <b>0</b></span><span>QR scans: <b>0</b></span>";
  }

  function loadAll() {
    showLoading();
    Promise.all([
      fetch("/api/dashboard", { credentials: "same-origin" }),
      fetch("/api/history", { credentials: "same-origin" })
    ]).then(function (resps) {
      var dRes = resps[0], hRes = resps[1];
      if (dRes.status === 401 || hRes.status === 401) {
        window.location.href = "index.html";
        return null;
      }
      if (!dRes.ok || !hRes.ok) {
        throw new Error("Request failed (dashboard " + dRes.status + ", history " + hRes.status + ")");
      }
      return Promise.all([dRes.json(), hRes.json()]);
    }).then(function (data) {
      if (!data) return;
      var d = data[0], h = data[1];
      el.total.textContent = d.total;
      el.scam.textContent = d.scam;
      el.bullying.textContent = d.bullying;
      el.safe.textContent = d.safe;
      renderSources(d);
      if (d.total === 0) {
        renderEmpty();
      } else {
        el.chartMessage.style.display = "none";
        el.chart.style.display = "block";
        renderChart(d.last7 || []);
        var recent = (Array.isArray(h) ? h : []).slice(0, 3);
        el.activity.innerHTML = recent.length
          ? recent.map(activityRow).join("")
          : "<tr><td colspan=\"4\" class=\"muted\" style=\"text-align:center\">No scan activity yet.</td></tr>";
      }
      loadedOnce = true;
    }).catch(function (err) {
      showError(err && err.message ? err.message : "Please check your connection and try again.");
    });
  }

  document.addEventListener("DOMContentLoaded", loadAll);
  window.addEventListener("pageshow", function (e) { if (e.persisted) loadAll(); });
  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "visible" && loadedOnce) loadAll();
  });
})();

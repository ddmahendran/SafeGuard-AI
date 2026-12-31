// SafeGuard web - Model Performance & Evaluation page
// Fetches real evaluation results from GET /api/model-evaluation and renders
// metrics, confusion matrices, classification reports, dataset/split info and
// the evaluation methodology. Never fabricates metrics.

(function () {
  "use strict";

  var API = "/api/model-evaluation";

  var el = {
    loadingState: document.getElementById("loadingState"),
    errorState: document.getElementById("errorState"),
    evalContent: document.getElementById("evalContent"),
    errorReason: document.getElementById("errorReason"),
    errorDetail: document.getElementById("errorDetail"),
    errorList: document.getElementById("errorList"),
    retryBtn: document.getElementById("retryBtn"),
    statusPill: document.getElementById("statusPill"),
    scamAcc: document.getElementById("scamAcc"),
    cyberAcc: document.getElementById("cyberAcc"),
    testSamples: document.getElementById("testSamples"),
    evalDate: document.getElementById("evalDate"),
    scamName: document.getElementById("scamName"),
    scamSubtitle: document.getElementById("scamSubtitle"),
    scamStatus: document.getElementById("scamStatus"),
    scamUpdated: document.getElementById("scamUpdated"),
    scamNotice: document.getElementById("scamNotice"),
    scamMetrics: document.getElementById("scamMetrics"),
    scamMacro: document.getElementById("scamMacro"),
    scamWeighted: document.getElementById("scamWeighted"),
    scamConfusion: document.getElementById("scamConfusion"),
    scamReport: document.getElementById("scamReport"),
    scamDataset: document.getElementById("scamDataset"),
    cyberName: document.getElementById("cyberName"),
    cyberSubtitle: document.getElementById("cyberSubtitle"),
    cyberStatus: document.getElementById("cyberStatus"),
    cyberUpdated: document.getElementById("cyberUpdated"),
    cyberNotice: document.getElementById("cyberNotice"),
    cyberMetrics: document.getElementById("cyberMetrics"),
    cyberMacro: document.getElementById("cyberMacro"),
    cyberWeighted: document.getElementById("cyberWeighted"),
    cyberConfusion: document.getElementById("cyberConfusion"),
    cyberReport: document.getElementById("cyberReport"),
    cyberDataset: document.getElementById("cyberDataset"),
    metricsChart: document.getElementById("metricsChart"),
    metricsChartMessage: document.getElementById("metricsChartMessage"),
    methodologyText: document.getElementById("methodologyText"),
    methodologyGrid: document.getElementById("methodologyGrid"),
    datasetTableBody: document.getElementById("datasetTableBody")
  };

  var chart = null;

  function esc(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function isNumber(value) {
    return typeof value === "number" && isFinite(value);
  }

  function fmtPct(value, digits) {
    if (!isNumber(value)) return "—";
    var d = digits === undefined ? 1 : digits;
    return (value * 100).toFixed(d) + "%";
  }

  function fmtNum(value) {
    if (value === null || value === undefined || value === "") return "—";
    var n = Number(value);
    if (!isFinite(n)) return "—";
    return n.toLocaleString();
  }

  function fmtDateTime(value) {
    if (!value) return "—";
    var d = new Date(value);
    if (isNaN(d.getTime())) return String(value);
    return d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit"
    });
  }

  function fmtDateOnly(value) {
    if (!value) return "—";
    var d = new Date(value);
    if (isNaN(d.getTime())) return String(value);
    return d.toLocaleDateString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit"
    });
  }

  function emptyMsg(text) {
    return '<div class="mp-empty">' + esc(text) + '</div>';
  }

  function labelFor(key) {
    if (key === "scam") return "Scam Detection";
    if (key === "cyberbullying") return "Cyberbullying Detection";
    return key ? String(key) : "Model";
  }

  function formatDistribution(dist) {
    if (!dist || typeof dist !== "object") return "";
    return Object.keys(dist).map(function (key) {
      return key + ": " + fmtNum(dist[key]);
    }).join(" · ");
  }

  function accuracyOf(model) {
    if (!model || !model.metrics) return null;
    return isNumber(model.metrics.accuracy) ? model.metrics.accuracy : null;
  }

  function positiveValue(model, group, key) {
    if (!model || !model.metrics) return null;
    var g = model.metrics[group];
    if (typeof g === "number") return isNumber(g) ? g : null;
    if (!g || typeof g !== "object") return null;
    return isNumber(g[key]) ? g[key] : null;
  }

  function f1Value(model) {
    if (!model || !model.metrics) return null;
    var g = model.metrics.f1_score || model.metrics["f1-score"];
    if (!g || typeof g !== "object") return null;
    return isNumber(g["f1-score"]) ? g["f1-score"] : null;
  }

  function metricCard(label, value, foot, accent) {
    return '<div class="metric-card' + (accent ? " accent" : "") + '">' +
      '<div class="metric-label">' + esc(label) + '</div>' +
      '<div class="metric-value">' + esc(fmtPct(value)) + '</div>' +
      '<div class="metric-foot">' + esc(foot) + '</div>' +
      '</div>';
  }

  function fillSubcontainer(container, metrics) {
    if (!metrics || typeof metrics !== "object") {
      container.innerHTML = emptyMsg("Average metrics unavailable.");
      return;
    }
    var rows = [
      ["Precision", metrics.precision, "pct"],
      ["Recall", metrics.recall, "pct"],
      ["F1-score", metrics["f1-score"], "pct"],
      ["Support", metrics.support, "num"]
    ];
    container.innerHTML = rows.map(function (row) {
      var value = row[2] === "num" ? fmtNum(row[1]) : fmtPct(row[1]);
      return '<div class="mp-sub-row"><span>' + esc(row[0]) + '</span><span>' + esc(value) + '</span></div>';
    }).join("");
  }

  function renderConfusion(container, cm) {
    if (!cm || !Array.isArray(cm.matrix) || cm.matrix.length !== 2 ||
        !Array.isArray(cm.matrix[0]) || cm.matrix[0].length !== 2 ||
        !Array.isArray(cm.matrix[1]) || cm.matrix[1].length !== 2) {
      container.innerHTML = emptyMsg("Confusion matrix unavailable.");
      return;
    }

    var labels = (cm.labels && cm.labels.length === 2)
      ? cm.labels
      : ["legitimate (0)", "positive (1)"];

    var m = [
      [Number(cm.matrix[0][0]) || 0, Number(cm.matrix[0][1]) || 0],
      [Number(cm.matrix[1][0]) || 0, Number(cm.matrix[1][1]) || 0]
    ];

    var flat = [m[0][0], m[0][1], m[1][0], m[1][1]];
    var max = Math.max.apply(null, flat.concat([0]));

    function heatClass(value) {
      if (max <= 0) return "heatmap-0";
      var ratio = value / max;
      if (ratio >= 0.75) return "heatmap-4";
      if (ratio >= 0.5) return "heatmap-3";
      if (ratio >= 0.25) return "heatmap-2";
      return "heatmap-1";
    }

    function cell(value, rowTotal) {
      var pct = rowTotal > 0 ? (value / rowTotal) * 100 : 0;
      return '<td class="' + heatClass(value) + '">' +
        '<span class="cell-count">' + esc(fmtNum(value)) + '</span>' +
        '<span class="cell-pct">' + esc(pct.toFixed(1) + "% of row") + '</span>' +
        '</td>';
    }

    var row0 = m[0][0] + m[0][1];
    var row1 = m[1][0] + m[1][1];

    var html = '<div class="table-scroll"><table class="confusion-table">' +
      '<thead><tr><th>Actual \\ Predicted</th><th>' + esc(labels[0]) + '</th><th>' + esc(labels[1]) + '</th></tr></thead>' +
      '<tbody>' +
      '<tr><th>' + esc(labels[0]) + '</th>' + cell(m[0][0], row0) + cell(m[0][1], row0) + '</tr>' +
      '<tr><th>' + esc(labels[1]) + '</th>' + cell(m[1][0], row1) + cell(m[1][1], row1) + '</tr>' +
      '</tbody></table></div>';

    html += '<div class="cm-summary">' +
      '<span>TN <b>' + esc(fmtNum(cm.tn !== undefined ? cm.tn : m[0][0])) + '</b></span>' +
      '<span>FP <b>' + esc(fmtNum(cm.fp !== undefined ? cm.fp : m[0][1])) + '</b></span>' +
      '<span>FN <b>' + esc(fmtNum(cm.fn !== undefined ? cm.fn : m[1][0])) + '</b></span>' +
      '<span>TP <b>' + esc(fmtNum(cm.tp !== undefined ? cm.tp : m[1][1])) + '</b></span>' +
      '</div>';

    container.innerHTML = html;
  }

  function reportRow(name, metrics, rowClass) {
    return '<tr class="' + esc(rowClass) + '">' +
      '<td>' + esc(name) + '</td>' +
      '<td>' + esc(fmtPct(metrics.precision)) + '</td>' +
      '<td>' + esc(fmtPct(metrics.recall)) + '</td>' +
      '<td>' + esc(fmtPct(metrics["f1-score"])) + '</td>' +
      '<td>' + esc(fmtNum(metrics.support)) + '</td>' +
      '</tr>';
  }

  function renderReport(container, report) {
    if (!report || typeof report !== "object") {
      container.innerHTML = emptyMsg("Classification report unavailable.");
      return;
    }

    var rows = [];
    ["legitimate (0)", "positive (1)"].forEach(function (name) {
      var metrics = report[name];
      if (metrics && typeof metrics === "object") {
        rows.push(reportRow(name, metrics, ""));
      }
    });
    ["macro avg", "weighted avg"].forEach(function (name) {
      var metrics = report[name];
      if (metrics && typeof metrics === "object") {
        rows.push(reportRow(name, metrics, name.indexOf("macro") === 0 ? "macro-row" : "weighted-row"));
      }
    });

    var html = '<div class="table-scroll"><table class="report-table">' +
      '<thead><tr><th>Class / metric</th><th>Precision</th><th>Recall</th><th>F1-score</th><th>Support</th></tr></thead>' +
      '<tbody>' + rows.join("");

    if (isNumber(report.accuracy)) {
      html += '<tr class="accuracy-row"><td>Accuracy</td><td colspan="4">' + esc(fmtPct(report.accuracy)) + '</td></tr>';
    }

    html += '</tbody></table></div>';
    container.innerHTML = html;
  }

  function renderDataset(container, model) {
    if (!model) {
      container.innerHTML = emptyMsg("Dataset information unavailable.");
      return;
    }

    var ds = model.dataset || {};
    var ts = model.test_set || {};
    var split = (ts.split && typeof ts.split === "object") ? ts.split : {};

    var rows = [
      ["Dataset file", ds.file || "—"],
      ["Total records", fmtNum(ds.size)],
      ["Training records", fmtNum(model.train_size)],
      ["Test records", fmtNum(ts.size)],
      ["Test split", split.test_size !== undefined ? Math.round(Number(split.test_size) * 100) + "%" : "—"],
      ["Random state", split.random_state !== undefined ? String(split.random_state) : "—"],
      ["Stratified split", split.stratify === true ? "Yes" : (split.stratify === false ? "No" : "—")],
      ["Positive class", ds.positive_meaning || "—"],
      ["Negative class", ds.negative_meaning || "—"],
      ["Class distribution (full)", formatDistribution(ds.class_distribution) || "—"],
      ["Class distribution (test)", formatDistribution(ts.class_distribution) || "—"]
    ];

    container.innerHTML = rows.map(function (row) {
      return '<div class="row"><span>' + esc(row[0]) + '</span><span>' + esc(row[1]) + '</span></div>';
    }).join("");
  }

  function renderMethodology(data) {
    var method = (data && data.methodology && typeof data.methodology === "object")
      ? data.methodology
      : {};

    var description = (typeof method.description === "string" && method.description)
      ? method.description
      : "Methodology details were not provided by the evaluation service.";

    el.methodologyText.textContent = description;

    var rows = [];
    if (method.test_size !== undefined) {
      rows.push(["Test size", Math.round(Number(method.test_size) * 100) + "%"]);
    }
    if (method.random_state !== undefined) {
      rows.push(["Random state", String(method.random_state)]);
    }
    if (method.stratify !== undefined) {
      rows.push(["Stratified split", method.stratify ? "Yes" : "No"]);
    }
    if (method.retrained !== undefined) {
      rows.push(["Retrained", method.retrained ? "Yes" : "No"]);
    }
    if (method.models_fitted_on) {
      rows.push(["Models fitted on", String(method.models_fitted_on)]);
    }
    if (method.scored_on) {
      rows.push(["Scored on", String(method.scored_on)]);
    }

    var evalDate = data && (data.evaluation_date || data.generated_at);
    if (evalDate) rows.push(["Evaluation date", fmtDateTime(evalDate)]);
    if (data && data.generated_at && data.evaluation_date && data.generated_at !== data.evaluation_date) {
      rows.push(["Results generated", fmtDateTime(data.generated_at)]);
    }

    var libs = [];
    if (data && Array.isArray(data.models)) {
      data.models.forEach(function (model) {
        if (model && model.library_versions) {
          Object.keys(model.library_versions).forEach(function (key) {
            libs.push(key + ": " + model.library_versions[key]);
          });
        }
      });
    }
    if (libs.length) rows.push(["Library versions", libs.join(" · ")]);

    el.methodologyGrid.innerHTML = rows.length
      ? rows.map(function (row) {
          return '<div class="row"><span>' + esc(row[0]) + '</span><span>' + esc(row[1]) + '</span></div>';
        }).join("")
      : emptyMsg("Methodology details were not provided by the evaluation service.");
  }

  function renderDatasetTable(byKey) {
    var entries = ["scam", "cyberbullying"].map(function (key) {
      return { key: key, model: byKey[key] };
    });

    el.datasetTableBody.innerHTML = entries.map(function (entry) {
      var model = entry.model;
      if (!model) {
        return '<tr><td><strong>' + esc(labelFor(entry.key)) + '</strong></td>' +
          '<td colspan="5" class="mp-empty">Model metrics unavailable.</td></tr>';
      }
      var ds = model.dataset || {};
      var ts = model.test_set || {};
      var full = formatDistribution(ds.class_distribution) || "—";
      var test = formatDistribution(ts.class_distribution) || "—";
      return '<tr><td><strong>' + esc(model.model_name || labelFor(entry.key)) + '</strong></td>' +
        '<td>' + esc(ds.file || "—") + '</td>' +
        '<td>' + esc(fmtNum(ds.size)) + '</td>' +
        '<td>' + esc(fmtNum(model.train_size)) + '</td>' +
        '<td>' + esc(fmtNum(ts.size)) + '</td>' +
        '<td>' + esc(full + " / " + test) + '</td></tr>';
    }).join("");
  }

  function valueFor(model, group, key) {
    if (!model || !model.metrics) return null;
    if (group === null) {
      return isNumber(model.metrics.accuracy) ? model.metrics.accuracy : null;
    }
    var g = model.metrics[group];
    if (!g || typeof g !== "object") return null;
    return isNumber(g[key]) ? g[key] : null;
  }

  function renderMetricsChart(byKey) {
    var scam = byKey.scam;
    var cyber = byKey.cyberbullying;
    var labels = ["Accuracy", "Precision", "Recall", "F1-score"];

    var scamData = [
      valueFor(scam, null, "accuracy"),
      valueFor(scam, "precision", "precision"),
      valueFor(scam, "recall", "recall"),
      f1Value(scam)
    ];
    var cyberData = [
      valueFor(cyber, null, "accuracy"),
      valueFor(cyber, "precision", "precision"),
      valueFor(cyber, "recall", "recall"),
      f1Value(cyber)
    ];

    var allNull = scamData.concat(cyberData).every(function (value) {
      return value === null;
    });

    if (typeof Chart === "undefined" || allNull) {
      el.metricsChart.style.display = "none";
      el.metricsChartMessage.style.display = "block";
      el.metricsChartMessage.textContent = allNull
        ? "Metric data is unavailable to chart."
        : "Chart library unavailable to load the graph.";
      return;
    }

    if (chart) {
      chart.destroy();
      chart = null;
    }

    el.metricsChart.style.display = "block";
    el.metricsChartMessage.style.display = "none";

    chart = new Chart(el.metricsChart, {
      type: "bar",
      data: {
        labels: labels,
        datasets: [
          {
            label: "Scam Detection",
            data: scamData,
            backgroundColor: "rgba(37,99,235,.78)",
            borderColor: "#2563eb",
            borderWidth: 1,
            borderRadius: 4
          },
          {
            label: "Cyberbullying Detection",
            data: cyberData,
            backgroundColor: "rgba(217,74,85,.78)",
            borderColor: "#d94a55",
            borderWidth: 1,
            borderRadius: 4
          }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: "index", intersect: false },
        plugins: {
          legend: { position: "bottom", labels: { boxWidth: 10, font: { size: 10 } } },
          tooltip: {
            callbacks: {
              label: function (context) {
                return context.dataset.label + ": " + fmtPct(context.parsed.y);
              }
            }
          }
        },
        scales: {
          y: {
            beginAtZero: true,
            suggestedMax: 1,
            ticks: {
              callback: function (value) { return value * 100 + "%"; },
              font: { size: 10 }
            },
            grid: { color: "#eef1f6" }
          },
          x: { ticks: { font: { size: 10 } }, grid: { display: false } }
        }
      }
    });
  }

  function renderModel(key, nameEl, subtitleEl, statusEl, updatedEl, metricsEl, macroEl, weightedEl,
                       confusionEl, reportEl, datasetEl, noticeEl, model, reason) {
    if (nameEl) nameEl.textContent = labelFor(key);
    if (subtitleEl) subtitleEl.textContent = model ? "Held-out test performance" : "Evaluation data unavailable";

    if (statusEl) {
      statusEl.textContent = model ? "Available" : "Unavailable";
      statusEl.className = "result-chip " + (model ? "safe" : "danger");
    }

    if (updatedEl) {
      updatedEl.textContent = (model && model.evaluation_date) ? fmtDateTime(model.evaluation_date) : "—";
    }

    if (noticeEl) {
      if (reason) {
        noticeEl.style.display = "block";
        noticeEl.textContent = reason;
      } else {
        noticeEl.style.display = "none";
        noticeEl.textContent = "";
      }
    }

    if (!model) {
      metricsEl.innerHTML = emptyMsg("Model metrics unavailable.");
      macroEl.innerHTML = emptyMsg("Macro average unavailable.");
      weightedEl.innerHTML = emptyMsg("Weighted average unavailable.");
      confusionEl.innerHTML = emptyMsg("Confusion matrix unavailable.");
      reportEl.innerHTML = emptyMsg("Classification report unavailable.");
      datasetEl.innerHTML = emptyMsg("Dataset information unavailable.");
      return;
    }

    var metrics = model.metrics || {};

    metricsEl.innerHTML =
      metricCard("Accuracy", metrics.accuracy, "Overall accuracy on the held-out test split", true) +
      metricCard("Precision", positiveValue(model, "precision", "precision"), "Positive-class precision (label 1)") +
      metricCard("Recall", positiveValue(model, "recall", "recall"), "Positive-class recall (label 1)") +
      metricCard("F1-score", f1Value(model), "Positive-class F1-score (label 1)");

    fillSubcontainer(macroEl, metrics.macro);
    fillSubcontainer(weightedEl, metrics.weighted);

    renderConfusion(confusionEl, model.confusion_matrix);
    renderReport(reportEl, model.classification_report);
    renderDataset(datasetEl, model);
  }

  function showLoading() {
    el.loadingState.style.display = "block";
    el.errorState.style.display = "none";
    el.evalContent.style.display = "none";
    el.statusPill.innerHTML = "<i></i> Loading metrics";
  }

  function showUnavailable(data) {
    el.loadingState.style.display = "none";
    el.evalContent.style.display = "none";
    el.errorState.style.display = "block";

    var reason = (data && data.reason) ? data.reason : "Evaluation data/models are unavailable.";
    el.errorReason.textContent = reason;
    el.errorDetail.textContent = "The evaluation service returned an explicit unavailable state. " +
      "Metrics are never fabricated or hardcoded, so no values are shown.";

    el.errorList.innerHTML = "";
    var errors = (data && Array.isArray(data.errors)) ? data.errors : [];
    if (errors.length) {
      errors.forEach(function (entry) {
        var li = document.createElement("li");
        li.textContent = (entry.model_name || entry.model || "Model") + ": " + (entry.reason || "unavailable");
        el.errorList.appendChild(li);
      });
    } else {
      var emptyLi = document.createElement("li");
      emptyLi.textContent = "No usable evaluation data was returned for either model.";
      el.errorList.appendChild(emptyLi);
    }

    el.statusPill.innerHTML = "<i></i> Unavailable";
  }

  function showError(message) {
    el.loadingState.style.display = "none";
    el.evalContent.style.display = "none";
    el.errorState.style.display = "block";
    el.errorReason.textContent = "Unable to load evaluation results.";
    el.errorDetail.textContent = message || "Please check your connection and try again.";
    el.errorList.innerHTML = "";
    el.statusPill.innerHTML = "<i></i> Error";
  }

  function render(data) {
    var models = Array.isArray(data.models) ? data.models : [];
    var errors = Array.isArray(data.errors) ? data.errors : [];

    var byKey = {};
    models.forEach(function (model) {
      if (model && model.model) byKey[model.model] = model;
    });

    var errorByKey = {};
    errors.forEach(function (entry) {
      if (entry && entry.model) errorByKey[entry.model] = entry.reason || "Model unavailable.";
    });

    var scam = byKey.scam || null;
    var cyber = byKey.cyberbullying || null;

    el.scamAcc.textContent = scam ? fmtPct(accuracyOf(scam)) : "—";
    el.cyberAcc.textContent = cyber ? fmtPct(accuracyOf(cyber)) : "—";

    var testTotal = 0;
    if (scam && scam.test_set && isNumber(scam.test_set.size)) testTotal += scam.test_set.size;
    if (cyber && cyber.test_set && isNumber(cyber.test_set.size)) testTotal += cyber.test_set.size;
    el.testSamples.textContent = (scam || cyber) ? fmtNum(testTotal) : "—";

    var evalDate = data.evaluation_date ||
      (scam && scam.evaluation_date) ||
      (cyber && cyber.evaluation_date) ||
      data.generated_at ||
      null;
    el.evalDate.textContent = evalDate ? fmtDateOnly(evalDate) : "—";

    renderModel(
      "scam", el.scamName, el.scamSubtitle, el.scamStatus, el.scamUpdated, el.scamMetrics,
      el.scamMacro, el.scamWeighted, el.scamConfusion, el.scamReport, el.scamDataset,
      el.scamNotice, scam, errorByKey.scam
    );

    renderModel(
      "cyberbullying", el.cyberName, el.cyberSubtitle, el.cyberStatus, el.cyberUpdated, el.cyberMetrics,
      el.cyberMacro, el.cyberWeighted, el.cyberConfusion, el.cyberReport, el.cyberDataset,
      el.cyberNotice, cyber, errorByKey.cyberbullying
    );

    renderMethodology(data);
    renderDatasetTable(byKey);
    renderMetricsChart(byKey);

    el.statusPill.innerHTML = "<i></i> " + (models.length ? "Evaluation available" : "No metrics");
    el.loadingState.style.display = "none";
    el.errorState.style.display = "none";
    el.evalContent.style.display = "block";
  }

  async function ensureAuth() {
    try {
      var response = await fetch("/api/profile", {
        method: "GET",
        credentials: "same-origin",
        headers: { "Accept": "application/json" }
      });
      if (response.status === 401) {
        window.location.href = "index.html";
        return false;
      }
      return true;
    } catch (error) {
      // If the profile check cannot complete, the protected evaluation endpoint
      // remains authoritative and will redirect or surface an error.
      return true;
    }
  }

  async function loadEvaluation() {
    showLoading();

    if (!(await ensureAuth())) return;

    try {
      var response = await fetch(API, {
        method: "GET",
        credentials: "same-origin",
        headers: { "Accept": "application/json" }
      });

      if (response.status === 401) {
        window.location.href = "index.html";
        return;
      }

      if (!response.ok) {
        throw new Error("Evaluation request failed (HTTP " + response.status + ").");
      }

      var data = await response.json();

      if (!data || typeof data !== "object") {
        throw new Error("The evaluation service returned an unexpected response.");
      }

      if (data.available === false || !Array.isArray(data.models) || data.models.length === 0) {
        showUnavailable(data);
        return;
      }

      render(data);
    } catch (error) {
      showError(error && error.message ? error.message : "Please check your connection and try again.");
    }
  }

  if (el.retryBtn) {
    el.retryBtn.addEventListener("click", loadEvaluation);
  }

  window.addEventListener("pageshow", function (event) {
    if (event.persisted) loadEvaluation();
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", loadEvaluation);
  } else {
    loadEvaluation();
  }
})();
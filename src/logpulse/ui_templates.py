"""Static dashboard assets served directly by the local HTTP server."""

from html import escape

TITLE = "LogPulse"


def _page(title: str) -> str:
    """Build the dashboard shell with an escaped application title."""
    safe_title = escape(title)
    return """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>__TITLE__</title>
  <link rel="stylesheet" href="/dashboard.css">
  <script src="/dashboard.js" defer></script>
</head>
<body>
  <header class="topbar">
    <a class="brand" href="#overview" aria-label="__TITLE__ overview">
      <span class="mark" aria-hidden="true">∿</span> __TITLE__
    </a>
    <span class="local"><span aria-hidden="true"></span> Local database</span>
  </header>
  <div class="layout">
    <nav aria-label="Dashboard views">
      <a href="#overview" aria-current="page">Overview</a>
      <a href="#explorer">Log explorer</a>
      <a href="#monitor">Anomalies &amp; alerts</a>
      <a href="#redactor">PII redactor</a>
    </nav>
    <main>
      <section id="overview" aria-labelledby="overview-title">
        <div class="heading"><div><h1 id="overview-title">Overview</h1>
          <p>Metrics across all retained logs.</p></div>
          <button id="refresh-overview" type="button">Refresh</button>
        </div>
        <p id="overview-error" role="status" class="feedback"></p>
        <dl class="metrics">
          <div><dt>Total logs</dt><dd id="total-logs">—</dd></div>
          <div><dt>Error rate</dt><dd id="error-rate">—</dd></div>
          <div><dt>p95 latency</dt><dd id="p95-latency">—</dd></div>
          <div><dt>Active anomalies</dt><dd id="active-anomalies">—</dd></div>
        </dl>
        <div class="panel">
          <div class="heading"><h2>Recent logs</h2><a href="#explorer">Open explorer →</a></div>
          <div id="recent-logs"></div>
        </div>
      </section>
      <section id="explorer" hidden aria-labelledby="explorer-title">
        <div class="heading"><div><h1 id="explorer-title">Log explorer</h1>
          <p>Filter retained events by message, service, status, and UTC time.</p></div></div>
        <form id="filter-form" class="panel filters">
          <label class="search">Search<input type="search" name="q" maxlength="512"
            placeholder="Search messages or services"></label>
          <label>Service<input name="source" list="services" placeholder="All services">
            <datalist id="services"></datalist></label>
          <label>Status code<input name="status" type="number" min="100" max="599"
            placeholder="Any"></label>
          <label>From (UTC)<input name="since" type="datetime-local" step="1"></label>
          <label>Until (UTC)<input name="until" type="datetime-local" step="1"></label>
          <label>Bucket<select name="bucket">
            <option value="">None</option><option value="1s">1 second</option>
            <option value="1m">1 minute</option><option value="5m">5 minutes</option>
            <option value="1h">1 hour</option><option value="1d">1 day</option>
          </select></label>
          <div class="actions"><button type="submit">Apply filters</button>
            <button type="reset" class="secondary">Reset</button></div>
        </form>
        <div id="buckets" class="panel" hidden><h2>Events per time bucket</h2>
          <div id="bucket-chart"></div></div>
        <div class="panel">
          <div class="heading"><h2>Matching logs</h2><p id="log-count" role="status"></p></div>
          <div id="log-table"></div>
          <div class="actions pager">
            <button type="button" class="secondary" id="prev" disabled>Previous</button>
            <button type="button" class="secondary" id="next" disabled>Next</button>
          </div>
        </div>
        <form id="query-form" class="panel">
          <h2>Query console</h2>
          <label for="statement">Read-only query</label>
          <textarea id="statement" rows="3" spellcheck="false">SELECT source, COUNT(*) AS events FROM logs GROUP BY source ORDER BY events DESC</textarea>
          <div class="actions"><button type="submit">Run query</button></div>
          <p id="query-status" class="feedback" role="status"></p>
          <div id="query-results"></div>
        </form>
      </section>
      <section id="monitor" hidden aria-labelledby="monitor-title">
        <div class="heading"><div><h1 id="monitor-title">Anomalies &amp; alerts</h1>
          <p>Detector signals, matching alert rules, and recorded deliveries.</p></div>
          <button id="refresh-monitor" type="button">Refresh</button></div>
        <p id="monitor-error" class="feedback" role="status"></p>
        <div class="panel"><h2>Detector signals</h2>
          <p>Latency spikes use a sliding-window z-score.</p><div id="anomaly-table"></div></div>
        <div class="panel"><h2>Triggered rules</h2><div id="alert-table"></div></div>
        <div class="panel"><h2>Delivery history</h2><div id="delivery-table"></div></div>
      </section>
      <section id="redactor" hidden aria-labelledby="redactor-title">
        <div class="heading"><div><h1 id="redactor-title">PII redactor</h1>
          <p>Preview the configured redaction rules. Input stays in this session.</p></div></div>
        <div class="redactor-grid">
          <div class="panel"><h2><label for="raw">Sample log lines</label></h2>
            <textarea id="raw" rows="10" maxlength="12000" spellcheck="false"
              autocomplete="off">user@example.com signed in from 192.0.2.10
Authorization: Bearer DUMMY_TOKEN</textarea></div>
          <div class="panel"><h2><label for="redacted">Redacted output</label></h2>
            <textarea id="redacted" rows="10" readonly spellcheck="false"></textarea></div>
        </div>
        <div class="actions"><button type="button" class="secondary" id="copy">Copy output</button>
          <p id="preview-status" class="feedback" role="status"></p></div>
      </section>
    </main>
  </div>
</body>
</html>
""".replace("__TITLE__", safe_title)


PAGE = _page(TITLE)

STYLES = """
:root{color-scheme:dark;--page:#101319;--nav:#131821;--panel:#191f2a;--border:#2c3646;
  --text:#f0f3fb;--muted:#aebbd0;--accent:#a9baff;--mint:#87e6bd;--warning:#ffb3a4;
  font:15px/1.55 system-ui,-apple-system,BlinkMacSystemFont,sans-serif}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--text)}
[hidden]{display:none!important}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
button,input,textarea,select{font:inherit}
button:focus-visible,a:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible{
  outline:2px solid var(--accent);outline-offset:3px}
.topbar{display:flex;justify-content:space-between;align-items:center;min-height:64px;
  padding:0 2rem;background:var(--nav);border-bottom:1px solid var(--border)}
.brand{display:flex;gap:.65rem;align-items:center;font-size:1.2rem;font-weight:750;color:var(--text)}
.mark{display:grid;place-items:center;width:30px;height:30px;border-radius:8px;background:#2a3964;
  color:#c5d0ff;font-size:1.5rem;line-height:1}
.local{font-size:.85rem;color:var(--muted);display:flex;align-items:center;gap:.55rem}
.local span{width:8px;height:8px;border-radius:50%;background:var(--mint)}
.layout{display:grid;grid-template-columns:215px minmax(0,1fr);min-height:calc(100vh - 64px)}
nav{background:var(--nav);border-right:1px solid var(--border);padding:1.5rem .9rem}
nav a{display:block;border-radius:8px;padding:.65rem .75rem;color:var(--muted);margin:.2rem 0}
nav a[aria-current]{background:#273456;color:#d4dfff;font-weight:650}
main{width:100%;max-width:1440px;margin-inline:auto;padding:2rem;min-width:0}
h1,h2,p,dl{margin:0}
h1{font-size:clamp(1.8rem,4vw,2.55rem);line-height:1.15;letter-spacing:-.035em}
h2{font-size:1.05rem;line-height:1.35}
p{color:var(--muted)}
.heading{display:flex;align-items:center;justify-content:space-between;gap:1rem;margin-bottom:1rem}
.heading h1+p,.panel h2+p{margin-top:.4rem}
.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:1rem;margin:1.5rem 0}
.metrics>div,.panel{background:var(--panel);border:1px solid var(--border);border-radius:12px}
.metrics>div{padding:1.15rem;min-width:0}
dt{color:var(--muted);font-size:.85rem}
dd{margin:.3rem 0 0;font-size:clamp(1.3rem,3vw,2rem);font-weight:700;
  color:var(--mint);font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.panel{padding:1rem 1.15rem;margin-bottom:1rem;min-width:0}
.panel>h2,.panel>label{margin-bottom:.65rem}
.filters{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.95rem}
label{display:block;color:var(--muted);font-size:.87rem}
h2 label{color:var(--text);font:inherit}
.filters .actions{grid-column:1/-1;margin-top:0}
input,select,textarea{display:block;width:100%;color:var(--text);background:#111722;
  border:1px solid #3b485d;border-radius:7px;padding:.6rem .7rem}
label input,label select{margin-top:.25rem}
textarea{resize:vertical;font: .87rem/1.65 ui-monospace,SFMono-Regular,Consolas,monospace}
button{border:1px solid transparent;border-radius:7px;padding:.53rem .8rem;background:#b3c1ff;
  color:#151e39;font-weight:650;cursor:pointer;white-space:nowrap}
button:hover{filter:brightness(1.13)}
button.secondary{border-color:#47546b;background:#222c3d;color:var(--text)}
button:disabled{opacity:.45;cursor:default;filter:none}
.actions{display:flex;align-items:center;gap:.65rem;margin-top:.8rem;flex-wrap:wrap}
.pager{justify-content:flex-end}
.table-wrap{overflow:auto;margin-top:.65rem}
table{width:100%;border-collapse:collapse;text-align:left;font-variant-numeric:tabular-nums}
th,td{border-bottom:1px solid var(--border);padding:.6rem .65rem;vertical-align:top}
th{color:var(--muted);font-size:.8rem;font-weight:650;white-space:nowrap}
td{font-size:.87rem;overflow-wrap:anywhere;min-width:85px}
td:first-child{min-width:110px}
td.bad{color:var(--warning);font-weight:700}
td.good{color:var(--mint)}
td.log-message{min-width:240px;white-space:pre-wrap}
tr:last-child td{border-bottom:0}
.empty,.feedback{font-size:.88rem}
.feedback:empty{display:none}
.feedback.error{color:var(--warning)}
.redactor-grid{display:grid;grid-template-columns:1fr 1fr;gap:1rem}
.redactor-grid .panel{margin-bottom:0}
#bucket-chart{display:grid;gap:.45rem}
.bucket-row{display:grid;grid-template-columns:minmax(155px,auto) minmax(50px,1fr) 3rem;
  gap:.75rem;align-items:center;color:var(--muted);font-variant-numeric:tabular-nums;font-size:.8rem}
progress{width:100%;height:.65rem;accent-color:var(--accent)}
@media(max-width:1000px){.layout{grid-template-columns:175px minmax(0,1fr)}
  main{padding:1.3rem}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:690px){.layout{display:block}.topbar{padding:0 1rem}
  nav{display:flex;gap:.3rem;overflow:auto;padding:.45rem .7rem;border-right:0;
    border-bottom:1px solid var(--border);white-space:nowrap}nav a{font-size:.85rem}
  main{padding:1rem}.filters{grid-template-columns:repeat(2,minmax(0,1fr))}
  .search{grid-column:1/-1}.redactor-grid{grid-template-columns:1fr}.bucket-row{gap:.35rem}}
"""

SCRIPT = """
"use strict";

const byId = (id) => document.getElementById(id);
const views = new Set(["overview", "explorer", "monitor", "redactor"]);
const number = new Intl.NumberFormat(undefined, {maximumFractionDigits: 2});
const percent = new Intl.NumberFormat(undefined, {style: "percent", maximumFractionDigits: 2});
const logColumns = [
  ["timestamp", "Time (UTC)"], ["source", "Service"], ["level", "Level"],
  ["status", "Status"], ["duration_ms", "Latency (ms)"], ["message", "Message"],
];
const anomalyColumns = [
  ["timestamp", "Time (UTC)"], ["kind", "Signal"], ["source", "Service"],
  ["observed", "Observed"], ["baseline", "Baseline"], ["score", "Score"],
];
const labels = {
  latency_zscore: "Latency z-score", rate_spike: "Rate spike", error_burst: "Error burst",
  matched: "Matched", delivered: "Delivered",
};
let filterParams = new URLSearchParams();
let logOffset = 0;
let logRequest = 0;
let previewRequest = 0;
let previewTimer;
const pageSize = 50;

async function api(path, payload) {
  const options = payload === undefined ? {} : {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload),
  };
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Request failed");
  return data;
}

function feedback(id, message, error = false) {
  const output = byId(id);
  output.textContent = message;
  output.classList.toggle("error", error);
}

function cellText(key, value) {
  if (value === null || value === undefined || value === "") return "—";
  if (key === "timestamp" || key === "delivered_at") return value.replace("T", " ").replace("Z", "");
  if (typeof value === "number") return number.format(value);
  if (typeof value === "object") return JSON.stringify(value);
  return key === "kind" || key === "status" ? labels[value] || value : String(value);
}

function table(id, columns, rows, emptyMessage = "No records to display.") {
  const target = byId(id);
  target.replaceChildren();
  if (!rows.length) {
    const empty = document.createElement("p");
    empty.className = "empty";
    empty.textContent = emptyMessage;
    target.append(empty);
    return;
  }
  const wrap = document.createElement("div");
  wrap.className = "table-wrap";
  const element = document.createElement("table");
  const header = element.createTHead().insertRow();
  for (const [, label] of columns) {
    const th = document.createElement("th");
    th.scope = "col";
    th.textContent = label;
    header.append(th);
  }
  const body = element.createTBody();
  for (const row of rows) {
    const tr = body.insertRow();
    for (const [key] of columns) {
      const cell = tr.insertCell();
      const value = row[key];
      cell.textContent = cellText(key, value);
      if (key === "message") cell.classList.add("log-message");
      if (key === "status" && typeof value === "number" && value >= 400) cell.classList.add("bad");
      if (key === "status" && value === "delivered") cell.classList.add("good");
    }
  }
  wrap.append(element);
  target.append(wrap);
}

async function overview() {
  feedback("overview-error", "Loading…");
  try {
    const [stats, recent] = await Promise.all([api("/api/stats"), api("/api/logs?limit=8")]);
    byId("total-logs").textContent = number.format(stats.total_logs);
    byId("error-rate").textContent = percent.format(stats.error_rate);
    byId("p95-latency").textContent = stats.p95_latency_ms === null ?
      "—" : number.format(stats.p95_latency_ms) + " ms";
    byId("active-anomalies").textContent = number.format(stats.active_anomalies);
    byId("services").replaceChildren(...stats.sources.map((source) => {
      const option = document.createElement("option");
      option.value = source;
      return option;
    }));
    table("recent-logs", logColumns, recent.logs, "No logs ingested yet.");
    feedback("overview-error", "");
  } catch (error) {
    feedback("overview-error", error.message, true);
  }
}

function bucketChart(buckets) {
  byId("buckets").hidden = buckets.length === 0;
  const chart = byId("bucket-chart");
  chart.replaceChildren();
  const max = Math.max(1, ...buckets.map((item) => item.count));
  for (const item of buckets) {
    const row = document.createElement("div");
    row.className = "bucket-row";
    const time = document.createElement("span");
    time.textContent = cellText("timestamp", item.timestamp);
    const bar = document.createElement("progress");
    bar.setAttribute("aria-label", "Events at " + time.textContent + " UTC");
    bar.max = max;
    bar.value = item.count;
    const count = document.createElement("span");
    count.textContent = number.format(item.count);
    row.append(time, bar, count);
    chart.append(row);
  }
}

function readFilters() {
  const params = new URLSearchParams();
  for (const [key, value] of new FormData(byId("filter-form"))) {
    if (value) params.set(key, key === "since" || key === "until" ? value + "Z" : value);
  }
  return params;
}

async function logs() {
  const request = ++logRequest;
  const params = new URLSearchParams(filterParams);
  params.set("limit", pageSize);
  params.set("offset", logOffset);
  feedback("log-count", "Loading…");
  byId("prev").disabled = true;
  byId("next").disabled = true;
  try {
    const result = await api("/api/logs?" + params);
    if (request !== logRequest) return;
    table("log-table", logColumns, result.logs, "No logs match these filters.");
    bucketChart(result.buckets);
    byId("prev").disabled = result.offset === 0;
    byId("next").disabled = result.offset + result.limit >= result.total;
    const start = result.logs.length ? result.offset + 1 : 0;
    const end = result.logs.length ? result.offset + result.logs.length : 0;
    feedback("log-count", start + "–" + end + " of " + number.format(result.total));
  } catch (error) {
    if (request !== logRequest) return;
    byId("log-table").replaceChildren();
    bucketChart([]);
    feedback("log-count", error.message, true);
  }
}

async function monitor() {
  feedback("monitor-error", "Loading…");
  try {
    const [signals, alerts] = await Promise.all([api("/api/anomalies"), api("/api/alerts")]);
    table("anomaly-table", anomalyColumns, signals.anomalies, "No detector signals.");
    table("alert-table", [
      ["rule", "Rule"], ["status", "State"], ["kind", "Signal"],
      ["source", "Service"], ["timestamp", "Time (UTC)"],
    ], alerts.alerts, "No matching alert rules.");
    table("delivery-table", [
      ["rule", "Rule"], ["source", "Service"], ["delivered_at", "Delivered (UTC)"],
    ], alerts.deliveries, "No deliveries recorded.");
    feedback("monitor-error", "");
  } catch (error) {
    feedback("monitor-error", error.message, true);
  }
}

async function preview(request) {
  try {
    const output = await api("/api/redact-preview", {text: byId("raw").value});
    if (request !== previewRequest) return;
    byId("redacted").value = output.redacted;
    feedback("preview-status", "");
  } catch (error) {
    if (request !== previewRequest) return;
    byId("redacted").value = "";
    feedback("preview-status", error.message, true);
  }
}

function queuePreview() {
  clearTimeout(previewTimer);
  const request = ++previewRequest;
  previewTimer = setTimeout(() => preview(request), 160);
}

function navigate() {
  const hash = location.hash.slice(1);
  const view = views.has(hash) ? hash : "overview";
  for (const name of views) {
    byId(name).hidden = name !== view;
    const link = document.querySelector('nav a[href="#' + name + '"]');
    if (name === view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  if (view === "overview") overview();
  if (view === "explorer") logs();
  if (view === "monitor") monitor();
  if (view === "redactor") queuePreview();
}

byId("refresh-overview").addEventListener("click", overview);
byId("refresh-monitor").addEventListener("click", monitor);
byId("filter-form").addEventListener("submit", (event) => {
  event.preventDefault();
  filterParams = readFilters();
  logOffset = 0;
  logs();
});
byId("filter-form").addEventListener("reset", () => {
  filterParams = new URLSearchParams();
  logOffset = 0;
  logs();
});
byId("prev").addEventListener("click", () => { logOffset = Math.max(0, logOffset - pageSize); logs(); });
byId("next").addEventListener("click", () => { logOffset += pageSize; logs(); });
byId("query-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.submitter;
  button.disabled = true;
  feedback("query-status", "Running…");
  try {
    const result = await api("/api/query", {statement: byId("statement").value});
    table("query-results", result.columns.map((name) => [name, name]), result.rows);
    feedback("query-status", result.rows.length + " rows" + (result.truncated ? " (display capped)" : ""));
  } catch (error) {
    byId("query-results").replaceChildren();
    feedback("query-status", error.message, true);
  } finally {
    button.disabled = false;
  }
});
byId("raw").addEventListener("input", queuePreview);
byId("copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(byId("redacted").value);
    feedback("preview-status", "Copied.");
  } catch {
    byId("redacted").select();
    feedback("preview-status", "Output selected for copying.");
  }
});
window.addEventListener("hashchange", navigate);
navigate();
"""

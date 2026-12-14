"use strict";

// SIEM Simulator dashboard.
// Log content is attacker-controlled, so it only ever reaches the page through textContent or
// text nodes, never as HTML. The server also sends a strict Content-Security-Policy.
(() => {
  const PAGE_SIZE = 50;
  const REFRESH_MS = 5000;
  const RANGES = ["15m", "1h", "24h", "7d", "all"];
  const SYSLOG_LEVEL = { emerg: "critical", alert: "critical", crit: "critical", err: "serious", warning: "warning" };
  const ALERT_LEVEL = { Critical: "critical", High: "serious", Medium: "warning", Low: "neutral" };

  const urlParams = new URLSearchParams(window.location.search);
  const state = {
    range: RANGES.includes(urlParams.get("range")) ? urlParams.get("range") : "24h",
    query: urlParams.get("q") || "",
    offset: 0,
    stats: null,
    refreshing: false,
  };

  const $ = (id) => document.getElementById(id);
  const numberFormat = new Intl.NumberFormat();
  const compactFormat = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });
  const clockFormat = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const shortFormat = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  const dayFormat = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" });
  const hourFormat = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });
  const fullFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });

  // ---- Helpers ------------------------------------------------------------------------------
  function el(tag, props = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props)) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = String(value);
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    node.append(...children.flat(Infinity).filter((child) => child !== null && child !== undefined && child !== false));
    return node;
  }

  function svgEl(tag, attrs = {}, text) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, String(value));
    if (text !== undefined) node.textContent = text;
    return node;
  }

  const count = (n) => (n >= 10000 ? compactFormat.format(n) : numberFormat.format(n));

  function when(iso) {
    const date = new Date(iso);
    return date.toDateString() === new Date().toDateString() ? clockFormat.format(date) : shortFormat.format(date);
  }

  function ago(iso) {
    const seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (seconds < 60) return "just now";
    if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`;
    return shortFormat.format(new Date(iso));
  }

  // A status color is never shown alone: the dot always comes with a word.
  function statusLabel(level, text) {
    return el("span", { class: `status-label status-${level}` }, el("span", { class: "status-dot", "aria-hidden": "true" }), text);
  }

  function threatBadge(log) {
    const title = log.threat_ip ? `${log.threat_ip} is flagged by ${log.threat_source}` : "On a threat-intel list";
    return el("span", { class: "threat-badge", title }, `threat ${log.threat_score ?? ""}`.trim());
  }

  const quoteValue = (value) => `"${String(value).replace(/["\\]/g, "\\$&")}"`;

  const storage = {
    get: (key) => { try { return window.localStorage.getItem(key); } catch { return null; } },
    set: (key, value) => { try { window.localStorage.setItem(key, value); } catch { /* private mode */ } },
  };

  async function api(path, query = {}) {
    const url = new URL(path, window.location.origin);
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== null && value !== "") url.searchParams.set(key, value);
    }
    const response = await fetch(url, { headers: { Accept: "application/json" } });
    let body = null;
    try { body = await response.json(); } catch { /* not JSON */ }
    if (!response.ok) {
      const detail = body && typeof body.detail === "string" ? body.detail : `Request failed (HTTP ${response.status})`;
      throw Object.assign(new Error(detail), { status: response.status });
    }
    return body;
  }

  async function withLoading(promise) {
    document.body.classList.add("is-loading"); // keep the previous render, just dimmed
    try { await promise; } finally { document.body.classList.remove("is-loading"); }
  }

  // ---- Tooltip: values lead, labels follow ----------------------------------------------------
  const tooltip = $("tooltip");

  function showTooltip(title, rows, x, y) {
    tooltip.replaceChildren(
      el("div", { class: "tip-title", text: title }),
      ...rows.map((row) => el("div", { class: "tip-row" },
        el("span", { class: `tip-key ${row.key}`, "aria-hidden": "true" }),
        el("strong", { text: row.value }),
        el("span", { class: "tip-label", text: row.label }))),
    );
    tooltip.hidden = false;
    const box = tooltip.getBoundingClientRect();
    const left = x + 14 + box.width > window.innerWidth - 8 ? x - box.width - 14 : x + 14;
    const top = y + 14 + box.height > window.innerHeight - 8 ? y - box.height - 14 : y + 14;
    tooltip.style.left = `${Math.max(8, left)}px`;
    tooltip.style.top = `${Math.max(8, top)}px`;
  }

  const hideTooltip = () => { tooltip.hidden = true; };

  // ---- Status and tiles ---------------------------------------------------------------------
  function renderStatus(pipeline, error) {
    const box = $("listener-status");
    if (error) {
      box.replaceChildren(statusLabel("critical", "Can't reach the SIEM server"));
    } else if (pipeline && pipeline.running) {
      const problems = pipeline.dropped || pipeline.failed ? ` (${pipeline.dropped} dropped, ${pipeline.failed} failed)` : "";
      box.replaceChildren(statusLabel("good", `Listening on UDP ${pipeline.port}${problems}`));
    } else {
      box.replaceChildren(statusLabel("warning", "Syslog listener is off"));
    }
  }

  function renderTiles(stats) {
    const pipeline = stats.pipeline || {};
    $("tile-logs").textContent = count(stats.total_logs);
    $("tile-logs-note").textContent = pipeline.running ? `${numberFormat.format(pipeline.received)} packets since the server started` : "";
    $("tile-alerts").textContent = count(stats.total_alerts);
    const bySeverity = stats.alerts_by_severity;
    const parts = ["Critical", "High", "Medium", "Low"].filter((s) => bySeverity[s]).map((s) => `${bySeverity[s]} ${s.toLowerCase()}`);
    $("tile-alerts-note").textContent = parts.join(" · ") || "Nothing detected";
    $("tile-malicious").textContent = count(stats.malicious_logs);
    $("tile-malicious-note").textContent = stats.total_logs
      ? `${((100 * stats.malicious_logs) / stats.total_logs).toFixed(1)}% of logs` : "";
    $("tile-sources").textContent = count(stats.unique_sources);
    const suspicious = stats.suspicious_sources;
    const flagged = suspicious.filter((source) => source.malicious).length;
    $("tile-sources-note").textContent = suspicious.length
      ? `${suspicious.length} look suspicious${flagged ? `, ${flagged} on a threat list` : ""}` : "";
  }

  // ---- Timeline: stacked columns (malicious at the base, other logs above) --------------------
  function niceTicks(max) {
    const rough = Math.max(1, max) / 4;
    const power = 10 ** Math.floor(Math.log10(rough));
    const step = Math.max(1, [1, 2, 5, 10].map((m) => m * power).find((s) => s >= rough));
    const ticks = [0];
    while (ticks[ticks.length - 1] < max) ticks.push(ticks[ticks.length - 1] + step);
    return ticks.length > 1 ? ticks : [0, step];
  }

  function bucketName(seconds) {
    if (seconds % 86400 === 0) return seconds === 86400 ? "day" : `${seconds / 86400} days`;
    if (seconds % 3600 === 0) return seconds === 3600 ? "hour" : `${seconds / 3600} hours`;
    return seconds === 60 ? "minute" : `${seconds / 60} minutes`;
  }

  // Rounded at the data end (top), square on the baseline.
  function columnPath(x, top, width, height, radius) {
    const r = Math.min(radius, width / 2, height);
    const bottom = top + height;
    return `M${x},${bottom}V${top + r}A${r},${r} 0 0 1 ${x + r},${top}H${x + width - r}`
      + `A${r},${r} 0 0 1 ${x + width},${top + r}V${bottom}Z`;
  }

  function renderTimeline(stats) {
    const container = $("timeline");
    const buckets = stats.timeline;
    $("timeline-sub").textContent = `Logs per ${bucketName(stats.bucket_seconds)}. Malicious means an IP in the log is on a threat-intel list.`;
    renderTimelineTable(stats);
    if (!stats.total_logs) {
      container.replaceChildren(el("p", { class: "empty-state",
        text: "No logs in this time range yet. Send some with: python log_generator.py" }));
      return;
    }

    const width = Math.max(320, Math.floor(container.clientWidth));
    const height = 230;
    const margin = { top: 10, right: 6, bottom: 26, left: 44 };
    const plotWidth = width - margin.left - margin.right;
    const plotHeight = height - margin.top - margin.bottom;
    const baseY = margin.top + plotHeight;
    const ticks = niceTicks(Math.max(...buckets.map((b) => b.logs)));
    const yMax = ticks[ticks.length - 1];
    const y = (value) => baseY - (value / yMax) * plotHeight;
    const band = plotWidth / buckets.length;
    const barWidth = Math.max(2, Math.min(24, band * 0.64));
    const multiDay = buckets.length * stats.bucket_seconds > 86400;
    const axisTime = (iso) => {
      const date = new Date(iso);
      if (stats.bucket_seconds >= 86400) return dayFormat.format(date);
      return multiDay ? shortFormat.format(date) : hourFormat.format(date);
    };

    const peak = buckets.reduce((best, b) => (b.logs > best.logs ? b : best), buckets[0]);
    const chart = svgEl("svg", {
      viewBox: `0 0 ${width} ${height}`, width, height, class: "timeline-svg", role: "img", tabindex: 0,
      "aria-label": `Logs received over time: ${stats.total_logs} logs, ${stats.malicious_logs} malicious. `
        + `Busiest slot: ${peak.logs} logs at ${fullFormat.format(new Date(peak.start))}. `
        + "Use the arrow keys to read each time slot, or switch to the table view.",
    });

    for (const tick of ticks) {
      chart.append(svgEl("line", { x1: margin.left, x2: width - margin.right, y1: y(tick), y2: y(tick),
        class: tick === 0 ? "baseline" : "gridline" }));
      chart.append(svgEl("text", { x: margin.left - 8, y: y(tick), "text-anchor": "end", "dominant-baseline": "middle",
        class: "axis-label" }, count(tick)));
    }
    const labelEvery = Math.max(1, Math.ceil(buckets.length / Math.max(2, Math.floor(plotWidth / (multiDay ? 120 : 80)))));
    buckets.forEach((bucket, i) => {
      if (i % labelEvery === 0) {
        chart.append(svgEl("text", { x: margin.left + band * i + band / 2, y: height - 6, "text-anchor": "middle",
          class: "axis-label" }, axisTime(bucket.start)));
      }
    });

    const columns = buckets.map((bucket, i) => {
      const group = svgEl("g", { class: "column" });
      // The hit area is the whole time slot, not just the painted bar.
      group.append(svgEl("rect", { class: "hit", x: margin.left + band * i, y: margin.top, width: band, height: plotHeight }));
      const x = margin.left + band * i + (band - barWidth) / 2;
      const maliciousHeight = bucket.malicious ? Math.max(1.5, (bucket.malicious / yMax) * plotHeight) : 0;
      const totalHeight = bucket.logs ? Math.max(maliciousHeight, 1.5, (bucket.logs / yMax) * plotHeight) : 0;
      const otherHeight = totalHeight - maliciousHeight - (maliciousHeight ? 2 : 0); // 2px surface gap
      if (maliciousHeight) {
        group.append(svgEl("path", { class: "mark-malicious",
          d: columnPath(x, baseY - maliciousHeight, barWidth, maliciousHeight, otherHeight > 0.5 ? 0 : 4) }));
      }
      if (otherHeight > 0.5) {
        group.append(svgEl("path", { class: "mark-other", d: columnPath(x, baseY - totalHeight, barWidth, otherHeight, 4) }));
      }
      chart.append(group);
      return group;
    });

    let active = -1;
    const activate = (index, x, yPos) => {
      if (active >= 0) columns[active].classList.remove("is-active");
      active = index;
      columns[index].classList.add("is-active");
      const bucket = buckets[index];
      const start = new Date(bucket.start);
      const end = new Date(start.getTime() + stats.bucket_seconds * 1000);
      showTooltip(`${shortFormat.format(start)} – ${hourFormat.format(end)} · ${numberFormat.format(bucket.logs)} logs`, [
        { key: "key-malicious", value: numberFormat.format(bucket.malicious), label: "malicious" },
        { key: "key-other", value: numberFormat.format(bucket.logs - bucket.malicious), label: "other" },
        { key: "key-alerts", value: numberFormat.format(bucket.alerts), label: bucket.alerts === 1 ? "alert" : "alerts" },
      ], x, yPos);
    };
    const deactivate = () => {
      if (active >= 0) columns[active].classList.remove("is-active");
      active = -1;
      hideTooltip();
    };
    chart.addEventListener("pointermove", (event) => {
      const column = event.target.closest(".column");
      if (column) activate(columns.indexOf(column), event.clientX, event.clientY);
      else deactivate();
    });
    chart.addEventListener("pointerleave", deactivate);
    chart.addEventListener("blur", deactivate);
    chart.addEventListener("keydown", (event) => {
      const keys = { ArrowLeft: -1, ArrowRight: 1, Home: -Infinity, End: Infinity };
      if (event.key === "Escape") { deactivate(); return; }
      if (!(event.key in keys)) return;
      event.preventDefault();
      const from = active < 0 ? buckets.length - 1 : active;
      const next = Math.min(buckets.length - 1, Math.max(0, from + keys[event.key]));
      const box = columns[next].getBoundingClientRect();
      activate(next, box.left + box.width / 2, box.top + 12);
    });
    container.replaceChildren(chart);
  }

  function renderTimelineTable(stats) {
    const head = el("tr", {}, ["Time slot", "Logs", "Malicious", "Alerts"].map((h) => el("th", { scope: "col", text: h })));
    const rows = stats.timeline.map((bucket) => el("tr", {},
      el("td", { text: fullFormat.format(new Date(bucket.start)) }),
      el("td", { text: numberFormat.format(bucket.logs) }),
      el("td", { text: numberFormat.format(bucket.malicious) }),
      el("td", { text: numberFormat.format(bucket.alerts) })));
    $("timeline-table").replaceChildren(el("table", {}, el("thead", {}, head), el("tbody", {}, rows)));
  }

  // ---- Top source IPs: ranked bars, one hue -------------------------------------------------
  function renderSources(stats) {
    const container = $("sources");
    const sources = stats.suspicious_sources;
    if (!sources.length) {
      container.replaceChildren(el("p", { class: "empty-state", text: "No suspicious source IPs in this time range." }));
      $("sources-table").replaceChildren();
      return;
    }
    const max = Math.max(...sources.map((source) => source.count));
    const rows = sources.map((source) => {
      const bar = el("span", { class: "bar" });
      bar.style.setProperty("--share", String(source.count / max));
      const row = el("button", {
        type: "button", class: "bar-row",
        "aria-label": `${source.ip}: ${numberFormat.format(source.count)} suspicious logs`
          + `${source.malicious ? `, on a threat-intel list (score ${source.score})` : ""}. Search its logs.`,
      },
      el("span", { class: "bar-label" }, el("span", { class: "mono", text: source.ip }),
        source.malicious ? el("span", { class: "threat-badge", text: `threat ${source.score ?? ""}`.trim() }) : null),
      el("span", { class: "bar-track" }, bar, el("span", { class: "bar-value", text: count(source.count) })));
      const tip = (x, yPos) => showTooltip(source.ip, [
        { key: "key-series", value: numberFormat.format(source.count), label: "suspicious logs" },
        ...(source.score !== null
          ? [{ key: source.malicious ? "key-malicious" : "key-other", value: `${source.score}/100`, label: "threat score" }] : []),
      ], x, yPos);
      row.addEventListener("click", () => search(`src:${source.ip}`, { scroll: true }));
      row.addEventListener("pointermove", (event) => tip(event.clientX, event.clientY));
      row.addEventListener("pointerleave", hideTooltip);
      row.addEventListener("focus", () => { const box = row.getBoundingClientRect(); tip(box.left + box.width * 0.6, box.top); });
      row.addEventListener("blur", hideTooltip);
      return row;
    });
    container.replaceChildren(el("div", { class: "bar-list" }, rows));

    const head = el("tr", {}, ["Source IP", "Suspicious logs", "Threat score"].map((h) => el("th", { scope: "col", text: h })));
    const tableRows = sources.map((source) => el("tr", {},
      el("td", { class: "mono", text: source.ip }),
      el("td", { text: numberFormat.format(source.count) }),
      el("td", { text: source.score === null ? "—" : `${source.score}/100` })));
    $("sources-table").replaceChildren(el("table", {}, el("thead", {}, head), el("tbody", {}, tableRows)));
  }

  // ---- Alerts -------------------------------------------------------------------------------
  function renderAlerts(data) {
    const list = $("alert-list");
    if (!data.items.length) {
      list.replaceChildren(el("li", { class: "empty-state", text: "No alerts in this time range." }));
      return;
    }
    list.replaceChildren(...data.items.map((alert) => {
      const button = el("button", { type: "button", class: "alert-item" },
        statusLabel(ALERT_LEVEL[alert.severity] || "neutral", alert.severity),
        el("span", { class: "alert-body" },
          el("strong", { text: alert.alert_type }),
          el("span", { class: "alert-desc", text: alert.description })),
        el("time", { datetime: alert.created_at, title: fullFormat.format(new Date(alert.created_at)), text: ago(alert.created_at) }));
      if (alert.log_id) button.addEventListener("click", () => openLog(alert.log_id));
      else button.disabled = true;
      return el("li", {}, button);
    }));
  }

  // ---- Log search ---------------------------------------------------------------------------
  function severityCell(log) {
    if (!log.severity_name) return "unparsed";
    return statusLabel(SYSLOG_LEVEL[log.severity_name] || "neutral", log.severity_name);
  }

  function logRow(log) {
    const text = log.message ?? log.raw;
    const row = el("tr", { tabindex: 0 },
      el("td", { class: "num", title: fullFormat.format(new Date(log.received_at)), text: when(log.received_at) }),
      el("td", { title: log.hostname, text: log.hostname ?? "—" }),
      el("td", { title: log.service, text: log.service ?? "—" }),
      el("td", {}, severityCell(log)),
      el("td", { class: "mono" }, log.source_ip ?? "—", log.is_malicious ? threatBadge(log) : null),
      el("td", { class: "message mono", title: text, text }));
    row.addEventListener("click", () => openLog(log.id));
    row.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        openLog(log.id);
      }
    });
    return row;
  }

  function renderLogs(result) {
    const first = result.total ? result.offset + 1 : 0;
    const last = result.offset + result.items.length;
    $("results-count").textContent = result.total
      ? `Showing ${numberFormat.format(first)}–${numberFormat.format(last)} of ${numberFormat.format(result.total)} logs`
      : "No logs match this search in the selected time range.";
    $("newer-page").disabled = result.offset === 0;
    $("older-page").disabled = last >= result.total;
    $("log-rows").replaceChildren(...result.items.map(logRow));
  }

  function showSearchError(message) {
    const box = $("search-error");
    box.textContent = message;
    box.hidden = !message;
  }

  async function loadLogs() {
    try {
      const result = await api("/api/logs", { q: state.query, since: state.range, limit: PAGE_SIZE, offset: state.offset });
      showSearchError("");
      renderLogs(result);
    } catch (error) {
      if (error.status !== 400) throw error;
      showSearchError(error.message);
      $("results-count").textContent = "";
      $("log-rows").replaceChildren();
    }
  }

  function syncUrl() {
    const url = new URL(window.location.href);
    url.searchParams.set("range", state.range);
    if (state.query) url.searchParams.set("q", state.query);
    else url.searchParams.delete("q");
    window.history.replaceState(null, "", url);
  }

  function search(query, { scroll = false } = {}) {
    $("search-input").value = query;
    state.query = query;
    state.offset = 0;
    if ($("log-dialog").open) $("log-dialog").close();
    syncUrl();
    withLoading(loadLogs()).catch(() => renderStatus(null, true));
    if (scroll) $("search-card").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  async function loadFieldHelp() {
    let help;
    try { help = await api("/api/fields"); } catch { return; }
    $("examples").replaceChildren(...help.examples.map((example) => {
      const chip = el("button", { type: "button", class: "chip mono", text: example });
      chip.addEventListener("click", () => search(example));
      return chip;
    }));
    const syntax = [
      ["failed password", "all words must appear somewhere in the log line"],
      ['"failed password"', "exact phrase"],
      ["fail*", "word prefix"],
      ["host:web*", "field match, with * and ? wildcards"],
      ["port:[1 TO 1024]   severity:<=3", "number ranges and comparisons (severity 0 is the worst)"],
      ["src:10.0.0.0/8", "IP range in CIDR notation"],
      ["A AND B   A OR B   NOT A   -A   ( )", "combine conditions"],
    ];
    const fieldRows = help.fields.map((field) => el("tr", {}, el("td", { text: field.name }), el("td", { text: field.help })));
    $("field-help").replaceChildren(
      el("ul", {}, syntax.map(([query, meaning]) => el("li", {}, el("code", { class: "mono", text: query }), ` ${meaning}`))),
      el("table", {}, el("thead", {}, el("tr", {}, el("th", { text: "Field" }), el("th", { text: "Meaning" }))),
        el("tbody", {}, fieldRows)),
    );
  }

  // ---- Log detail dialog --------------------------------------------------------------------
  async function openLog(id) {
    let log;
    try {
      log = await api(`/api/logs/${id}`);
    } catch (error) {
      showSearchError(`Couldn't open log ${id}: ${error.message}`);
      return;
    }
    const intel = log.threat_source
      ? `${log.threat_ip}: ${log.threat_source}, score ${log.threat_score}/100${log.country ? `, ${log.country}` : ""}`
      : "No match";
    const fields = [
      ["Received", fullFormat.format(new Date(log.received_at))],
      ["Time in the log", log.event_time ? fullFormat.format(new Date(log.event_time)) : null],
      ["Sent by", log.sender_ip],
      ["Format", log.syslog_format ? log.syslog_format.replace("rfc", "RFC ") : "Not recognized (stored as-is)"],
      ["Facility", log.facility_name ? `${log.facility_name} (${log.facility})` : null],
      ["Severity", log.severity_name ? `${log.severity_name} (${log.severity})` : null],
      ["Host", log.hostname],
      ["Service", log.service ? `${log.service}${log.pid ? ` [${log.pid}]` : ""}` : null],
      ["Event type", log.event_type],
      ["Source IP", log.source_ip],
      ["Destination IP", log.dest_ip],
      ["Port", log.port],
      ["Username", log.username],
      ["Threat intel", intel],
    ];
    const body = [
      el("dl", { class: "detail-grid" }, fields.flatMap(([label, value]) => [el("dt", { text: label }), el("dd", { text: value ?? "—" })])),
      el("p", { class: "detail-section-title", text: "Raw log line" }),
      el("pre", { class: "raw-line", text: log.raw }),
    ];
    if (log.alerts.length) {
      body.push(
        el("p", { class: "detail-section-title", text: "Alerts raised by this log" }),
        el("ul", {}, log.alerts.map((alert) => el("li", {},
          statusLabel(ALERT_LEVEL[alert.severity] || "neutral", alert.severity), " ",
          el("strong", { text: alert.alert_type }), ` ${alert.description}`))),
      );
    }
    const pivots = [];
    if (log.source_ip) pivots.push(["Search this source IP", `src:${log.source_ip}`]);
    if (log.hostname) pivots.push([`Search host ${log.hostname}`, `host:${quoteValue(log.hostname)}`]);
    if (log.username) pivots.push([`Search user ${log.username}`, `user:${quoteValue(log.username)}`]);
    body.push(el("div", { class: "dialog-actions" }, pivots.map(([label, query]) => {
      const button = el("button", { type: "button", class: "ghost-button", text: label });
      button.addEventListener("click", () => search(query, { scroll: true }));
      return button;
    })));

    $("dialog-title").textContent = `Log #${log.id}`;
    $("dialog-body").replaceChildren(...body);
    const dialog = $("log-dialog");
    if (!dialog.open) dialog.showModal();
  }

  // ---- Refresh loop -------------------------------------------------------------------------
  async function refresh({ logs = true } = {}) {
    if (state.refreshing) return;
    state.refreshing = true;
    try {
      const [stats, alerts] = await Promise.all([
        api("/api/stats", { since: state.range }),
        api("/api/alerts", { since: state.range, limit: 15 }),
      ]);
      state.stats = stats;
      renderStatus(stats.pipeline);
      renderTiles(stats);
      renderTimeline(stats);
      renderSources(stats);
      renderAlerts(alerts);
      if (logs) await loadLogs();
      $("updated-at").textContent = `Updated ${clockFormat.format(new Date())}`;
    } catch (error) {
      renderStatus(null, error);
    } finally {
      state.refreshing = false;
    }
  }

  function setRange(range) {
    state.range = range;
    state.offset = 0;
    for (const button of document.querySelectorAll("#range-picker button")) {
      button.setAttribute("aria-pressed", String(button.dataset.range === range));
    }
    syncUrl();
  }

  // ---- Theme --------------------------------------------------------------------------------
  const themeButton = $("theme-toggle");
  const prefersDark = window.matchMedia("(prefers-color-scheme: dark)");
  const effectiveTheme = () => document.documentElement.dataset.theme || (prefersDark.matches ? "dark" : "light");
  function applyTheme(theme) {
    if (theme === "light" || theme === "dark") document.documentElement.dataset.theme = theme;
    themeButton.textContent = effectiveTheme() === "dark" ? "Light theme" : "Dark theme";
  }

  // ---- Wire everything up -------------------------------------------------------------------
  applyTheme(urlParams.get("theme") || storage.get("siem.theme"));
  themeButton.addEventListener("click", () => {
    const next = effectiveTheme() === "dark" ? "light" : "dark";
    storage.set("siem.theme", next);
    applyTheme(next);
  });
  prefersDark.addEventListener("change", () => applyTheme(document.documentElement.dataset.theme));

  for (const button of document.querySelectorAll("#range-picker button")) {
    button.addEventListener("click", () => {
      setRange(button.dataset.range);
      withLoading(refresh());
    });
  }

  for (const button of document.querySelectorAll(".table-toggle")) {
    button.addEventListener("click", () => {
      const showTable = button.getAttribute("aria-pressed") !== "true";
      button.setAttribute("aria-pressed", String(showTable));
      button.textContent = showTable ? "Chart" : "Table";
      $(button.dataset.target).hidden = showTable;
      $(`${button.dataset.target}-table`).hidden = !showTable;
    });
  }

  $("search-form").addEventListener("submit", (event) => {
    event.preventDefault();
    search($("search-input").value.trim());
  });
  $("newer-page").addEventListener("click", () => {
    state.offset = Math.max(0, state.offset - PAGE_SIZE);
    withLoading(loadLogs()).catch(() => renderStatus(null, true));
  });
  $("older-page").addEventListener("click", () => {
    state.offset += PAGE_SIZE;
    withLoading(loadLogs()).catch(() => renderStatus(null, true));
  });

  const dialog = $("log-dialog");
  $("dialog-close").addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", (event) => {
    const box = dialog.getBoundingClientRect();
    const outside = event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom;
    if (event.target === dialog && outside) dialog.close();
  });

  let lastWidth = 0;
  new ResizeObserver(() => {
    const width = $("timeline").clientWidth;
    if (state.stats && width && Math.abs(width - lastWidth) > 4) {
      lastWidth = width;
      renderTimeline(state.stats);
    }
  }).observe($("timeline"));

  window.setInterval(() => {
    if ($("auto-refresh").checked && !document.hidden && !dialog.open) refresh({ logs: state.offset === 0 });
  }, REFRESH_MS);

  $("search-input").value = state.query;
  setRange(state.range);
  loadFieldHelp();
  withLoading(refresh());
  const linkedLog = Number.parseInt(urlParams.get("log") || "", 10); // ?log=123 opens that log
  if (linkedLog > 0) openLog(linkedLog);
})();

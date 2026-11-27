//! Self-contained, offline, XSS-proof HTML interactive attack-graph report.
//!
//! Security properties:
//! * Strict Content Security Policy (`default-src 'none'`; inline style & script only).
//! * Zero external network calls or CDNs.
//! * Report data embedded as inert JSON inside `<script type="application/json">`
//!   with `<`, `>`, `&`, U+2028, and U+2029 escaped as `\uXXXX` so `</script>`
//!   breakout is impossible.
//! * Vanilla JS builds all DOM/SVG nodes via `createElement` / `createElementNS`
//!   and `textContent`; `innerHTML` is never used.

use agenthound_core::model::ScanResult;

use crate::error::ReportError;

/// Render a single self-contained HTML report.
pub fn render_html(result: &ScanResult) -> Result<String, ReportError> {
    let raw_json = serde_json::to_string(result)?;
    let safe_json = escape_json_for_html_script(&raw_json);
    let version = escape_html(&result.tool_version);

    let html = HTML_TEMPLATE
        .replace("__AGENTHOUND_VERSION__", &version)
        .replace("__AGENTHOUND_JSON__", &safe_json);
    Ok(html)
}

/// Escape characters that could break out of `<script type="application/json">`
/// or cause JS/HTML parser mismatches.
#[must_use]
pub fn escape_json_for_html_script(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

/// Escape HTML special characters for text/attribute contexts.
#[must_use]
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

const HTML_TEMPLATE: &str = r####"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';">
<title>AgentHound Security Audit Report</title>
<style>
  :root {
    --bg: #0b0f17;
    --panel: #111827;
    --panel-alt: #161f31;
    --border: #263248;
    --text: #e5e7eb;
    --muted: #9ca3af;
    --accent: #22d3ee;
    --critical: #ef4444;
    --high: #f97316;
    --medium: #eab308;
    --low: #3b82f6;
    --info: #06b6d4;
    --clean: #22c55e;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
  }
  header {
    padding: 16px 24px;
    border-bottom: 1px solid var(--border);
    background: linear-gradient(90deg, #0b0f17, #121c2e);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  header h1 {
    margin: 0;
    font-size: 18px;
    color: var(--accent);
    letter-spacing: 0.06em;
  }
  .meta { color: var(--muted); font-size: 12px; }
  .summary-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    padding: 12px 24px;
    border-bottom: 1px solid var(--border);
    background: var(--panel);
  }
  .pill {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 12px;
    font-size: 12px;
    cursor: pointer;
    background: var(--panel-alt);
    color: var(--text);
  }
  .pill.active { outline: 2px solid var(--accent); }
  .sev-critical { border-color: var(--critical); color: #fecaca; }
  .sev-high { border-color: var(--high); color: #fed7aa; }
  .sev-medium { border-color: var(--medium); color: #fef08a; }
  .sev-low { border-color: var(--low); color: #bfdbfe; }
  .sev-info { border-color: var(--info); color: #a5f3fc; }
  .sev-clean { border-color: var(--clean); color: #bbf7d0; }
  main {
    display: grid;
    grid-template-columns: minmax(0, 1.4fr) minmax(320px, 1fr);
    gap: 16px;
    padding: 16px 24px 32px;
  }
  @media (max-width: 980px) {
    main { grid-template-columns: 1fr; }
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }
  .card-title {
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    font-size: 13px;
    font-weight: 700;
    color: var(--accent);
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  #graph-wrap {
    width: 100%;
    height: 520px;
    background: radial-gradient(circle at top, #131d30 0%, #0b0f17 70%);
    overflow: auto;
  }
  svg#graph { width: 100%; height: 100%; min-width: 640px; min-height: 460px; display: block; }
  .node-group { cursor: pointer; }
  .node-group:hover rect, .node-group:hover ellipse { filter: brightness(1.2); }
  .inspector { padding: 14px; max-height: 520px; overflow-y: auto; font-size: 12px; }
  .findings-list { padding: 14px; display: flex; flex-direction: column; gap: 12px; }
  .finding {
    border: 1px solid var(--border);
    border-left-width: 4px;
    border-radius: 6px;
    padding: 12px;
    background: var(--panel-alt);
  }
  .finding-head { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 6px; }
  .badge {
    font-size: 11px;
    font-weight: 700;
    padding: 2px 6px;
    border-radius: 4px;
    text-transform: uppercase;
    border: 1px solid currentColor;
  }
  .path-box {
    background: #090d14;
    border: 1px solid var(--border);
    padding: 6px 8px;
    border-radius: 4px;
    margin: 6px 0;
    font-size: 11px;
    overflow-x: auto;
  }
  ul.mitigations { margin: 6px 0 0 18px; padding: 0; }
  .muted { color: var(--muted); }
  .full-span { grid-column: 1 / -1; }
</style>
</head>
<body>
<header>
  <h1>AGENTHOUND // ATTACK-PATH AUDIT</h1>
  <div class="meta" id="header-meta">v__AGENTHOUND_VERSION__</div>
</header>
<div class="summary-bar" id="summary-bar"></div>
<main>
  <section class="card">
    <div class="card-title">
      <span>ATTACK GRAPH</span>
      <span class="muted">Click a node to inspect</span>
    </div>
    <div id="graph-wrap"><svg id="graph" xmlns="http://www.w3.org/2000/svg"></svg></div>
  </section>
  <section class="card">
    <div class="card-title"><span>NODE INSPECTOR</span></div>
    <div class="inspector" id="inspector">
      <p class="muted">Select a context, MCP server, or skill node in the graph.</p>
    </div>
  </section>
  <section class="card full-span">
    <div class="card-title">
      <span>FINDINGS</span>
      <span class="muted" id="findings-count"></span>
    </div>
    <div class="findings-list" id="findings-list"></div>
  </section>
</main>
<script id="agenthound-data" type="application/json">__AGENTHOUND_JSON__</script>
<script>
(function () {
  "use strict";
  const rawEl = document.getElementById("agenthound-data");
  const data = JSON.parse(rawEl ? rawEl.textContent : "{}");

  const SEV_COLOR = {
    critical: "#ef4444",
    high: "#f97316",
    medium: "#eab308",
    low: "#3b82f6",
    info: "#06b6d4",
    clean: "#22c55e"
  };

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      node.setAttribute(k, String(v));
    }
    return node;
  }

  const metaEl = document.getElementById("header-meta");
  if (metaEl) {
    metaEl.textContent = "v" + (data.tool_version || "?") +
      " | schema " + (data.schema_version || "?") +
      " | contexts: " + (data.contexts ? data.contexts.length : 0) +
      " | configs: " + (data.configs_scanned ? data.configs_scanned.length : 0);
  }

  let activeFilter = "all";
  const summaryBar = document.getElementById("summary-bar");
  const summary = data.summary || {};
  const filterDefs = [
    ["all", "ALL", summary.total || 0, ""],
    ["critical", "CRITICAL", summary.critical || 0, "sev-critical"],
    ["high", "HIGH", summary.high || 0, "sev-high"],
    ["medium", "MEDIUM", summary.medium || 0, "sev-medium"],
    ["low", "LOW", summary.low || 0, "sev-low"],
    ["info", "INFO", summary.info || 0, "sev-info"]
  ];

  function renderFilters() {
    if (!summaryBar) return;
    summaryBar.replaceChildren();
    for (const [key, label, count, cls] of filterDefs) {
      const btn = el("button", "pill " + cls + (activeFilter === key ? " active" : ""), label + ": " + count);
      btn.type = "button";
      btn.addEventListener("click", function () {
        activeFilter = key;
        renderFilters();
        renderFindings();
      });
      summaryBar.appendChild(btn);
    }
  }

  function renderFindings() {
    const list = document.getElementById("findings-list");
    const cnt = document.getElementById("findings-count");
    if (!list) return;
    list.replaceChildren();
    const all = data.findings || [];
    const shown = activeFilter === "all" ? all : all.filter(function (f) { return f.severity === activeFilter; });
    if (cnt) cnt.textContent = shown.length + " shown / " + all.length + " total";
    if (shown.length === 0) {
      list.appendChild(el("p", "muted", "No findings match the current filter."));
      return;
    }
    for (const f of shown) {
      const card = el("div", "finding sev-" + (f.severity || "info"));
      const head = el("div", "finding-head");
      head.appendChild(el("span", "badge sev-" + (f.severity || "info"), f.severity));
      head.appendChild(el("strong", "", f.id + " (" + f.rule_id + ")"));
      head.appendChild(el("span", "", f.title));
      card.appendChild(head);
      card.appendChild(el("div", "muted", "Context: " + f.context_id + " | Confidence: " + f.confidence));
      if (f.path && f.path.length) {
        card.appendChild(el("div", "path-box", f.path.join(" -> ")));
      }
      card.appendChild(el("p", "", f.explanation));
      if (f.mitigations && f.mitigations.length) {
        const ul = el("ul", "mitigations");
        for (const m of f.mitigations) {
          ul.appendChild(el("li", "", m.rank + ". " + m.action + ": " + m.detail));
        }
        card.appendChild(ul);
      }
      list.appendChild(card);
    }
  }

  function inspectNode(node) {
    const box = document.getElementById("inspector");
    if (!box) return;
    box.replaceChildren();
    box.appendChild(el("h3", "", node.label));
    box.appendChild(el("div", "muted", "ID: " + node.id));
    box.appendChild(el("div", "muted", "Kind: " + node.kind + " | Severity: " + (node.max_severity || "clean")));
    const caps = (node.capabilities && node.capabilities.length) ? node.capabilities.join(", ") : "none / unclassified";
    box.appendChild(el("p", "", "Capabilities: " + caps));

    const related = (data.findings || []).filter(function (f) {
      return (f.involved_nodes || []).indexOf(node.id) !== -1;
    });
    box.appendChild(el("h4", "", "Involved in " + related.length + " finding(s)"));
    for (const f of related) {
      const item = el("div", "path-box");
      item.appendChild(el("strong", "", "[" + String(f.severity).toUpperCase() + "] " + f.id + " "));
      item.appendChild(el("span", "", f.title));
      box.appendChild(item);
    }
  }

  function renderGraph() {
    const svg = document.getElementById("graph");
    if (!svg) return;
    svg.replaceChildren();
    const graph = data.graph || { nodes: [], edges: [] };
    const nodes = graph.nodes || [];
    const edges = graph.edges || [];
    if (nodes.length === 0) {
      const t = svgEl("text", { x: 24, y: 40, fill: "#9ca3af", "font-size": 14 });
      t.textContent = "No nodes to display.";
      svg.appendChild(t);
      return;
    }

    const defs = svgEl("defs");
    const marker = svgEl("marker", {
      id: "arrow", viewBox: "0 0 10 10", refX: "9", refY: "5",
      markerWidth: "6", markerHeight: "6", orient: "auto-start-reverse"
    });
    marker.appendChild(svgEl("path", { d: "M 0 1 L 10 5 L 0 9 z", fill: "#64748b" }));
    defs.appendChild(marker);
    svg.appendChild(defs);

    // Deterministic layered layout:
    // Left column: UntrustedInput / Unclassified sources
    // Center column: Context hubs
    // Right column: PrivateData / ExternalComms / CodeExec / FsWrite
    const left = [], center = [], right = [];
    for (const n of nodes) {
      if (n.kind === "context") {
        center.push(n);
      } else {
        const caps = n.capabilities || [];
        if (caps.indexOf("untrusted_input") !== -1 || caps.length === 0) {
          left.push(n);
        } else {
          right.push(n);
        }
      }
    }

    const maxRows = Math.max(left.length, center.length, right.length, 1);
    const width = 900;
    const height = Math.max(460, maxRows * 88 + 80);
    svg.setAttribute("viewBox", "0 0 " + width + " " + height);

    const pos = {};
    function placeCol(arr, x) {
      const step = height / (arr.length + 1);
      arr.forEach(function (n, i) {
        pos[n.id] = { x: x, y: (i + 1) * step };
      });
    }
    placeCol(left, 160);
    placeCol(center, 450);
    placeCol(right, 740);

    for (const e of edges) {
      const a = pos[e.from];
      const b = pos[e.to];
      if (!a || !b) continue;
      const line = svgEl("line", {
        x1: a.x, y1: a.y, x2: b.x, y2: b.y,
        stroke: "#475569", "stroke-width": 1.5, "marker-end": "url(#arrow)"
      });
      svg.appendChild(line);
      const lx = (a.x + b.x) / 2;
      const ly = (a.y + b.y) / 2 - 4;
      const lbl = svgEl("text", {
        x: lx, y: ly, fill: "#94a3b8", "font-size": 10, "text-anchor": "middle"
      });
      lbl.textContent = e.label;
      svg.appendChild(lbl);
    }

    for (const n of nodes) {
      const p = pos[n.id];
      if (!p) continue;
      const color = SEV_COLOR[n.max_severity || "clean"] || SEV_COLOR.clean;
      const g = svgEl("g", { class: "node-group", transform: "translate(" + p.x + "," + p.y + ")" });
      if (n.kind === "context") {
        g.appendChild(svgEl("ellipse", {
          rx: 95, ry: 26, fill: "#0f172a", stroke: color, "stroke-width": 2.5
        }));
      } else {
        g.appendChild(svgEl("rect", {
          x: -95, y: -24, width: 190, height: 48, rx: 8,
          fill: "#111827", stroke: color, "stroke-width": 2
        }));
      }
      const title = svgEl("text", {
        x: 0, y: -3, fill: "#f8fafc", "font-size": 12, "font-weight": "bold", "text-anchor": "middle"
      });
      const shortLabel = n.label.length > 24 ? n.label.slice(0, 23) + "\u2026" : n.label;
      title.textContent = shortLabel;
      g.appendChild(title);
      const sub = svgEl("text", {
        x: 0, y: 13, fill: "#9ca3af", "font-size": 10, "text-anchor": "middle"
      });
      const subText = n.kind === "context" ? "AGENT CONTEXT" :
        ((n.capabilities && n.capabilities.length) ? n.capabilities.join(",") : "unclassified");
      sub.textContent = subText.length > 28 ? subText.slice(0, 27) + "\u2026" : subText;
      g.appendChild(sub);

      g.addEventListener("click", function () { inspectNode(n); });
      svg.appendChild(g);
    }
  }

  renderFilters();
  renderGraph();
  renderFindings();
})();
</script>
</body>
</html>
"####;

/* pathweb dashboard.
   Cytoscape draws the merged graph. Candles are drawn on a canvas so the
   page has no build step: min–max wick, body between average and p90. */

const BINS = [
  { max: 10, color: "#fde725", label: "< 10 ms" },
  { max: 30, color: "#7ad151", label: "10–30 ms" },
  { max: 60, color: "#22a884", label: "30–60 ms" },
  { max: 100, color: "#2a788e", label: "60–100 ms" },
  { max: 200, color: "#414487", label: "100–200 ms" },
  { max: Infinity, color: "#440154", label: "> 200 ms" },
];
const NO_RTT = "#7d8aa0";
const UNKNOWN = "#9aa3b5";

const $ = (id) => document.getElementById(id);

let cy = null;
let layoutName = "layered";
let egoRoot = null;
let crumbs = [];
let chainsOn = false;
let forceLayout = true;
let selection = null;
let lastBuckets = [];
let pollTimer = 0;

function binColor(ms) {
  for (const bin of BINS) {
    if (ms < bin.max) return bin.color;
  }
  return BINS[BINS.length - 1].color;
}

function rttColor(avgUs, kind) {
  if (kind === "local" || kind === "origin") return "#e2a23a";
  if (kind === "placeholder") return UNKNOWN;
  if (avgUs == null) return NO_RTT;
  return binColor(avgUs / 1000);
}

function fmtMs(us) {
  if (us == null || Number.isNaN(us)) return "—";
  const v = us / 1000;
  return (v < 10 ? v.toFixed(2) : v.toFixed(1)) + " ms";
}

function fmtPct(v) {
  if (v == null) return "—";
  return v.toFixed(1) + "%";
}

function ago(ts) {
  if (!ts) return "—";
  const s = Math.round((Date.now() - ts) / 1000);
  if (s < 0) return "just now";
  if (s < 60) return s + "s ago";
  const m = Math.round(s / 60);
  if (m < 120) return m + "m ago";
  const h = Math.round(m / 60);
  if (h < 48) return h + "h ago";
  return Math.round(h / 24) + "d ago";
}

function shortLabel(n) {
  if (n.kind === "placeholder") return "*";
  if (n.kind === "local" || n.kind === "origin") return n.label || "this host";
  if (n.is_target) return n.label || n.ip || "target";
  const raw = (n.ptr || n.label || n.ip || "").replace(/\.$/, "");
  const head = raw.split(".")[0] || raw;
  return head.length > 16 ? head.slice(0, 15) + "…" : head;
}

async function api(path, opts) {
  const res = await fetch(path, opts);
  const text = await res.text();
  let body = null;
  if (text) {
    try { body = JSON.parse(text); } catch { body = { error: text }; }
  }
  if (!res.ok) {
    throw new Error((body && body.error) || res.statusText);
  }
  return body;
}

function windowParams() {
  const w = $("f-window").value;
  const until = Date.now();
  const since = w === "all" ? 0 : until - Number(w);
  const q = new URLSearchParams();
  q.set("since_ms", String(since));
  q.set("until_ms", String(until));
  const target = $("f-target").value;
  const ip = $("f-ip").value;
  const proto = $("f-proto").value;
  if (target) q.set("target", target);
  if (ip) q.set("ip_version", ip);
  if (proto) q.set("protocol", proto);
  const origin = $("f-origin") && $("f-origin").value;
  if (origin) q.set("origin", origin);
  return { q, since, until };
}

function families(graph) {
  const fam = new Map();
  for (const n of graph.nodes) {
    if (n.kind === "local" || n.kind === "origin") fam.set(n.id, "local");
    else if (n.ip_version === 4 || n.ip_version === 6) fam.set(n.id, String(n.ip_version));
  }
  for (const e of graph.edges) {
    const vers = e.ip_versions || [];
    if (vers.length !== 1) continue;
    const v = String(vers[0]);
    if (!fam.has(e.source)) fam.set(e.source, v);
    if (!fam.has(e.target)) fam.set(e.target, v);
  }
  return fam;
}

function toElements(graph) {
  const fam = families(graph);
  const parentOf = new Map();
  for (const group of graph.groups || []) {
    for (const member of group.members) parentOf.set(String(member), String(group.id));
  }
  const nodes = graph.nodes.map((n) => ({
    group: "nodes",
    data: {
      id: String(n.id),
      label: n.kind === "domain" ? n.label : shortLabel(n),
      full: n.label,
      kind: n.kind,
      parent: n.kind === "domain" ? undefined : parentOf.get(String(n.id)),
      domain: (n.domains && n.domains[0]) || "",
      color: rttColor(n.avg_rtt_us, n.kind),
      stale: !!n.stale,
      is_target: !!n.is_target,
      min_ttl: n.min_ttl,
      rank: n.rank == null ? 0 : n.rank,
      family: fam.get(n.id) || "shared",
    },
  }));
  const edges = graph.edges.map((e) => ({
    group: "edges",
    data: {
      id: "e" + e.id,
      edgeId: e.id,
      source: String(e.source),
      target: String(e.target),
      color: e.avg_rtt_us == null ? NO_RTT : binColor(e.avg_rtt_us / 1000),
      stale: !!e.stale,
      possible: false,
      seen: e.seen_count || 1,
      feedback: !!e.feedback,
    },
  }));
  const hints = (graph.possible_same || []).map((hint) => ({
    group: "edges",
    data: {
      id: hint.id,
      source: String(hint.source),
      target: String(hint.target),
      possible: true,
      stale: false,
      color: "#9eb0c6",
    },
  }));
  return nodes.concat(edges, hints);
}

function style() {
  return [
    {
      selector: "node",
      style: {
        "background-color": "data(color)",
        label: (ele) => {
          if (ele.data("dummy")) return "";
          const name = ele.data("label") || "";
          if (ele.data("kind") === "chain") return name;
          const ttl = ele.data("min_ttl");
          if (ttl == null || ele.data("kind") === "local" || ele.data("kind") === "origin") return name;
          return name + " · " + ttl;
        },
        color: "#e7edf5",
        "font-size": 13,
        "text-opacity": 0,
        "text-outline-width": 2,
        "text-outline-color": "#10151c",
        "text-background-color": "#10151c",
        "text-background-opacity": 0.82,
        "text-background-padding": "2px",
        "text-background-shape": "roundrectangle",
        "text-valign": "bottom",
        "text-margin-y": 6,
        "text-max-width": 108,
        "text-wrap": "ellipsis",
        width: 34,
        height: 34,
        "border-width": 0,
      },
    },
    {
      selector: 'node[kind = "placeholder"]',
      style: {
        shape: "diamond",
        width: 28,
        height: 28,
        "background-color": UNKNOWN,
        "border-width": 2,
        "border-style": "dashed",
        "border-color": "#e6ebf2",
      },
    },
    {
      selector: 'node[kind = "domain"]',
      style: {
        shape: "round-rectangle",
        "background-color": "#e2a23a",
        "background-opacity": 0.14,
        "border-width": 1.5,
        "border-color": "#e2a23a",
        label: "data(label)",
        "text-valign": "top",
        "text-halign": "center",
        "text-opacity": 1,
        "font-size": 14,
        padding: "14px",
        "text-margin-y": -2,
      },
    },
    {
      selector: "node.domain-collapsed",
      style: {
        shape: "ellipse",
        width: 64,
        height: 64,
        "background-opacity": 0.92,
        "text-valign": "center",
        padding: "0px",
      },
    },
    {
      selector: 'node[kind = "local"], node[kind = "origin"]',
      style: {
        shape: "round-rectangle",
        width: 40,
        height: 40,
        "background-color": "#e2a23a",
      },
    },
    {
      selector: "node[?is_target]",
      style: {
        shape: "star",
        width: 46,
        height: 46,
        "border-width": 2,
        "border-color": "#e2a23a",
      },
    },
    {
      selector: "node[?is_target], node[kind = 'local'], node[kind = 'origin'], node[kind = 'placeholder'], node:selected, node.hover, node.labels-on",
      style: { "text-opacity": 1 },
    },
    {
      selector: "node[?stale]",
      style: { opacity: 0.55 },
    },
    {
      selector: "edge",
      style: {
        width: (ele) => {
          const n = Number(ele.data("seen") || 1);
          return Math.max(1.6, Math.min(8, 1.15 + Math.log2(n + 1) * 1.45));
        },
        "line-color": "data(color)",
        "target-arrow-color": "data(color)",
        "target-arrow-shape": "triangle",
        "curve-style": "bezier",
        opacity: 0.9,
        "arrow-scale": 0.7,
      },
    },
    {
      selector: "edge[?feedback]",
      style: {
        width: 1.5,
        opacity: 0.45,
        "line-style": "dashed",
        "line-dash-pattern": [2, 6],
        "line-color": "#c47a8a",
        "target-arrow-color": "#c47a8a",
        "curve-style": "unbundled-bezier",
        "control-point-distances": 48,
        "control-point-weights": 0.5,
      },
    },
    {
      selector: "node[?dummy]",
      style: {
        width: 1,
        height: 1,
        opacity: 0,
        label: "",
        "events": "no",
        "text-opacity": 0,
      },
    },
    {
      selector: "edge[?span]",
      style: {
        "curve-style": "straight",
        "target-arrow-shape": "none",
        opacity: 0.85,
      },
    },
    {
      selector: "edge[?spanEnd]",
      style: { "target-arrow-shape": "triangle" },
    },
    {
      selector: "edge[?possible]",
      style: {
        width: 1.5,
        opacity: 0.45,
        "line-style": "dotted",
        "line-color": "#9eb0c6",
        "target-arrow-shape": "none",
        "curve-style": "bezier",
        "z-index": 0,
      },
    },
    {
      selector: "edge[?stale]",
      style: {
        opacity: 0.8,
        "line-style": "dashed",
        "line-dash-pattern": [7, 5],
        width: 2,
        "line-color": "#b7c0ce",
        "target-arrow-color": "#b7c0ce",
      },
    },
    {
      selector: "node.fresh",
      style: {
        "border-width": 4,
        "border-color": "#f2c14e",
        "border-style": "solid",
        "text-opacity": 1,
      },
    },
    {
      selector: "edge.fresh",
      style: {
        width: 6,
        opacity: 1,
        "line-color": "#f2c14e",
        "target-arrow-color": "#f2c14e",
      },
    },
    {
      selector: "edge:selected",
      style: { width: 4, opacity: 1, "line-color": "#f4f7fb", "target-arrow-color": "#f4f7fb" },
    },
    {
      selector: ":selected",
      style: { "border-width": 3, "border-color": "#f4f7fb", "border-style": "solid" },
    },
    {
      selector: "node.chain",
      style: {
        shape: "round-rectangle",
        width: 78,
        height: 28,
        "background-color": "#31445c",
        "text-opacity": 1,
        "font-size": 12,
        label: "data(label)",
      },
    },
    {
      selector: ".dim",
      style: { opacity: 0.1 },
    },
  ];
}

function viewportSize() {
  const el = $("cy");
  return {
    w: Math.max(el.clientWidth || 0, 640),
    h: Math.max(el.clientHeight || 0, 480),
  };
}

// Columns are hop rank. Branches stack vertically. When the path is wider
// than the screen, later hops wrap onto another band so the picture's
// aspect ratio follows the viewport instead of becoming a thin ribbon.
function placeForViewport(elements, wrap) {
  const { w: vw, h: vh } = viewportSize();
  const nodes = elements.filter((el) => el.group === "nodes");
  const byRank = new Map();
  let maxRank = 0;
  for (const n of nodes) {
    const rank = n.data.min_ttl || 0;
    maxRank = Math.max(maxRank, rank);
    if (!byRank.has(rank)) byRank.set(rank, []);
    byRank.get(rank).push(n);
  }
  let maxLane = 1;
  for (const list of byRank.values()) {
    list.sort((a, b) => {
      const fa = String(a.data.family || "");
      const fb = String(b.data.family || "");
      if (fa !== fb) return fa < fb ? -1 : 1;
      return String(a.data.label).localeCompare(String(b.data.label));
    });
    maxLane = Math.max(maxLane, list.length);
  }
  const ranks = Math.max(maxRank + 1, 1);
  const xStep = 150;
  const yStep = Math.max(100, Math.min(170, (vh - 100) / maxLane));
  const colsPerBand = wrap
    ? Math.max(4, Math.min(ranks, Math.floor((vw - 80) / xStep)))
    : ranks;
  const bands = Math.ceil(ranks / colsPerBand);
  const bandGap = maxLane * yStep + 80;
  const pos = {};
  for (const [rank, list] of byRank) {
    const band = Math.floor(rank / colsPerBand);
    const col = rank % colsPerBand;
    const xIndex = band % 2 === 0 ? col : colsPerBand - 1 - col;
    list.forEach((el, i) => {
      pos[el.data.id] = {
        x: xIndex * xStep,
        y: band * bandGap + (i - (list.length - 1) / 2) * yStep,
      };
    });
  }
  return { pos, bands };
}

function syncLabels() {
  if (!cy) return;
  const on = cy.zoom() >= 0.85 || cy.nodes().length <= 40;
  cy.nodes().toggleClass("labels-on", on);
}

function swapElements(elements, relayout) {
  const next = new Set(elements.map((el) => el.data.id));
  const removed = cy.elements().filter((el) => {
    if (el.data("synthetic") || el.data("chain")) return false;
    return !next.has(el.id());
  });
  const fresh = [];
  cy.batch(() => {
    for (const el of elements) {
      const have = cy.getElementById(el.data.id);
      if (have.empty()) fresh.push(el);
      else have.data(el.data);
    }
  });
  const finish = () => {
    removed.remove();
    fresh.forEach((el) => {
      const added = cy.add(el);
      added.style("opacity", 0);
      if (added.isNode()) {
        const src = added.incomers("node").first();
        const at = src.nonempty() ? src.position() : { x: 40, y: 40 };
        added.position({ x: at.x + 28, y: at.y + 18 });
      }
      added.animate({ style: { opacity: 0.95 } }, { duration: 260 });
    });
    if (relayout) showView({ animate: true });
    else {
      syncLabels();
      applyPossible();
    }
  };
  if (removed.nonempty() && removed.length < 500) {
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      finish();
    };
    removed.animate({ style: { opacity: 0 } }, { duration: 220, complete: done });
    setTimeout(done, 280);
  } else {
    finish();
  }
}

function showView(opts) {
  if (!cy || !window.PathwebViews) return;
  opts = opts || {};
  if (chainsOn) PathwebViews.collapseChains(cy);
  else PathwebViews.expandChains(cy);
  PathwebViews.onSettled = () => {
    syncLabels();
    applyPossible();
    if ($("f-fisheye") && $("f-fisheye").checked) PathwebViews.setFisheye(cy, true);
  };
  PathwebViews.run(cy, layoutName, {
    root: egoRoot,
    animate: opts.animate !== false,
    padding: 48,
  });
}

function renderCrumbs() {
  const box = $("crumbs");
  if (!box) return;
  if (layoutName !== "ego" || !crumbs.length) {
    box.hidden = true;
    box.innerHTML = "";
    return;
  }
  box.hidden = false;
  const parts = ['<button type="button" data-crumb="back">Back</button>'];
  crumbs.forEach((c, i) => {
    parts.push(`<button type="button" data-crumb="${i}">${escapeText(c.label)}</button>`);
  });
  box.innerHTML = parts.join("");
}

function focusNode(id, label) {
  window.focusNode = focusNode;
  layoutName = "ego";
  $("f-layout").value = "ego";
  egoRoot = String(id);
  const last = crumbs[crumbs.length - 1];
  if (!last || last.id !== egoRoot) crumbs.push({ id: egoRoot, label: label || id });
  renderCrumbs();
  showView({ animate: true });
}

async function refresh() {
  const { q } = windowParams();
  const graph = await api("/api/graph?" + q.toString());
  const elements = toElements(graph);
  $("empty").hidden = elements.length > 0;
  const idKey = elements.map((e) => e.data.id).sort().join(",");

  if (!cy) {
    cy = cytoscape({
      container: $("cy"),
      elements,
      style: style(),
      wheelSensitivity: 0.25,
      minZoom: 0.2,
      maxZoom: 3,
      // Fit and hit-testing include labels so "old-peer" is not clipped.
      nodeDimensionsIncludeLabels: true,
    });
    // Local dashboard only. Lets the layout be inspected without a build tool.
    globalThis.cy = cy;
    cy.on("tap", "node", (ev) => {
      const node = ev.target;
      if (node.data("kind") === "domain") {
        const kids = node.children();
        const collapse = kids.length && kids.every((k) => k.style("display") !== "none");
        kids.style("display", collapse ? "none" : "element");
        node.toggleClass("domain-collapsed", collapse);
        if (collapse) {
          const box = kids.boundingBox();
          node.position({ x: (box.x1 + box.x2) / 2, y: (box.y1 + box.y2) / 2 });
        } else if (window.PathwebViews) {
          showView({ animate: true });
        }
        return;
      }
      if (node.data("chain")) {
        if (window.PathwebViews) PathwebViews.expandChains(cy);
        chainsOn = false;
        if ($("f-chains")) $("f-chains").checked = false;
        showView({ animate: true });
        return;
      }
      selectNode(node.id());
      if (window.PathwebViews) PathwebViews.highlight(cy, node.id());
      if (layoutName === "ego") focusNode(node.id(), node.data("label"));
    });
    cy.on("dbltap", "node", (ev) => {
      if (ev.target.data("chain")) return;
      focusNode(ev.target.id(), ev.target.data("label"));
    });
    cy.on("tap", (ev) => {
      if (ev.target === cy && window.PathwebViews) PathwebViews.clearHighlight(cy);
    });
    cy.on("tap", "edge", (ev) => {
      if (ev.target.data("possible") || ev.target.data("synthetic")) return;
      selectEdge(ev.target.data("edgeId"), ev.target.id());
    });
    cy.on("mouseover", "node", (ev) => ev.target.addClass("hover"));
    cy.on("mouseout", "node", (ev) => ev.target.removeClass("hover"));
    cy.on("zoom", syncLabels);
    window.addEventListener("resize", () => {
      if (!cy) return;
      clearTimeout(window._pathwebResize);
      window._pathwebResize = setTimeout(() => showView({ animate: false }), 150);
    });
    showView({ animate: cy.nodes().length < 500 });
    forceLayout = false;
  } else if (forceLayout || idKey !== cy.scratch("idKey")) {
    swapElements(elements, true);
    forceLayout = false;
  } else {
    cy.batch(() => {
      for (const el of elements) {
        const have = cy.getElementById(el.data.id);
        if (have.nonempty()) have.data(el.data);
      }
    });
  }
  cy.scratch("idKey", idKey);
  if (selection) {
    await loadSelection(false);
  }
}

let targetRows = [];
let liveSource = null;
const seenFeed = new Set();
let pendingHighlights = [];
let mergeTimer = null;

async function loadOrigins() {
  const sel = $("f-origin");
  if (!sel) return;
  const data = await api("/api/origins");
  const current = sel.value;
  const rows = data.origins || [];
  sel.innerHTML = '<option value="">all origins</option>' +
    rows.map((o) => `<option value="${o.id}">${escapeText(o.label)}</option>`).join("");
  if ([...sel.options].some((o) => o.value === current)) sel.value = current;
}

async function loadTargets() {
  const data = await api("/api/targets");
  targetRows = data.targets || [];
  const sel = $("f-target");
  const current = sel.value;
  const visible = targetRows.filter((t) => t.enabled && !t.archived);
  sel.innerHTML = '<option value="">all targets</option>' +
    visible.map((t) => `<option value="${escapeAttr(t.host)}">${escapeText(t.host)}</option>`).join("");
  if ([...sel.options].some((o) => o.value === current)) sel.value = current;
  renderTargets();
}

function fmtDur(sec) {
  const s = Math.max(0, Math.round(sec));
  const m = Math.floor(s / 60);
  const r = s % 60;
  if (m <= 0) return s + "s";
  return m + "m " + String(r).padStart(2, "0") + "s";
}

function targetState(t) {
  if (t.archived) return { cls: "archived", label: "archived" };
  if (t.status === "probing") return { cls: "probing", label: "probing now" };
  if (t.probe_requested) return { cls: "starting", label: "starting" };
  if (t.paused) return { cls: "paused", label: "paused" };
  if (!t.enabled) return { cls: "", label: "off" };
  if (t.next_probe_at_ms) {
    const sec = Math.round((t.next_probe_at_ms - Date.now()) / 1000);
    if (sec <= 0) return { cls: "starting", label: "due" };
    return { cls: "", label: "next " + fmtDur(sec) };
  }
  return { cls: "", label: "idle" };
}

function renderTargets() {
  const box = $("target-list");
  if (!box) return;
  if (!targetRows.length) {
    box.innerHTML = '<p class="note">No targets yet. Add a host above.</p>';
    return;
  }
  box.innerHTML = targetRows.map((t) => {
    const st = targetState(t);
    const proto = t.protocols || "protocols: default";
    const ip = t.ip_versions ? ("v" + String(t.ip_versions).replace(/,/g, "+v")) : "ip: default";
    const flows = t.flows == null ? "flows: default" : (t.flows + " flows");
    const ttl = t.max_ttl == null ? "ttl: default" : ("ttl " + t.max_ttl);
    const timeout = t.timeout_ms == null ? "timeout: default" : (t.timeout_ms + " ms");
    const err = t.last_error ? `<div class="err">${escapeText(t.last_error)}</div>` : "";
    const actions = t.archived ? "" : `
      <div class="actions">
        <button type="button" class="ghost" data-act="scan" data-host="${escapeAttr(t.host)}">Scan</button>
        <button type="button" class="ghost" data-act="${t.paused ? "resume" : "pause"}" data-host="${escapeAttr(t.host)}">${t.paused ? "Resume" : "Pause"}</button>
        <button type="button" class="ghost" data-act="edit" data-host="${escapeAttr(t.host)}">Edit</button>
        <button type="button" class="danger" data-act="delete" data-host="${escapeAttr(t.host)}">Delete</button>
      </div>`;
    return `<article class="target" data-host="${escapeAttr(t.host)}">
      <div class="top"><span class="host">${escapeText(t.host)}</span><span class="chip ${st.cls}">${escapeText(st.label)}</span></div>
      <div class="meta">${t.path_count} paths · every ${t.interval_secs}s · ${escapeText(proto)} · ${escapeText(ip)} · ${escapeText(flows)} · ${escapeText(ttl)} · ${escapeText(timeout)}</div>
      ${err}
      ${actions}
    </article>`;
  }).join("");
}

function closeDialog() {
  const dlg = $("dialog");
  dlg.hidden = true;
  dlg.innerHTML = "";
}

function openDelete(t) {
  const dlg = $("dialog");
  dlg.hidden = false;
  dlg.innerHTML = `
    <div class="card" role="dialog" aria-modal="true" aria-labelledby="dlg-title">
      <h2 id="dlg-title">Remove ${escapeText(t.host)}?</h2>
      <p>Keep leaves every path in the graph and stops probing. Purge deletes paths that only this host used. Hops that another target still uses stay.</p>
      <div class="dialog-actions">
        <button type="button" class="ghost" id="dlg-cancel">Cancel</button>
        <button type="button" class="ghost" id="dlg-keep">Keep history</button>
        <button type="button" class="danger" id="dlg-purge">Purge history</button>
      </div>
    </div>`;
  $("dlg-cancel").onclick = closeDialog;
  $("dlg-keep").onclick = () => removeTarget(t.host, false);
  $("dlg-purge").onclick = () => removeTarget(t.host, true);
}

async function removeTarget(host, purge) {
  await api("/api/targets/" + encodeURIComponent(host) + "?purge=" + (purge ? "true" : "false"), { method: "DELETE" });
  closeDialog();
  if ($("f-target").value === host) {
    $("f-target").value = "";
    forceLayout = true;
    await refresh();
  }
  await loadTargets();
}

function openEdit(t) {
  const dlg = $("dialog");
  dlg.hidden = false;
  const protocols = String(t.protocols || "").split(",").filter(Boolean);
  const versions = String(t.ip_versions || "").split(",").filter(Boolean);
  const on = (list, name) => (list.includes(name) ? "checked" : "");
  dlg.innerHTML = `
    <form class="card" id="edit-form" role="dialog" aria-modal="true" aria-labelledby="edit-title">
      <h2 id="edit-title">Edit ${escapeText(t.host)}</h2>
      <p>Blank override fields inherit the daemon config. The running daemon uses the new values on the next round.</p>
      <div class="fields">
        <label>Interval seconds
          <input name="interval_secs" type="number" min="5" max="86400" value="${t.interval_secs}" required>
        </label>
        <label>Flows
          <input name="flows" type="number" min="1" max="32" value="${t.flows == null ? "" : t.flows}" placeholder="default">
        </label>
        <label>Max TTL
          <input name="max_ttl" type="number" min="1" max="64" value="${t.max_ttl == null ? "" : t.max_ttl}" placeholder="default">
        </label>
        <label>Timeout ms
          <input name="timeout_ms" type="number" min="50" max="30000" value="${t.timeout_ms == null ? "" : t.timeout_ms}" placeholder="default">
        </label>
        <label>Protocols
          <span class="checks">
            <label><input type="checkbox" name="proto" value="udp" ${on(protocols, "udp")}>UDP</label>
            <label><input type="checkbox" name="proto" value="icmp" ${on(protocols, "icmp")}>ICMP</label>
            <label><input type="checkbox" name="proto" value="tcp" ${on(protocols, "tcp")}>TCP</label>
          </span>
        </label>
        <label>IP version
          <span class="checks">
            <label><input type="checkbox" name="ver" value="4" ${on(versions, "4")}>v4</label>
            <label><input type="checkbox" name="ver" value="6" ${on(versions, "6")}>v6</label>
          </span>
        </label>
      </div>
      <div class="dialog-actions">
        <button type="button" class="ghost" id="edit-cancel">Cancel</button>
        <button type="submit">Save</button>
      </div>
    </form>`;
  $("edit-cancel").onclick = closeDialog;
  $("edit-form").onsubmit = async (ev) => {
    ev.preventDefault();
    const form = ev.target;
    const protos = [...form.querySelectorAll('input[name="proto"]:checked')].map((el) => el.value);
    const vers = [...form.querySelectorAll('input[name="ver"]:checked')].map((el) => el.value);
    const num = (name) => {
      const raw = form.elements[name].value.trim();
      return raw === "" ? null : Number(raw);
    };
    try {
      await api("/api/targets/" + encodeURIComponent(t.host), {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          interval_secs: Number(form.elements.interval_secs.value),
          protocols: protos.join(","),
          ip_versions: vers.join(","),
          flows: num("flows"),
          max_ttl: num("max_ttl"),
          timeout_ms: num("timeout_ms"),
        }),
      });
      closeDialog();
      await loadTargets();
    } catch (err) {
      showErr(err);
    }
  };
}

function escapeText(s) {
  return String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
}
function escapeAttr(s) {
  return escapeText(s).replace(/"/g, "&quot;");
}

async function selectNode(id) {
  selection = { kind: "node", id: String(id) };
  await loadSelection(true);
}

async function selectEdge(edgeId, cyId) {
  const ele = cy.getElementById(String(cyId));
  const src = ele.source().data("label") || "?";
  const dst = ele.target().data("label") || "?";
  selection = {
    kind: "edge",
    id: String(edgeId),
    cyId: String(cyId),
    caption: `${src} → ${dst}`,
    stale: !!ele.data("stale"),
  };
  await loadSelection(true);
}

async function loadSelection(refitChart) {
  if (!selection) return;
  const { since, until } = windowParams();
  const bucket = $("f-bucket").value;
  if (selection.kind === "node") {
    const detail = await api("/api/nodes/" + selection.id);
    const report = await api(
      `/api/nodes/${selection.id}/latency?since_ms=${since}&until_ms=${until}&bucket_secs=${bucket}`
    );
    renderNode(detail.node, report);
  } else {
    const report = await api(
      `/api/edges/${selection.id}/latency?since_ms=${since}&until_ms=${until}&bucket_secs=${bucket}`
    );
    renderEdge(report);
  }
  if (refitChart) drawCandles($("chart"), lastBuckets);
}

function renderNode(n, report) {
  $("panel-empty").hidden = true;
  $("panel-body").hidden = false;
  const focusBtn = $("focus-node");
  if (focusBtn) {
    focusBtn.hidden = false;
    focusBtn.dataset.id = String(n.id);
    focusBtn.dataset.label = n.label || n.ip || "hop";
  }
  $("d-title").textContent = n.kind === "placeholder" ? "Unknown hop" : (n.label || n.ip || "hop");
  const bits = [];
  if (n.ip) bits.push(n.ip);
  if (n.kind === "placeholder") bits.push("no reply — placeholder, not a real router");
  if (n.kind === "local") bits.push("this host");
  $("d-sub").textContent = bits.join(" · ");
  const rows = [
    ["Kind", n.kind],
    ["Domain", (n.domains && n.domains.length) ? n.domains.join(", ") : "—"],
    ["Addresses", (n.members && n.members.length) ? n.members.join(", ") : "—"],
    ["TTL", ttlOf(n)],
    ["Column", columnOf(n)],
    ["PTR", n.ptr || "—"],
    ["ASN", n.asn ? "AS" + n.asn + (n.as_name ? " " + n.as_name : "") : "—"],
    ["Place", [n.city, n.country].filter(Boolean).join(", ") || "—"],
    ["Targets", (n.targets && n.targets.length) ? n.targets.join(", ") : "—"],
    ["First seen", ago(n.first_seen)],
    ["Last seen", ago(n.last_seen)],
  ];
  if (n.kind === "placeholder") {
    rows.push(["Maybe", possibleText(n)]);
  }
  $("d-facts").innerHTML = rows.map(([k, v]) => `<dt>${escapeText(k)}</dt><dd>${escapeText(v)}</dd>`).join("");
  renderStats(report.summary);
  lastBuckets = report.buckets || [];
  drawCandles($("chart"), lastBuckets);
  $("chart-caption").textContent = caption(report.summary);
}

function renderEdge(report) {
  $("panel-empty").hidden = true;
  $("panel-body").hidden = false;
  if ($("focus-node")) $("focus-node").hidden = true;
  $("d-title").textContent = (selection && selection.caption) || "Edge";
  $("d-sub").textContent = selection && selection.stale
    ? "Dashed: not seen recently. Round trip is to the hop this edge lands on."
    : "Round trip to the hop this edge lands on.";
  $("d-facts").innerHTML = "";
  renderStats(report.summary);
  lastBuckets = report.buckets || [];
  drawCandles($("chart"), lastBuckets);
  $("chart-caption").textContent = caption(report.summary);
}

function ttlOf(n) {
  const ele = window.cy && window.cy.getElementById(String(n.id));
  if (ele && ele.nonempty() && ele.data("min_ttl") != null && n.kind !== "local") {
    return String(ele.data("min_ttl"));
  }
  return "—";
}
function columnOf(n) {
  const ele = window.cy && window.cy.getElementById(String(n.id));
  if (ele && ele.nonempty() && ele.data("rank") != null) return String(ele.data("rank"));
  return "—";
}
function possibleText(n) {
  const notes = n.possible_same || [];
  if (!notes.length) return "—";
  return notes
    .map((p) => "possibly the same as the unknown hop on the path to " + p.target)
    .join("; ");
}

function applyPossible() {
  if (!cy) return;
  const on = $("f-possible") && $("f-possible").checked;
  cy.edges("[?possible]").style("display", on ? "element" : "none");
}

function renderStats(s) {
  const cells = [
    ["Min", fmtMs(s.min_us)],
    ["Avg", fmtMs(s.avg_us)],
    ["p90", fmtMs(s.p90_us)],
    ["Max", fmtMs(s.max_us)],
    ["Samples", String(s.samples)],
    ["Loss", fmtPct(s.loss_pct)],
  ];
  $("d-stats").innerHTML = cells
    .map(([k, v]) => `<div class="stat"><span>${k}</span><b>${escapeText(v)}</b></div>`)
    .join("");
}

function caption(s) {
  if (!s || (s.samples === 0 && s.losses === 0)) return "No probes in this window.";
  return "Wick is min–max. The body runs from average to p90. Grey marks under the axis are loss in that bucket.";
}

function drawCandles(canvas, buckets, attempt) {
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth || 0;
  const h = canvas.clientHeight || 190;
  // The panel is display:none until a hop is chosen, so the first draw can
  // see a zero width. Retry once the browser has laid the canvas out.
  if (w < 20 && (attempt || 0) < 6) {
    requestAnimationFrame(() => drawCandles(canvas, buckets, (attempt || 0) + 1));
    return;
  }
  canvas.width = Math.round(w * dpr);
  canvas.height = Math.round(h * dpr);
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  ctx.fillStyle = "#0d131b";
  ctx.fillRect(0, 0, w, h);
  if (!buckets.length) {
    ctx.fillStyle = "#93a0b4";
    ctx.font = "13px sans-serif";
    ctx.fillText("No samples in this window.", 12, 28);
    return;
  }
  const vals = [];
  for (const b of buckets) {
    if (b.min_us != null) vals.push(b.min_us);
    if (b.max_us != null) vals.push(b.max_us);
  }
  let lo = vals.length ? Math.min(...vals) : 0;
  let hi = vals.length ? Math.max(...vals) : 1;
  if (hi <= lo) { lo -= 1000; hi += 1000; }
  const pad = { l: 46, r: 10, t: 10, b: 22 };
  const lossStrip = 16;
  const plotH = h - pad.t - pad.b - lossStrip;
  const plotW = w - pad.l - pad.r;
  const yOf = (us) => pad.t + (1 - (us - lo) / (hi - lo)) * plotH;
  ctx.strokeStyle = "#243140";
  ctx.fillStyle = "#93a0b4";
  ctx.font = "10px ui-monospace, monospace";
  ctx.lineWidth = 1;
  for (let i = 0; i <= 3; i++) {
    const us = lo + ((hi - lo) * i) / 3;
    const y = yOf(us);
    ctx.beginPath();
    ctx.moveTo(pad.l, y);
    ctx.lineTo(w - pad.r, y);
    ctx.stroke();
    ctx.fillText(fmtMs(us).replace(" ms", ""), 4, y + 3);
  }
  const slot = plotW / buckets.length;
  buckets.forEach((b, i) => {
    const x = pad.l + slot * i + slot / 2;
    if (b.min_us != null && b.max_us != null) {
      ctx.strokeStyle = "#d5dbe6";
      ctx.beginPath();
      ctx.moveTo(x, yOf(b.min_us));
      ctx.lineTo(x, yOf(b.max_us));
      ctx.stroke();
      const a = b.avg_us == null ? b.min_us : b.avg_us;
      const p = b.p90_us == null ? a : b.p90_us;
      const top = yOf(Math.max(a, p));
      const bot = yOf(Math.min(a, p));
      const body = Math.max(2, bot - top);
      ctx.fillStyle = binColor((a || 0) / 1000);
      ctx.fillRect(x - Math.max(3, slot * 0.28), top, Math.max(6, slot * 0.56), body);
    }
    const total = (b.samples || 0) + (b.losses || 0);
    if (total > 0 && b.losses) {
      const lh = lossStrip * (b.losses / total);
      ctx.fillStyle = "#5c6b80";
      ctx.fillRect(x - 3, h - pad.b - lh, 6, lh);
    }
  });
  canvas._buckets = buckets;
  canvas._geom = { pad, slot, plotW, lo, hi };
}

function candleTip(ev) {
  const canvas = $("chart");
  const buckets = canvas._buckets || [];
  const geom = canvas._geom;
  let tip = $("tip");
  if (!geom || !buckets.length) {
    if (tip) tip.remove();
    return;
  }
  const rect = canvas.getBoundingClientRect();
  const x = ev.clientX - rect.left;
  const idx = Math.floor((x - geom.pad.l) / geom.slot);
  if (idx < 0 || idx >= buckets.length) {
    if (tip) tip.remove();
    return;
  }
  const b = buckets[idx];
  if (!tip) {
    tip = document.createElement("div");
    tip.id = "tip";
    document.body.appendChild(tip);
  }
  const when = new Date(b.start_ms).toLocaleString();
  tip.innerHTML =
    `${escapeText(when)}<br>min ${fmtMs(b.min_us)} · avg ${fmtMs(b.avg_us)}<br>` +
    `p90 ${fmtMs(b.p90_us)} · max ${fmtMs(b.max_us)}<br>` +
    `${b.samples} samples · ${b.losses} lost`;
  tip.style.left = Math.min(ev.clientX + 12, window.innerWidth - 200) + "px";
  tip.style.top = ev.clientY + 12 + "px";
}

function buildLegend() {
  const parts = BINS.map(
    (b) => `<span class="swatch"><i style="background:${b.color}"></i>${b.label}</span>`
  );
  parts.push('<span class="swatch"><i class="diamond"></i>unknown hop</span>');
  parts.push('<span class="swatch"><i class="stale"></i>not seen recently</span>');
  $("legend").innerHTML = parts.join("");
}

function feedKey(ev) {
  return [ev.ts_ms || "", ev.kind || "", ev.summary || ""].join("|");
}

function pushFeed(ev, newest) {
  const feed = $("feed");
  if (!feed || !ev) return;
  const key = feedKey(ev);
  if (seenFeed.has(key)) return;
  seenFeed.add(key);
  const row = document.createElement("div");
  row.className = "row" + (ev.kind === "hop_observed" ? " hop" : "");
  const when = new Date(ev.ts_ms || Date.now()).toLocaleTimeString();
  row.innerHTML = `<strong>${escapeText(when)}</strong> ${escapeText(ev.summary || ev.kind || "")}`;
  if (newest && feed.firstChild) feed.insertBefore(row, feed.firstChild);
  else feed.appendChild(row);
  while (feed.children.length > 80) feed.removeChild(feed.lastChild);
}

async function refreshEvents() {
  const feed = $("feed");
  if (!feed) return;
  try {
    const data = await api("/api/events?limit=40");
    const rows = data.events || [];
    feed.innerHTML = "";
    seenFeed.clear();
    if (!rows.length) {
      feed.innerHTML = '<div class="row">No activity yet. A probe round lists each hop here as it returns.</div>';
      return;
    }
    for (const ev of rows) pushFeed(ev, false);
  } catch (err) {
    feed.textContent = String(err.message || err);
  }
}

function scheduleMerge(highlight) {
  if (highlight) pendingHighlights.push(highlight);
  clearTimeout(mergeTimer);
  mergeTimer = setTimeout(() => {
    mergeGraph().catch(showErr);
  }, 60);
}

async function mergeGraph() {
  const highlights = pendingHighlights.splice(0);
  const { q } = windowParams();
  const graph = await api("/api/graph?" + q.toString());
  const elements = toElements(graph);
  if (!cy) {
    await refresh();
    return;
  }
  const seen = new Set(elements.map((el) => el.data.id));
  const appeared = [];
  cy.batch(() => {
    for (const el of elements) {
      const have = cy.getElementById(el.data.id);
      if (have.empty()) {
        const added = cy.add(el);
        appeared.push(added);
        if (added.isNode()) {
          const src = added.incomers("node").first();
          const at = src.nonempty() ? src.position() : { x: 48, y: 48 };
          added.position(at);
        }
      } else {
        have.data(el.data);
      }
    }
    cy.elements().forEach((el) => {
      if (el.data("synthetic") || el.data("chain")) return;
      if (!seen.has(el.id())) el.remove();
    });
  });
  appeared.forEach((el) => {
    el.addClass("fresh");
    el.animate({ style: { opacity: 0.95 } }, { duration: 240 });
  });
  cy.scratch("idKey", elements.map((e) => e.data.id).sort().join(","));
  $("empty").hidden = cy.elements().length > 0;
  syncLabels();
  applyPossible();
  for (const h of highlights) flash(h);
}

function flash(h) {
  if (!cy || !h) return;
  let els = cy.collection();
  if (h.node_id != null) els = els.union(cy.getElementById(String(h.node_id)));
  if (h.edge_id != null) els = els.union(cy.getElementById("e" + h.edge_id));
  if (h.ip) {
    cy.nodes().forEach((n) => {
      if (n.data("full") === h.ip || n.data("label") === h.ip) els = els.union(n);
    });
  }
  if (els.empty()) return;
  els.addClass("fresh");
  setTimeout(() => els.removeClass("fresh"), 2500);
}

function onLive(ev) {
  if (!ev || ev.kind === "resync") {
    scheduleMerge(null);
    refreshEvents().catch(() => {});
    loadTargets().catch(() => {});
    return;
  }
  pushFeed(ev, true);
  const graphKinds = {
    hop_observed: true,
    new_edge: true,
    placeholder_resolved: true,
    path_discovered: true,
    path_changed: true,
  };
  if (graphKinds[ev.kind]) {
    scheduleMerge({
      node_id: ev.node_id,
      edge_id: ev.edge_id,
      ip: ev.ip || null,
    });
  }
  const statusKinds = {
    probe_started: true,
    probe_completed: true,
    probe_failed: true,
    probe_requested: true,
    target_paused: true,
    target_resumed: true,
    target_updated: true,
    target_removed: true,
    path_discovered: true,
  };
  if (statusKinds[ev.kind] || ev.kind === "origin_changed") {
    loadTargets().catch(() => {});
    loadOrigins().catch(() => {});
  }
}

function connectLive() {
  if (liveSource) liveSource.close();
  const flag = $("live-flag");
  const es = new EventSource("/api/live");
  liveSource = es;
  es.onopen = () => {
    if (flag) {
      flag.textContent = "live";
      flag.className = "live";
    }
  };
  es.onmessage = (msg) => {
    let ev = null;
    try { ev = JSON.parse(msg.data); } catch (_err) { return; }
    onLive(ev);
  };
  es.onerror = () => {
    if (flag) {
      flag.textContent = "reconnecting";
      flag.className = "down";
    }
  };
}

async function boot() {
  buildLegend();
  try {
    const health = await api("/api/health");
    if (health.demo) {
      const banner = $("banner");
      banner.hidden = false;
      banner.textContent = "Demo mode. These paths are simulated (documentation addresses), so the graph can be explored without CAP_NET_RAW. A live daemon replaces them with real probes.";
    }
  } catch (err) {
    const feed = $("feed");
    if (feed) feed.textContent = String(err.message || err);
  }
  try {
    await loadOrigins();
    await loadTargets();
    await refresh();
    await refreshEvents();
  } catch (err) {
    $("empty").hidden = false;
    $("empty").textContent = String(err.message || err);
  }
  connectLive();
  pollTimer = setInterval(() => {
    loadTargets().catch(() => {});
    loadOrigins().catch(() => {});
  }, 1000);
  setInterval(() => {
    mergeGraph().catch(() => {});
  }, 8000);
}

function clearSelection() {
  selection = null;
  if (cy) cy.elements().unselect();
  if (window.PathwebViews && cy) PathwebViews.clearHighlight(cy);
  const focusBtn = $("focus-node");
  if (focusBtn) focusBtn.hidden = true;
  $("panel-body").hidden = true;
  $("panel-empty").hidden = false;
}

$("f-origin").addEventListener("change", () => {
  clearSelection();
  if (window.PathwebViews && cy) PathwebViews.clearHighlight(cy);
  forceLayout = true;
  refresh().catch(showErr);
});
$("f-target").addEventListener("change", () => {
  clearSelection();
  if (window.PathwebViews && cy) PathwebViews.clearHighlight(cy);
  forceLayout = true;
  refresh().catch(showErr);
});
$("f-ip").addEventListener("change", () => { clearSelection(); forceLayout = true; refresh().catch(showErr); });
$("f-proto").addEventListener("change", () => { clearSelection(); forceLayout = true; refresh().catch(showErr); });
$("f-window").addEventListener("change", () => { forceLayout = true; refresh().then(() => loadSelection(true)).catch(showErr); });
$("f-layout").addEventListener("change", () => {
  layoutName = $("f-layout").value;
  if (layoutName !== "ego") {
    crumbs = [];
    egoRoot = null;
  } else if (selection && selection.kind === "node") {
    egoRoot = selection.id;
  }
  renderCrumbs();
  if (cy) showView({ animate: true });
});
$("f-bucket").addEventListener("change", () => loadSelection(true).catch(showErr));
$("f-possible").addEventListener("change", applyPossible);
$("f-chains").addEventListener("change", () => {
  chainsOn = $("f-chains").checked;
  if (cy) showView({ animate: true });
});
$("f-fisheye").addEventListener("change", () => {
  if (cy && window.PathwebViews) PathwebViews.setFisheye(cy, $("f-fisheye").checked);
});
$("focus-node").addEventListener("click", () => {
  const btn = $("focus-node");
  if (btn.dataset.id) focusNode(btn.dataset.id, btn.dataset.label);
});
$("crumbs").addEventListener("click", (ev) => {
  const btn = ev.target.closest("button[data-crumb]");
  if (!btn) return;
  if (btn.dataset.crumb === "back") {
    crumbs.pop();
    const prev = crumbs[crumbs.length - 1];
    if (!prev) {
      layoutName = "layered";
      $("f-layout").value = "layered";
      egoRoot = null;
      renderCrumbs();
      showView({ animate: true });
      return;
    }
    egoRoot = prev.id;
    renderCrumbs();
    showView({ animate: true });
    return;
  }
  const idx = Number(btn.dataset.crumb);
  crumbs = crumbs.slice(0, idx + 1);
  egoRoot = crumbs[idx].id;
  renderCrumbs();
  showView({ animate: true });
});
$("relayout").addEventListener("click", () => {
  if (cy) showView({ animate: true });
});
$("chart").addEventListener("mousemove", candleTip);
$("chart").addEventListener("mouseleave", () => { const t = $("tip"); if (t) t.remove(); });

$("add-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const host = $("add-host").value.trim();
  const interval_secs = Number($("add-interval").value || 120);
  try {
    await api("/api/targets", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ host, interval_secs }),
    });
    $("add-host").value = "";
    await loadTargets();
    $("f-target").value = host;
    forceLayout = true;
    await refresh();
  } catch (err) {
    showErr(err);
  }
});

$("target-list").addEventListener("click", async (ev) => {
  const btn = ev.target.closest("button[data-act]");
  if (!btn) return;
  const host = btn.dataset.host;
  const act = btn.dataset.act;
  const row = targetRows.find((t) => t.host === host);
  try {
    if (act === "edit" && row) {
      openEdit(row);
      return;
    }
    if (act === "delete" && row) {
      openDelete(row);
      return;
    }
    if (act === "scan") {
      await api("/api/targets/" + encodeURIComponent(host) + "/scan", { method: "POST" });
    } else if (act === "pause") {
      await api("/api/targets/" + encodeURIComponent(host) + "/pause", { method: "POST" });
    } else if (act === "resume") {
      await api("/api/targets/" + encodeURIComponent(host) + "/resume", { method: "POST" });
    }
    await loadTargets();
  } catch (err) {
    showErr(err);
  }
});

function currentElements() {
  return cy.elements().map((el) => ({
    group: el.isNode() ? "nodes" : "edges",
    data: el.data(),
  }));
}

function showErr(err) {
  const feed = $("feed");
  if (feed) feed.textContent = String(err.message || err);
}

boot();

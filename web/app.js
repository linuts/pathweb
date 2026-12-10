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
let layoutName = "cose";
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
  if (kind === "local") return "#e2a23a";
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
  if (n.kind === "local") return n.label || "this host";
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
  return { q, since, until };
}

function families(graph) {
  const fam = new Map();
  for (const n of graph.nodes) {
    if (n.kind === "local") fam.set(n.id, "local");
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
  const nodes = graph.nodes.map((n) => ({
    group: "nodes",
    data: {
      id: String(n.id),
      label: shortLabel(n),
      full: n.label,
      kind: n.kind,
      color: rttColor(n.avg_rtt_us, n.kind),
      stale: !!n.stale,
      is_target: !!n.is_target,
      min_ttl: n.min_ttl,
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
    },
  }));
  return nodes.concat(edges);
}

function style() {
  return [
    {
      selector: "node",
      style: {
        "background-color": "data(color)",
        label: "data(label)",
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
      selector: 'node[kind = "local"]',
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
      selector: "node[?is_target], node[kind = 'local'], node[kind = 'placeholder'], node:selected, node.hover, node.labels-on",
      style: { "text-opacity": 1 },
    },
    {
      selector: "node[?stale]",
      style: { opacity: 0.55 },
    },
    {
      selector: "edge",
      style: {
        width: 3,
        "line-color": "data(color)",
        "target-arrow-color": "data(color)",
        "target-arrow-shape": "triangle",
        "curve-style": "bezier",
        opacity: 0.9,
        "arrow-scale": 0.7,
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
      selector: "edge:selected",
      style: { width: 4, opacity: 1, "line-color": "#f4f7fb", "target-arrow-color": "#f4f7fb" },
    },
    {
      selector: ":selected",
      style: { "border-width": 3, "border-color": "#f4f7fb", "border-style": "solid" },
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

function runLayout(elements) {
  if (!cy) return;
  cy.resize();
  const wrap = layoutName !== "layered";
  const { pos } = placeForViewport(elements, wrap);
  cy.layout({
    name: "preset",
    fit: false,
    animate: false,
    positions: (node) => pos[node.id()] || { x: 0, y: 0 },
  }).run();
  cy.fit(undefined, 48);
  const local = cy.nodes("[kind = 'local']");
  // A wide ECMP fan must not shrink the shared trunk to specks. Stay zoomed
  // in on this host and let the rest be a pan away.
  if (cy.zoom() < 0.8 && local.nonempty()) {
    cy.zoom(0.8);
    const rp = local.renderedPosition();
    cy.panBy({
      x: cy.width() * 0.18 - rp.x,
      y: cy.height() * 0.5 - rp.y,
    });
  }
  syncLabels();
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
    cy.on("tap", "node", (ev) => selectNode(ev.target.id()));
    cy.on("tap", "edge", (ev) => selectEdge(ev.target.data("edgeId"), ev.target.id()));
    cy.on("mouseover", "node", (ev) => ev.target.addClass("hover"));
    cy.on("mouseout", "node", (ev) => ev.target.removeClass("hover"));
    cy.on("zoom", syncLabels);
    window.addEventListener("resize", () => {
      if (!cy) return;
      runLayout(currentElements());
    });
    runLayout(elements);
    forceLayout = false;
  } else if (forceLayout || idKey !== cy.scratch("idKey")) {
    cy.elements().remove();
    cy.add(elements);
    runLayout(elements);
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

async function loadTargets() {
  const data = await api("/api/targets");
  const sel = $("f-target");
  const current = sel.value;
  const enabled = data.targets.filter((t) => t.enabled);
  sel.innerHTML = '<option value="">all targets</option>' +
    enabled.map((t) => `<option value="${escapeAttr(t.host)}">${escapeText(t.host)}</option>`).join("");
  if ([...sel.options].some((o) => o.value === current)) sel.value = current;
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
  $("d-title").textContent = n.kind === "placeholder" ? "Unknown hop" : (n.label || n.ip || "hop");
  const bits = [];
  if (n.ip) bits.push(n.ip);
  if (n.kind === "placeholder") bits.push("no reply — placeholder, not a real router");
  if (n.kind === "local") bits.push("this host");
  $("d-sub").textContent = bits.join(" · ");
  const rows = [
    ["Kind", n.kind],
    ["PTR", n.ptr || "—"],
    ["ASN", n.asn ? "AS" + n.asn + (n.as_name ? " " + n.as_name : "") : "—"],
    ["Place", [n.city, n.country].filter(Boolean).join(", ") || "—"],
    ["Targets", (n.targets && n.targets.length) ? n.targets.join(", ") : "—"],
    ["First seen", ago(n.first_seen)],
    ["Last seen", ago(n.last_seen)],
  ];
  $("d-facts").innerHTML = rows.map(([k, v]) => `<dt>${escapeText(k)}</dt><dd>${escapeText(v)}</dd>`).join("");
  renderStats(report.summary);
  lastBuckets = report.buckets || [];
  drawCandles($("chart"), lastBuckets);
  $("chart-caption").textContent = caption(report.summary);
}

function renderEdge(report) {
  $("panel-empty").hidden = true;
  $("panel-body").hidden = false;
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

async function refreshEvents() {
  const feed = $("feed");
  if (!feed) return;
  try {
    const data = await api("/api/events?limit=40");
    const rows = data.events || [];
    if (!rows.length) {
      feed.innerHTML = '<div class="row">No activity yet. A probe round will list each hop here.</div>';
      return;
    }
    feed.innerHTML = rows
      .map((e) => {
        const when = new Date(e.ts_ms).toLocaleTimeString();
        return `<div class="row"><strong>${escapeText(when)}</strong> ${escapeText(e.summary || e.kind)}</div>`;
      })
      .join("");
  } catch (err) {
    feed.textContent = String(err.message || err);
  }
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
    await loadTargets();
    await refresh();
    await refreshEvents();
  } catch (err) {
    $("empty").hidden = false;
    $("empty").textContent = String(err.message || err);
  }
  pollTimer = setInterval(() => {
    refresh().catch((err) => { const feed = $("feed"); if (feed) feed.textContent = String(err.message || err); });
    refreshEvents().catch(() => {});
  }, 5000);
}

function clearSelection() {
  selection = null;
  if (cy) cy.elements().unselect();
  $("panel-body").hidden = true;
  $("panel-empty").hidden = false;
}

$("f-target").addEventListener("change", () => { clearSelection(); forceLayout = true; refresh().catch(showErr); });
$("f-ip").addEventListener("change", () => { clearSelection(); forceLayout = true; refresh().catch(showErr); });
$("f-proto").addEventListener("change", () => { clearSelection(); forceLayout = true; refresh().catch(showErr); });
$("f-window").addEventListener("change", () => { forceLayout = true; refresh().then(() => loadSelection(true)).catch(showErr); });
$("f-layout").addEventListener("change", () => {
  layoutName = $("f-layout").value;
  forceLayout = true;
  refresh().catch(showErr);
});
$("f-bucket").addEventListener("change", () => loadSelection(true).catch(showErr));
$("relayout").addEventListener("click", () => {
  if (cy) runLayout(currentElements());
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

/* Views of one path graph.
 *
 * A view assigns positions. The page shell decides when to call one (a view
 * change, a filter, a focus). Register a new view with PathwebViews.register
 * and add an <option> in the layout menu; nothing else in the shell needs to
 * know how the positions are chosen.
 *
 * Layered draws the ranks computed by the server (longest path from the
 * origin, sinks aligned). It does not use minimum TTL, which pulls a router
 * into an early column and makes the longer path draw backwards. The web uses
 * fCoSE starting from those forward positions. Focus places predecessors to
 * the left of the selection and successors to the right, by hop distance.
 * The fisheye lens is not a view: it distorts the current positions and puts
 * them back.
 */
(function () {
  const views = new Map();

  function register(name, view) {
    views.set(name, view);
  }

  function motion(cy) {
    const n = cy.nodes().length;
    if (n > 1800) return { animate: false, animationDuration: 0 };
    if (n > 700) return { animate: true, animationDuration: 280 };
    return { animate: true, animationDuration: 560 };
  }

  function realEdges(cy) {
    return cy.edges().filter((e) => !e.data("possible") && !e.data("synthetic"));
  }

  function visibleEles(cy) {
    return cy.elements().filter((e) => {
      if (e.hasClass("chain-mid")) return false;
      return e.style("display") !== "none";
    });
  }

  function aspectRankDir(cy) {
    const box = cy.container().getBoundingClientRect();
    const w = box.width || 1;
    const h = box.height || 1;
    // A tall window flows downward so the extra height becomes more ranks.
    // A wide window flows across, and dagre stacks each rank vertically.
    return h > w * 1.08 ? "TB" : "LR";
  }

  function clearRouting(cy) {
    cy.edges("[?span]").remove();
    cy.nodes("[?dummy]").remove();
    cy.edges("[?spanned]").forEach((e) => {
      e.removeData("spanned");
      e.style("display", "element");
    });
  }

  // Order nodes inside a rank by the average position of their neighbors so
  // parallel paths cross less. Previous order is the tie break, which keeps a
  // second pass from shuffling nodes that already sat in a stable lane.
  function orderRanks(ranks, forward, backward) {
    const index = new Map();
    ranks.forEach((ids) => ids.forEach((id, i) => index.set(id, i)));
    const bary = (ids, adj) => {
      const scored = ids.map((id) => {
        const ns = adj.get(id) || [];
        if (!ns.length) return { id, key: index.get(id) || 0 };
        const avg = ns.reduce((sum, n) => sum + (index.get(n) || 0), 0) / ns.length;
        return { id, key: avg };
      });
      scored.sort((a, b) => a.key - b.key || String(a.id).localeCompare(String(b.id)));
      return scored.map((s) => s.id);
    };
    for (let pass = 0; pass < 4; pass++) {
      for (let r = 0; r < ranks.length; r++) {
        ranks[r] = bary(ranks[r], backward);
        ranks[r].forEach((id, i) => index.set(id, i));
      }
      for (let r = ranks.length - 1; r >= 0; r--) {
        ranks[r] = bary(ranks[r], forward);
        ranks[r].forEach((id, i) => index.set(id, i));
      }
    }
  }

  function placeByRank(cy, ctx, withDummies) {
    clearRouting(cy);
    const move = ctx.animate === false ? { animate: false, animationDuration: 0 } : motion(cy);
    const vertical = aspectRankDir(cy) === "TB";
    const nodes = cy.nodes().filter((n) => !n.data("dummy") && n.data("kind") !== "domain" && !n.hasClass("chain-mid") && n.style("display") !== "none");
    let maxRank = 0;
    nodes.forEach((n) => { maxRank = Math.max(maxRank, Number(n.data("rank") || 0)); });
    const lanes = new Map();
    nodes.forEach((n) => {
      const r = Number(n.data("rank") || 0);
      if (!lanes.has(r)) lanes.set(r, []);
      lanes.get(r).push(n.id());
    });
    lanes.forEach((ids) => {
      ids.sort((a, b) => {
        const pa = cy.getElementById(a).position();
        const pb = cy.getElementById(b).position();
        const d = (vertical ? pa.x - pb.x : pa.y - pb.y);
        if (Math.abs(d) > 1) return d;
        return String(a).localeCompare(String(b));
      });
    });
    const pullSiblings = (ids) => {
      const blocks = [];
      const seen = new Map();
      ids.forEach((id) => {
        const key = cy.getElementById(id).data("domain") || "";
        if (!seen.has(key)) {
          seen.set(key, []);
          blocks.push(key);
        }
        seen.get(key).push(id);
      });
      return blocks.flatMap((key) => seen.get(key));
    };
    const forward = new Map();
    const backward = new Map();
    const real = realEdges(cy).filter((e) => !e.data("feedback"));
    real.forEach((e) => {
      const a = e.source().id();
      const b = e.target().id();
      if (!forward.has(a)) forward.set(a, []);
      if (!backward.has(b)) backward.set(b, []);
      forward.get(a).push(b);
      backward.get(b).push(a);
    });
    const rankList = [];
    for (let r = 0; r <= maxRank; r++) rankList.push(lanes.get(r) || []);
    orderRanks(rankList, forward, backward);
    for (let r = 0; r < rankList.length; r++) rankList[r] = pullSiblings(rankList[r]);

    if (withDummies) {
      real.forEach((e) => {
        const s = Number(e.source().data("rank") || 0);
        const t = Number(e.target().data("rank") || 0);
        if (t <= s + 1) return;
        const span = t - s;
        let prev = e.source().id();
        for (let step = 1; step < span; step++) {
          const r = s + step;
          const id = "d" + e.id() + "-" + r;
          const srcLane = rankList[s] || [];
          const dstLane = rankList[t] || [];
          const srcAt = srcLane.indexOf(e.source().id());
          const dstAt = dstLane.indexOf(e.target().id());
          const frac = step / span;
          const slot = (srcAt < 0 ? 0 : srcAt) * (1 - frac) + (dstAt < 0 ? 0 : dstAt) * frac;
          if (!rankList[r]) rankList[r] = [];
          const at = Math.max(0, Math.min(rankList[r].length, Math.round(slot)));
          rankList[r].splice(at, 0, id);
          if (!forward.has(prev)) forward.set(prev, []);
          forward.get(prev).push(id);
          backward.set(id, [prev]);
          prev = id;
        }
      });
      orderRanks(rankList, forward, backward);
      for (let r = 0; r < rankList.length; r++) rankList[r] = pullSiblings(rankList[r]);
    }

    const gap = 118;
    const laneGap = Math.max(72, Math.min(130, (Math.max(cy.height(), cy.width()) - 80) / Math.max(2, maxLaneCount(rankList))));
    const pos = new Map();
    rankList.forEach((ids, r) => {
      ids.forEach((id, i) => {
        const along = r * gap;
        const across = (i - (ids.length - 1) / 2) * laneGap;
        pos.set(id, vertical ? { x: across, y: along } : { x: along, y: across });
      });
    });

    if (withDummies) {
      real.forEach((e) => {
        const s = Number(e.source().data("rank") || 0);
        const t = Number(e.target().data("rank") || 0);
        if (t <= s + 1) return;
        e.data("spanned", true);
        e.style("display", "none");
        let prev = e.source().id();
        for (let step = 1; step < t - s; step++) {
          const id = "d" + e.id() + "-" + (s + step);
          cy.add({
            group: "nodes",
            data: { id, dummy: true, rank: s + step, label: "", color: e.data("color") },
            position: pos.get(id),
          });
          cy.add({
            group: "edges",
            data: {
              id: id + "-e",
              source: prev,
              target: id,
              span: true,
              spanEnd: false,
              seen: e.data("seen") || 1,
              color: e.data("color"),
              possible: false,
              feedback: false,
            },
          });
          prev = id;
        }
        cy.add({
          group: "edges",
          data: {
            id: "d" + e.id() + "-end",
            source: prev,
            target: e.target().id(),
            span: true,
            spanEnd: true,
            seen: e.data("seen") || 1,
            color: e.data("color"),
            possible: false,
            feedback: false,
          },
        });
      });
    }

    return cy.nodes().layout({
      name: "preset",
      fit: true,
      padding: ctx.padding || 48,
      animate: move.animate,
      animationDuration: move.animationDuration,
      animationEasing: "ease-in-out-cubic",
      positions: (node) => pos.get(node.id()) || node.position(),
    });
  }

  function maxLaneCount(rankList) {
    let m = 1;
    rankList.forEach((ids) => { if (ids.length > m) m = ids.length; });
    return m;
  }

  register("layered", {
    label: "Layered",
    run(cy, ctx) {
      return placeByRank(cy, ctx, true);
    },
  });

  register("web", {
    label: "Web",
    run(cy, ctx) {
      const n = cy.nodes(":visible").length;
      const move = ctx.animate === false ? { animate: false, animationDuration: 0 } : motion(cy);
      // Start from the forward ranks so the force layout warps a left-to-right
      // picture instead of inventing backward edges from a random seed.
      placeByRank(cy, { animate: false, padding: ctx.padding }, false).run();
      const eles = visibleEles(cy);
      return eles.layout({
        name: "fcose",
        quality: n > 900 ? "draft" : "default",
        randomize: false,
        animate: move.animate,
        animationDuration: move.animationDuration,
        animationEasing: "ease-in-out-cubic",
        fit: true,
        padding: ctx.padding || 48,
        packComponents: true,
        nodeDimensionsIncludeLabels: true,
        nodeRepulsion: n > 500 ? 4500 : 8500,
        idealEdgeLength: (edge) => {
          const span = Math.max(1, Math.abs(Number(edge.target().data("rank") || 0) - Number(edge.source().data("rank") || 0)));
          const base = Number(edge.data("seen") || 1) > 3 ? 72 : 120;
          return base * span;
        },
        edgeElasticity: (edge) => (Number(edge.data("seen") || 1) > 3 ? 0.62 : 0.14),
        gravity: 0.22,
        gravityRange: 1.4,
        numIter: n > 900 ? 1400 : 2500,
      });
    },
  });

  function undirectedDistance(cy, rootId) {
    const adj = new Map();
    realEdges(cy).forEach((e) => {
      const a = e.source().id();
      const b = e.target().id();
      if (!adj.has(a)) adj.set(a, []);
      if (!adj.has(b)) adj.set(b, []);
      adj.get(a).push(b);
      adj.get(b).push(a);
    });
    const dist = new Map();
    if (!rootId) return dist;
    dist.set(rootId, 0);
    const q = [rootId];
    while (q.length) {
      const id = q.shift();
      const d = dist.get(id);
      for (const next of adj.get(id) || []) {
        if (dist.has(next)) continue;
        dist.set(next, d + 1);
        q.push(next);
      }
    }
    return dist;
  }

  function directedDistance(cy, rootId) {
    const out = new Map();
    const inn = new Map();
    realEdges(cy).filter((e) => !e.data("feedback")).forEach((e) => {
      const a = e.source().id();
      const b = e.target().id();
      if (!out.has(a)) out.set(a, []);
      if (!inn.has(b)) inn.set(b, []);
      out.get(a).push(b);
      inn.get(b).push(a);
    });
    const walk = (adj) => {
      const dist = new Map();
      if (!rootId) return dist;
      dist.set(rootId, 0);
      const q = [rootId];
      while (q.length) {
        const id = q.shift();
        const d = dist.get(id);
        for (const next of adj.get(id) || []) {
          if (dist.has(next)) continue;
          dist.set(next, d + 1);
          q.push(next);
        }
      }
      return dist;
    };
    return { down: walk(out), up: walk(inn) };
  }

  register("ego", {
    label: "Focus",
    run(cy, ctx) {
      clearRouting(cy);
      const move = ctx.animate === false ? { animate: false, animationDuration: 0 } : motion(cy);
      let root = ctx.root ? cy.getElementById(String(ctx.root)) : cy.collection();
      if (!root || root.empty()) root = cy.nodes("[kind = 'local'], [kind = 'origin']").first();
      if (!root || root.empty()) root = cy.nodes().first();
      const rootId = root && root.nonempty() ? root.id() : null;
      const { down, up } = directedDistance(cy, rootId);
      const bands = new Map();
      cy.nodes().filter((n) => !n.data("dummy")).forEach((n) => {
        let col = 0;
        if (n.id() === rootId) col = 0;
        else if (down.has(n.id()) && down.get(n.id()) > 0) col = down.get(n.id());
        else if (up.has(n.id()) && up.get(n.id()) > 0) col = -up.get(n.id());
        else col = 8;
        if (!bands.has(col)) bands.set(col, []);
        bands.get(col).push(n.id());
      });
      const pos = new Map();
      bands.forEach((ids, col) => {
        ids.sort();
        ids.forEach((id, i) => {
          pos.set(id, {
            x: col * 120,
            y: (i - (ids.length - 1) / 2) * 78,
          });
        });
      });
      return cy.nodes().layout({
        name: "preset",
        fit: true,
        padding: ctx.padding || 48,
        animate: move.animate,
        animationDuration: move.animationDuration,
        animationEasing: "ease-in-out-cubic",
        positions: (node) => pos.get(node.id()) || node.position(),
      });
    },
  });

  let basePos = null;
  let lensOn = false;
  let frame = 0;

  function snapshot(cy) {
    basePos = new Map();
    cy.nodes().forEach((n) => {
      const p = n.position();
      basePos.set(n.id(), { x: p.x, y: p.y });
    });
  }

  function distort(p, focus, radius, mag) {
    const dx = p.x - focus.x;
    const dy = p.y - focus.y;
    const d = Math.hypot(dx, dy);
    if (d === 0 || d >= radius) return p;
    const t = d / radius;
    const stretched = ((mag + 1) * t) / (mag * t + 1);
    const nd = stretched * radius;
    return { x: focus.x + (dx / d) * nd, y: focus.y + (dy / d) * nd };
  }

  function bindLens(cy) {
    const el = cy.container();
    if (el.dataset.lensBound) return;
    el.dataset.lensBound = "1";
    el.addEventListener("mousemove", (ev) => {
      if (!lensOn || !basePos) return;
      if (frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        const rect = el.getBoundingClientRect();
        const focus = {
          x: (ev.clientX - rect.left - cy.pan().x) / cy.zoom(),
          y: (ev.clientY - rect.top - cy.pan().y) / cy.zoom(),
        };
        const radius = 210 / Math.max(cy.zoom(), 0.25);
        cy.batch(() => {
          cy.nodes().forEach((n) => {
            const b = basePos.get(n.id());
            if (!b) return;
            n.position(distort(b, focus, radius, 3.2));
          });
        });
      });
    });
    el.addEventListener("mouseleave", () => {
      if (!lensOn || !basePos) return;
      restore(cy, true);
    });
  }

  function restore(cy, animate) {
    if (!basePos) return;
    const pos = basePos;
    cy.nodes().layout({
      name: "preset",
      fit: false,
      animate: !!animate,
      animationDuration: animate ? 220 : 0,
      positions: (node) => pos.get(node.id()) || node.position(),
    }).run();
  }

  function highlight(cy, id) {
    const root = cy.getElementById(String(id));
    if (!root || root.empty()) return;
    const out = new Map();
    const inn = new Map();
    realEdges(cy).forEach((e) => {
      const a = e.source().id();
      const b = e.target().id();
      if (!out.has(a)) out.set(a, []);
      if (!inn.has(b)) inn.set(b, []);
      out.get(a).push(b);
      inn.get(b).push(a);
    });
    const seen = new Set([root.id()]);
    const walk = (map) => {
      const q = [root.id()];
      while (q.length) {
        const cur = q.shift();
        for (const next of map.get(cur) || []) {
          if (seen.has(next)) continue;
          seen.add(next);
          q.push(next);
        }
      }
    };
    walk(out);
    walk(inn);
    cy.elements().addClass("dim");
    seen.forEach((nid) => cy.getElementById(nid).removeClass("dim"));
    cy.edges().forEach((e) => {
      if (seen.has(e.source().id()) && seen.has(e.target().id())) e.removeClass("dim");
    });
  }

  function clearHighlight(cy) {
    if (cy) cy.elements().removeClass("dim");
  }

  function expandChains(cy) {
    cy.nodes("[?chain]").remove();
    cy.edges("[?synthetic]").remove();
    cy.nodes(".chain-mid").removeClass("chain-mid").style("display", "element");
  }

  function collapseChains(cy) {
    expandChains(cy);
    const outs = new Map();
    const ins = new Map();
    realEdges(cy).forEach((e) => {
      const a = e.source().id();
      const b = e.target().id();
      if (!outs.has(a)) outs.set(a, []);
      if (!ins.has(b)) ins.set(b, []);
      outs.get(a).push(b);
      ins.get(b).push(a);
    });
    const collapsible = (id) => {
      const n = cy.getElementById(id);
      if (!n || n.empty()) return false;
      if (n.data("is_target") || n.data("kind") === "local" || n.data("kind") === "origin") return false;
      const o = outs.get(id) || [];
      const i = ins.get(id) || [];
      return o.length === 1 && i.length === 1 && o[0] !== i[0];
    };
    const seen = new Set();
    cy.nodes().forEach((n) => {
      const id = n.id();
      if (seen.has(id) || !collapsible(id)) return;
      let start = id;
      const guard = new Set();
      while (collapsible(start) && !guard.has(start)) {
        guard.add(start);
        const prev = ins.get(start)[0];
        if (!collapsible(prev)) break;
        start = prev;
      }
      const mids = [];
      let cur = start;
      const walkGuard = new Set();
      while (collapsible(cur) && !seen.has(cur) && !walkGuard.has(cur)) {
        walkGuard.add(cur);
        seen.add(cur);
        mids.push(cur);
        cur = outs.get(cur)[0];
      }
      if (mids.length < 3) {
        mids.forEach((mid) => seen.delete(mid));
        return;
      }
      const entry = ins.get(start)[0];
      const exit = cur;
      const cid = "chain-" + start + "-" + exit;
      cy.add({
        group: "nodes",
        data: {
          id: cid,
          label: mids.length + " hops",
          kind: "chain",
          chain: true,
          color: "#31445c",
          mids: mids.join(","),
        },
        position: cy.getElementById(mids[0]).position(),
      });
      mids.forEach((mid) => {
        cy.getElementById(mid).addClass("chain-mid").style("display", "none");
      });
      cy.add({
        group: "edges",
        data: { id: cid + "-in", source: entry, target: cid, synthetic: true, seen: 2, color: "#7d8aa0", possible: false },
      });
      cy.add({
        group: "edges",
        data: { id: cid + "-out", source: cid, target: exit, synthetic: true, seen: 2, color: "#7d8aa0", possible: false },
      });
    });
  }

  function run(cy, name, ctx) {
    ctx = ctx || {};
    if (lensOn) {
      lensOn = false;
      restore(cy, false);
    }
    const view = views.get(name) || views.get("layered");
    const done = () => {
      snapshot(cy);
      if (window.PathwebViews && PathwebViews.onSettled) PathwebViews.onSettled();
    };
    try {
      const layout = view.run(cy, ctx);
      layout.one("layoutstop", done);
      layout.run();
    } catch (err) {
      done();
    }
  }

  window.PathwebViews = {
    register,
    names() { return Array.from(views.keys()); },
    run,
    highlight,
    clearHighlight,
    collapseChains,
    expandChains,
    setFisheye(cy, on) {
      bindLens(cy);
      lensOn = !!on;
      if (!on) restore(cy, true);
      else snapshot(cy);
    },
    snapshot,
    onSettled: null,
  };
})();

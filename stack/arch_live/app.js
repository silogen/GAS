// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The arch_live page: draws the map server.mjs serves (or a snapshot carries)
// and moves each routed event along its hops. Text from the ledger is only
// ever set as textContent.

(() => {
  "use strict";

  const SVG = "http://www.w3.org/2000/svg";
  const $ = (id) => document.getElementById(id);
  const token = new URLSearchParams(location.search).get("t") || "";
  const snapshotEl = document.getElementById("snapshot");

  const FEED_MAX = 400;
  const KEEP_MAX = 5000;
  const HOP_MS = 260;
  const FLASH_MS = 900;
  const BACKLOG_ANIMATE = 12;

  const state = {
    map: null,
    nodes: new Map(),
    edges: new Map(),
    events: [],
    seen: new Set(),
    lastId: 0,
    sessions: new Set(),
    counts: new Map(),
    stats: { tool: 0, refused: 0, contained: 0, local: 0, frontier: 0, tokens: 0 },
    paused: false,
    live: false,
    selected: null,
    queue: [],
    running: 0,
    replaying: false,
  };

  const speed = () => Number($("speed").value) || 1;
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  };
  const svg = (tag, attrs = {}) => {
    const n = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    return n;
  };
  const clock = (t) => (t ? new Date(t * 1000).toLocaleTimeString([], { hour12: false }) : "--:--:--");

  // ---- map -------------------------------------------------------------------

  /** Where the line from a's centre to b's centre leaves a's box. */
  function border(a, b) {
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    if (!dx && !dy) return { x: a.x, y: a.y };
    const sx = dx ? a.w / 2 / Math.abs(dx) : Infinity;
    const sy = dy ? a.h / 2 / Math.abs(dy) : Infinity;
    const s = Math.min(sx, sy);
    return { x: a.x + dx * s, y: a.y + dy * s };
  }

  /** The label at the middle of a line's longest segment. */
  function edgeLabel(pts, text) {
    let best = 0;
    let len = -1;
    for (let i = 0; i < pts.length - 1; i += 1) {
      const d = Math.hypot(pts[i + 1].x - pts[i].x, pts[i + 1].y - pts[i].y);
      if (d > len) {
        len = d;
        best = i;
      }
    }
    const p = pts[best];
    const q = pts[best + 1];
    const t = svg("text", { x: (p.x + q.x) / 2, y: (p.y + q.y) / 2 - 4, class: "edge-label", "text-anchor": "middle" });
    t.textContent = text;
    return t;
  }

  function drawMap(map) {
    const root = $("map");
    root.replaceChildren();
    for (const g of map.groups) {
      const grp = svg("g", { class: "group" });
      grp.append(svg("rect", { x: g.x, y: g.y, width: g.w, height: g.h, rx: 14 }));
      const label = svg("text", { x: g.x + 12, y: g.y + g.h - 10 });
      label.textContent = g.label;
      grp.append(label);
      root.append(grp);
    }
    const defs = svg("defs");
    for (const [id, cls] of [["arrow", "arrow"], ["arrow-hot", "arrow hot"]]) {
      const m = svg("marker", { id, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" });
      m.append(svg("path", { d: "M0,1 L9,5 L0,9 z", class: cls }));
      defs.append(m);
    }
    root.append(defs);
    const byId = new Map(map.nodes.map((n) => [n.id, n]));
    const edgeLayer = svg("g");
    const labelLayer = svg("g");
    root.append(edgeLayer, labelLayer);
    for (const e of map.edges) {
      const a = byId.get(e.a);
      const b = byId.get(e.b);
      const via = (e.via || []).map(([x, y]) => ({ x, y }));
      const pts = [border(a, via[0] || b), ...via, border(b, via[via.length - 1] || a)];
      const line = svg("polyline", { points: pts.map((p) => `${p.x},${p.y}`).join(" "), class: `edge ${e.kind}`, "marker-end": "url(#arrow)" });
      const title = svg("title");
      title.textContent = `${a.label} → ${b.label}: ${e.label}`;
      line.append(title);
      edgeLayer.append(line);
      if (e.label) labelLayer.append(edgeLabel(pts, e.label));
      state.edges.set(`${e.a}>${e.b}`, { line, pts, forward: true });
      state.edges.set(`${e.b}>${e.a}`, { line, pts: [...pts].reverse(), forward: false });
    }
    for (const n of map.nodes) {
      const g = svg("g", { class: "node", transform: `translate(${n.x - n.w / 2},${n.y - n.h / 2})`, tabindex: 0 });
      g.append(svg("rect", { width: n.w, height: n.h, rx: 9 }));
      const name = svg("text", { x: 12, y: 22, class: "name" });
      name.textContent = n.label;
      const sub = svg("text", { x: 12, y: 40, class: "sub" });
      sub.textContent = n.sub;
      const badge = svg("text", { x: n.w - 10, y: 22, class: "badge", "text-anchor": "end" });
      g.append(name, sub, badge);
      const title = svg("title");
      title.textContent = n.about;
      g.append(title);
      g.addEventListener("click", () => selectNode(n.id));
      g.addEventListener("keydown", (ev) => ev.key === "Enter" && selectNode(n.id));
      root.append(g);
      state.nodes.set(n.id, { ...n, g, badge, timer: 0 });
    }
    root.append(svg("g", { id: "packets" }));
    const legend = $("legend");
    legend.replaceChildren();
    for (const s of map.status) {
      const item = el("span", null, s);
      const dot = el("i", `st-${s}`);
      item.prepend(dot);
      legend.append(item);
    }
    legend.append(
      el("span", "key", "A → B: A asks B"),
      el("span", "key", "● request  ○ answer"),
      el("span", "key", "dashed: copy or sample"),
    );
  }

  function flashNode(id, status) {
    const n = state.nodes.get(id);
    if (!n) return;
    n.g.classList.remove(...[...n.g.classList].filter((c) => c.startsWith("hot-")));
    n.g.classList.add(`hot-${status}`);
    clearTimeout(n.timer);
    n.timer = setTimeout(() => n.g.classList.remove(`hot-${status}`), FLASH_MS / speed());
  }

  function bump(id, status) {
    const c = state.counts.get(id) || { total: 0 };
    c.total += 1;
    c[status] = (c[status] || 0) + 1;
    state.counts.set(id, c);
    const n = state.nodes.get(id);
    if (n) n.badge.textContent = String(c.total);
  }

  /** Move one packet along an edge; resolves when it arrives. */
  function travel(from, to, status) {
    const e = state.edges.get(`${from}>${to}`);
    if (!e) return Promise.resolve();
    const dot = svg("circle", { r: 5, class: `packet st-${status}${e.forward ? "" : " reply"}` });
    $("packets").append(dot);
    e.line.classList.add("hot");
    e.line.setAttribute("marker-end", "url(#arrow-hot)");
    const seg = e.pts.slice(1).map((q, i) => Math.hypot(q.x - e.pts[i].x, q.y - e.pts[i].y));
    const total = seg.reduce((s, d) => s + d, 0) || 1;
    const dur = (HOP_MS * Math.max(1, total / 260)) / speed();
    const start = performance.now();
    const at = (k) => {
      let d = k * total;
      for (let i = 0; i < seg.length; i += 1) {
        if (d <= seg[i] || i === seg.length - 1) {
          const f = seg[i] ? Math.min(1, d / seg[i]) : 1;
          const p = e.pts[i];
          const q = e.pts[i + 1];
          return { x: p.x + (q.x - p.x) * f, y: p.y + (q.y - p.y) * f };
        }
        d -= seg[i];
      }
      return e.pts[e.pts.length - 1];
    };
    return new Promise((resolve) => {
      const step = (now) => {
        const k = Math.min(1, (now - start) / dur);
        const p = at(k);
        dot.setAttribute("cx", p.x);
        dot.setAttribute("cy", p.y);
        if (k < 1) return requestAnimationFrame(step);
        dot.remove();
        setTimeout(() => {
          e.line.classList.remove("hot");
          e.line.setAttribute("marker-end", "url(#arrow)");
        }, 400);
        resolve();
      };
      requestAnimationFrame(step);
    });
  }

  async function animate(ev) {
    let first = true;
    for (const [from, to] of ev.hops) {
      if (first) flashNode(from, ev.status);
      first = false;
      await travel(from, to, ev.status);
      flashNode(to, ev.status);
    }
    flashNode("ledger", ev.status === "info" ? "info" : ev.status);
  }

  /** Animate queued events, a few at a time; a long queue only flashes. */
  function pump() {
    while (state.queue.length && state.running < 4) {
      const ev = state.queue.shift();
      if (state.queue.length > 40) {
        for (const [, to] of ev.hops) flashNode(to, ev.status);
        continue;
      }
      state.running += 1;
      animate(ev).finally(() => {
        state.running -= 1;
        pump();
      });
    }
  }

  // ---- events ----------------------------------------------------------------

  const touched = (ev) => new Set([...ev.hops.flat(), "ledger"]);
  const visible = (ev) => (!$("session").value || ev.session === $("session").value) && !($("quiet").checked && ev.status === "info");

  function account(ev) {
    for (const id of touched(ev)) bump(id, ev.status);
    if (ev.event === "axis.toolcall") state.stats.tool += 1;
    if (ev.status === "refused") state.stats.refused += 1;
    if (ev.status === "contained") state.stats.contained += 1;
    if (ev.event === "llm.request" && ev.status !== "refused") {
      if (ev.detail.tier === "frontier" || ev.detail.tier === "responses") state.stats.frontier += 1;
      else state.stats.local += 1;
      state.stats.tokens += (ev.detail.in || 0) + (ev.detail.out || 0);
    }
    if (ev.session && !state.sessions.has(ev.session)) {
      state.sessions.add(ev.session);
      const opt = el("option", null, ev.session);
      opt.value = ev.session;
      $("session").append(opt);
    }
  }

  function renderStats() {
    const s = state.stats;
    const box = $("stats");
    box.replaceChildren();
    for (const [k, label, v] of [
      ["tool", "tool calls", s.tool],
      ["refused", "refused", s.refused],
      ["contained", "contained", s.contained],
      ["local", "local", s.local],
      ["frontier", "frontier", s.frontier],
      ["tokens", "tokens", s.tokens.toLocaleString()],
    ]) {
      const item = el("span", `stat-${k}`, ` ${label}`);
      item.prepend(el("b", null, String(v)));
      box.append(item);
    }
  }

  function feedRow(ev, fresh) {
    const row = el("div", `row${fresh ? " new" : ""}`);
    row.append(el("span", "t", clock(ev.time)), el("span", `d st-${ev.status}`));
    const body = el("span", "l");
    body.append(el("div", "l", ev.label), el("div", "e", ev.event));
    row.append(body);
    row.title = [ev.event, ev.session && `session ${ev.session}`, ev.trace && `trace ${ev.trace}`, ev.lease && `lease ${ev.lease}`, ...Object.entries(ev.detail).filter(([, v]) => v != null).map(([k, v]) => `${k}: ${v}`)]
      .filter(Boolean)
      .join("\n");
    row.addEventListener("click", () => {
      state.queue.push(ev);
      pump();
    });
    return row;
  }

  function addToFeed(ev, fresh) {
    if (!visible(ev)) return;
    const feed = $("feed");
    feed.prepend(feedRow(ev, fresh));
    while (feed.childElementCount > FEED_MAX) feed.lastChild.remove();
  }

  function refeed() {
    const feed = $("feed");
    feed.replaceChildren();
    const shown = state.events.filter(visible).slice(-FEED_MAX);
    for (const ev of shown) feed.prepend(feedRow(ev, false));
    renderTurns();
    if (state.selected) selectNode(state.selected);
  }

  function ingest(ev, { animateIt }) {
    if (ev.id != null) {
      if (state.seen.has(ev.id)) return;
      state.seen.add(ev.id);
      state.lastId = Math.max(state.lastId, ev.id);
    }
    state.events.push(ev);
    if (state.events.length > KEEP_MAX) {
      const old = state.events.shift();
      state.seen.delete(old.id);
    }
    account(ev);
    addToFeed(ev, animateIt);
    if (animateIt && !state.paused && !state.replaying && visible(ev)) {
      state.queue.push(ev);
      pump();
    }
  }

  // ---- turns -----------------------------------------------------------------

  function turnsOf(events) {
    const turns = new Map();
    for (const ev of events) {
      const key = ev.trace || (ev.session && ev.turn != null ? `${ev.session}#${ev.turn}` : null);
      if (!key) continue;
      let t = turns.get(key);
      if (!t) {
        t = { key, session: ev.session, turn: ev.turn, start: ev.time, end: ev.time, events: [], tool: 0, model: 0, refused: 0, envelope: null };
        turns.set(key, t);
      }
      t.events.push(ev);
      t.end = ev.time ?? t.end;
      if (ev.turn != null && t.turn == null) t.turn = ev.turn;
      if (ev.event === "axis.toolcall") t.tool += 1;
      if (ev.event === "llm.request") t.model += 1;
      if (ev.status === "refused") t.refused += 1;
      if (ev.event === "llm.turn_classified") t.envelope = ev.detail.envelope;
    }
    return [...turns.values()].reverse();
  }

  function renderTurns() {
    const box = $("turns");
    box.replaceChildren();
    const turns = turnsOf(state.events.filter(visible)).slice(0, 200);
    if (!turns.length) box.append(el("p", "hint", "No turns yet. A turn shows once its events carry a trace_id."));
    for (const t of turns) {
      const item = el("div", "turn");
      const head = el("div", "h");
      head.append(el("span", null, `turn ${t.turn ?? "?"}${t.envelope ? ` · ${t.envelope}` : ""}`), el("span", "c", clock(t.start)));
      const counts = el("div", "c", `${t.model} model · ${t.tool} tool · ${t.refused} refused · ${t.events.length} events`);
      const who = el("div", "c", t.session || "");
      item.append(head, counts, who);
      item.title = "Replay this turn";
      item.addEventListener("click", () => replay(t.events));
      box.append(item);
    }
  }

  // ---- component detail ------------------------------------------------------

  function selectNode(id) {
    state.selected = id;
    for (const n of state.nodes.values()) n.g.classList.toggle("sel", n.id === id);
    const n = state.nodes.get(id);
    const box = $("node");
    box.replaceChildren();
    const d = el("div", "detail");
    d.append(el("h3", null, n.label), el("p", null, n.about));
    const c = state.counts.get(id) || { total: 0 };
    const counts = el("div", "counts");
    counts.append(el("span", null, `${c.total} events`));
    for (const s of state.map.status) if (c[s]) {
      const item = el("span", null, ` ${c[s]} ${s}`);
      item.prepend(el("i", `st-${s}`));
      counts.append(item);
    }
    d.append(counts);
    const label = (nid) => state.nodes.get(nid)?.label ?? nid;
    const calls = state.map.edges.filter((e) => e.a === id);
    const calledBy = state.map.edges.filter((e) => e.b === id);
    if (calls.length) {
      d.append(el("p", null, "Asks"));
      for (const e of calls) d.append(el("div", "rel", `→ ${label(e.b)}: ${e.label}`));
    }
    if (calledBy.length) {
      d.append(el("p", null, "Asked by"));
      for (const e of calledBy) d.append(el("div", "rel", `← ${label(e.a)}: ${e.label}`));
    }
    if (n.src.length) {
      d.append(el("p", null, "Source"));
      for (const s of n.src) d.append(el("code", null, `stack/${s}`));
    }
    d.append(el("p", null, "Recent"));
    box.append(d);
    const recent = state.events.filter((ev) => visible(ev) && touched(ev).has(id)).slice(-25).reverse();
    for (const ev of recent) box.append(feedRow(ev, false));
    showTab("node");
  }

  // ---- replay ----------------------------------------------------------------

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  async function replay(events) {
    if (!events.length) return;
    state.replaying = true;
    state.queue.length = 0;
    $("mode").textContent = `replaying ${events.length} events`;
    let prev = events[0].time;
    for (const ev of events) {
      if (!state.replaying) break;
      const gap = ev.time && prev ? Math.min(1.2, Math.max(0, ev.time - prev)) * 1000 : 150;
      prev = ev.time ?? prev;
      await sleep(Math.max(120, gap) / speed());
      animate(ev);
    }
    state.replaying = false;
    $("mode").textContent = state.live ? "" : $("mode").textContent;
  }

  // ---- wiring ----------------------------------------------------------------

  function showTab(name) {
    for (const b of document.querySelectorAll("nav button")) b.classList.toggle("on", b.dataset.tab === name);
    for (const t of document.querySelectorAll(".tab")) t.classList.toggle("on", t.id === name);
    if (name === "turns") renderTurns();
  }

  function setConn(text, cls) {
    const c = $("conn");
    c.textContent = text;
    c.className = `pill ${cls || ""}`;
  }

  function connect() {
    const es = new EventSource(`events?t=${encodeURIComponent(token)}`);
    let backlog = [];
    let inBacklog = true;
    es.addEventListener("status", (m) => {
      const s = JSON.parse(m.data);
      $("source").textContent = s.ledger + (s.readable ? "" : " (waiting for the ledger)");
      setConn(s.readable ? "live" : "no ledger", s.readable ? "live" : "down");
    });
    es.addEventListener("live", () => {
      inBacklog = false;
      for (const ev of backlog) ingest(ev, { animateIt: false });
      for (const ev of backlog.slice(-BACKLOG_ANIMATE)) {
        state.queue.push(ev);
      }
      backlog = [];
      pump();
      renderStats();
      state.live = true;
    });
    es.onmessage = (m) => {
      const ev = JSON.parse(m.data);
      if (inBacklog) backlog.push(ev);
      else {
        ingest(ev, { animateIt: true });
        renderStats();
      }
    };
    es.onerror = () => {
      setConn("reconnecting", "down");
      inBacklog = true;
      backlog = [];
    };
  }

  async function start() {
    let map;
    if (snapshotEl) {
      map = JSON.parse(snapshotEl.textContent);
    } else {
      const res = await fetch(`map.json?t=${encodeURIComponent(token)}`);
      if (!res.ok) {
        setConn(res.status === 401 ? "token missing — open the URL server.mjs printed" : `error ${res.status}`, "down");
        return;
      }
      map = await res.json();
      $("source").textContent = map.ledger;
    }
    state.map = map;
    drawMap(map);
    renderStats();

    for (const b of document.querySelectorAll("nav button")) b.addEventListener("click", () => showTab(b.dataset.tab));
    $("session").addEventListener("change", refeed);
    $("quiet").addEventListener("change", refeed);
    $("pause").addEventListener("click", () => {
      state.paused = !state.paused;
      state.queue.length = 0;
      $("pause").textContent = state.paused ? "Resume" : "Pause";
    });
    $("replay").addEventListener("click", () => {
      if (state.replaying) {
        state.replaying = false;
        return;
      }
      const shown = state.events.filter(visible);
      replay(shown.slice(-150));
    });

    if (map.snapshot) {
      setConn("snapshot", "snap");
      $("source").textContent = `snapshot taken ${new Date(map.snapshot.taken * 1000).toLocaleString()}`;
      for (const ev of map.snapshot.events) ingest(ev, { animateIt: false });
      renderStats();
      $("mode").textContent = `${map.snapshot.events.length} events · press Replay`;
      return;
    }
    connect();
  }

  start().catch((e) => setConn(`error: ${e.message}`, "down"));
})();

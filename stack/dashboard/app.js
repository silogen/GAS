// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The dashboard page. Every value from the ledger is set as text, never as markup.

const token = new URLSearchParams(location.search).get("t") ?? "";
const REFRESH_MS = 10_000;
let selected = null;

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "onclick") node.addEventListener("click", v);
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c != null && c !== false) node.append(c instanceof Node ? c : String(c));
  return node;
}

async function api(path, params = {}) {
  const q = new URLSearchParams({ ...params, t: token });
  const res = await fetch(`${path}?${q}`);
  if (!res.ok) throw new Error(`${res.status} ${await res.text()}`);
  return res.json();
}

const pad = (n) => String(n).padStart(2, "0");
function clock(t, withDate = false) {
  if (t == null) return "?";
  const d = new Date(t * 1000);
  const hm = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return withDate ? `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${hm}` : hm;
}
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : /(s|sh|ch)$/.test(w) ? "es" : "s"}`;
const hint = (p) => (p.answered_by === "you" ? `gas ask show ${p.approval_id}` : `gas approve show ${p.approval_id}`);

function renderList(data) {
  document.getElementById("who").textContent = data.user ? `sessions of ${data.user}` : "every user's sessions";
  document.getElementById("fresh").textContent = !data.readable
    ? `cannot read ${data.ledger} yet`
    : data.snapshot_at
      ? `snapshot taken ${clock(data.snapshot_at, true)} (refreshed after the broker's checkpoints)`
      : `ledger ${data.ledger}`;

  const waiting = document.getElementById("waiting");
  const pending = document.getElementById("pending");
  pending.replaceChildren(
    ...data.pending.map((p) =>
      el("li", {}, el("span", { class: "badge held" }, "waiting"), ` ${p.what}, turn ${p.turn ?? "?"} of `,
        el("a", { href: "#", onclick: (e) => { e.preventDefault(); select(p.session); } }, p.session),
        `: ${p.answered_by === "you" ? "yours to decide" : "for an approver"} `, el("code", {}, hint(p)))),
  );
  waiting.hidden = data.pending.length === 0;

  const list = document.getElementById("sessions");
  list.replaceChildren(
    ...(data.sessions.length ? data.sessions : []).map((s) =>
      el("li", { class: s.session === selected ? "on" : "", onclick: () => select(s.session) },
        el("div", { class: "id" }, s.session),
        el("div", { class: "meta" }, `${clock(s.started, true)} · ${s.user ?? "?"}`),
        el("div", { class: "meta" }, `${plural(s.turns, "turn")}, ${plural(s.commands, "command")}`,
          s.stopped ? el("span", { class: "badge refused" }, `${s.stopped} stopped`) : null,
          s.ended ? null : el("span", { class: "badge open" }, "open")))),
  );
  if (!data.sessions.length) list.append(el("li", { class: "hint" }, "No sessions yet."));
}

const LABEL = { ok: "ok", failed: "failed", contained: "contained", timeout: "timed out", refused: "refused", held: "held" };

function step(s) {
  if (s.kind === "command") {
    const details = [s.why, s.ms != null && !["refused", "held"].includes(s.status) ? `${s.ms} ms` : null].filter(Boolean).join(", ");
    return el("tr", {}, el("td", {}, clock(s.time)), el("td", {}, el("span", { class: `badge ${s.status}` }, LABEL[s.status] ?? s.status)),
      el("td", {}, el("code", {}, s.command), s.leaves ? el("span", { class: "badge leaves" }, s.leaves) : null), el("td", { class: "why" }, details));
  }
  if (s.kind === "approval") {
    const answer = s.decision ? `${s.decision}${s.approver ? ` by ${s.approver}` : ""}` : `waiting for ${s.answered_by}`;
    return el("tr", { class: "approval" }, el("td", {}, clock(s.time)), el("td", {}, el("span", { class: `badge ${s.decision ? "ok" : "held"}` }, "approval")),
      el("td", {}, `${s.what}${s.reason ? `, because ${s.reason}` : ""}: ${answer}`), el("td", { class: "why" }, s.approval_id));
  }
  const text = s.kind === "taint" ? `tainted by a ${s.tool ?? "tool"} result${s.reasons?.length ? ` (${s.reasons.join(", ")})` : ""}`
    : s.kind === "taint_cleared" ? `taint lifted by ${s.by ?? "an approver"}`
      : s.kind === "stop" ? `stopped by ${s.approver ?? "an approver"}` : s.kind;
  return el("tr", { class: s.kind }, el("td", {}, clock(s.time)), el("td", {}, el("span", { class: `badge ${s.kind === "taint_cleared" ? "ok" : "refused"}` }, s.kind.replace("_", " "))), el("td", { colspan: "2" }, text));
}

function renderStory(st) {
  const c = st.counts;
  const head = el("div", { class: "head" },
    el("h2", {}, st.session),
    el("p", {}, `${st.user ?? "unknown user"}${st.user_source && st.user_source !== "kernel" ? ` (${st.user_source})` : ""} · started ${clock(st.started ?? st.last, true)} · ${st.ended != null ? `ended ${clock(st.ended)}` : `open, last event ${clock(st.last)}`}`),
    el("p", { class: "chips" },
      el("span", {}, plural(c.turns, "turn")), el("span", {}, plural(c.commands, "command")),
      c.refused ? el("span", { class: "badge refused" }, `${c.refused} refused`) : null,
      c.held ? el("span", { class: "badge held" }, `${c.held} held`) : null,
      c.failed ? el("span", { class: "badge failed" }, `${c.failed} failed`) : null,
      el("span", {}, plural(c.model_calls, "model call")),
      c.exports ? el("span", {}, plural(c.exports, "export")) : null,
      c.pushes ? el("span", {}, plural(c.pushes, "push")) : null));
  const turns = st.turns.map((t) => {
    const m = t.model;
    const title = t.turn == null ? "Before the first prompt" : `Turn ${t.turn} · ${clock(t.time)} · ${[t.category, t.envelope && `(${t.envelope})`].filter(Boolean).join(" ") || "unclassified"}`;
    return el("section", { class: "turn" },
      el("h3", {}, title, t.approval === "require_approval" ? el("span", { class: "badge held" }, "needs approval") : null),
      m.calls ? el("p", { class: "model" }, `${plural(m.calls, "model call")} (${m.local} local, ${m.frontier} frontier${m.refused ? `, ${m.refused} refused` : ""}), ${m.input_tokens} in / ${m.output_tokens} out tokens`) : null,
      t.steps.length ? el("table", {}, el("tbody", {}, ...t.steps.map(step))) : el("p", { class: "hint" }, "No commands."));
  });
  document.getElementById("story").replaceChildren(head, ...turns);
}

async function select(id) {
  selected = id;
  try {
    renderStory(await api("/api/session", { id }));
  } catch (e) {
    document.getElementById("story").replaceChildren(el("p", { class: "hint" }, `Cannot show ${id}: ${e.message}`));
  }
  for (const li of document.querySelectorAll("#sessions li")) li.classList.toggle("on", li.querySelector(".id")?.textContent === id);
}

async function refresh() {
  try {
    renderList(await api("/api/sessions"));
    if (selected) await select(selected);
  } catch (e) {
    document.getElementById("fresh").textContent = `cannot reach the dashboard: ${e.message}`;
  }
}

refresh();
setInterval(refresh, REFRESH_MS);

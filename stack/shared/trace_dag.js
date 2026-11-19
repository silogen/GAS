// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// An agent's whole trace as one directed acyclic graph, joined by the ledger's
// keys (TELEMETRY_CONTRACT.md §8.1), never by row order: a session opens its
// first turn and each turn the next; a turn's prompt opens a model request; a
// request asks for calls (llm.request.result.tool_use_ids); a call returns a
// result (llm.ingress under the same id); the result feeds the request it
// arrived in (request_seq); a delegate call starts a subagent's session, whose
// turns hang under it; a result a later call cited (admission.evidence, kind
// ingress) points at that call. A row no key places hangs off its turn or its
// session, marked `loose`, so everything the ledger holds is in the graph.
// Where the rows carry them, the OpenTelemetry spans say the same thing (a
// call's parent_span_id is the request that asked for it, a result's is its
// call, a request links to the results it carried, a subagent's session to the
// row that started it); `spans` counts the edges they confirm and names the
// ones they contradict. Reads `events` only.
//
// Around the turns, the session's lifecycle: its end, the earlier session of
// the same work it continues (a resume binds the same root lease), a
// subagent's end answering the call that delegated to it, and the effects that
// land after a turn (files sent out of the work, what landed in the checkout,
// a lease's files synced back). And the authority layer (trace_layers.js):
// approvals, the revoke that ended a turn or a lease whose grant changed and
// the calls it then stopped, and taint with what caused it (a result, or
// project memory). Authority nodes point at the work, never the reverse, so
// selectLayers(dag, ["work"]) is still the whole of the work.

const AUTHORITY = [
  "axis.turn_end", "axis.authority.changed", "axis.authority.carried", "axis.taint",
  "axis.approval.pending", "axis.approval.decided", "axis.approval.carried", "axis.approval.stop",
];
const EFFECTS = ["axis.project_out", "axis.project_landed", "axis.sandbox_release"];
const EVENTS = [
  "axis.session_start", "llm.session_start", "llm.turn_classified", "llm.request", "llm.compaction",
  "axis.toolcall", "axis.outside_call", "axis.fetch", "axis.search",
  "axis.subagent.start", "axis.subagent.end", "axis.subagent.refused", "llm.ingress",
  "axis.session_end", "llm.session_end", ...EFFECTS, ...AUTHORITY,
];

// Rows that record a call, and where each keeps the harness's tool_use_id.
const CALL_ROWS = {
  "axis.toolcall": (e) => e.harness?.tool_use_id,
  "axis.outside_call": (e) => e.call?.tool_use_id ?? e.harness?.tool_use_id,
  "axis.fetch": (e) => e.fetch?.tool_use_id,
  "axis.search": (e) => e.search?.tool_use_id,
  "axis.subagent.start": (e) => e.subagent?.tool_use_id,
  "axis.subagent.end": (e) => e.subagent?.tool_use_id,
  "axis.subagent.refused": (e) => e.subagent?.tool_use_id,
};

// Edges that do not mean "happened inside": left out when cutting a subgraph.
const CROSS = new Set(["next_turn", "cited", "continued", "stopped"]);
// Edges drawn dashed: placed by turn or session only, or not "inside".
const DASHED = new Set(["in_turn", "in_session", "cited", "continued", "stopped"]);
// A call a revoke refused.
const STOPPED_BY = new Set(["lease_revoked", "authority_changed"]);

const clip = (s, n) => {
  const t = String(s ?? "").replace(/\s+/g, " ").trim();
  return t.length > n ? `${t.slice(0, n - 1)}…` : t;
};

function loadRows(db) {
  const marks = EVENTS.map(() => "?").join(", ");
  return db
    .prepare(`SELECT id, event, session, data FROM events WHERE event IN (${marks}) ORDER BY id`)
    .all(...EVENTS)
    .map((r) => {
      const e = JSON.parse(r.data);
      return { id: r.id, event: r.event, session: r.session ?? e.identity?.session ?? null, e };
    });
}

function callLabel(n) {
  const a = n.attrs;
  switch (n.via) {
    case "axis.toolcall":
      return `${a.tool ?? "run"}: ${clip((a.argv ?? []).join(" "), 60)} ` +
        `[${a.decision === "block" ? `refused: ${a.block_reason ?? "?"}` : (a.outcome ?? a.decision ?? "?")}]`;
    case "axis.outside_call":
      return `outside ${a.server ?? "?"}/${a.offered ?? "?"} [${a.decision ?? "?"}]`;
    case "axis.fetch":
      return `fetch ${a.host ?? "?"} [${a.decision ?? "?"}]`;
    case "axis.search":
      return `search ${a.provider ?? "?"} [${a.decision ?? "?"}]`;
    case "delegate":
      return `delegate to ${a.subagent_session ?? "?"} ${a.envelope ?? ""} [${a.outcome ?? a.reason ?? "running"}]`;
    default:
      return `${a.tool ?? "call"} ${n.tool_use_id ?? ""} (not recorded by the gateway)`;
  }
}

function effectLabel(n) {
  const a = n.attrs;
  if (n.via === "axis.project_out") return `sent out of the work: ${a.files ?? "?"} files`;
  if (n.via === "axis.project_landed") return `landed in the checkout: ${a.written ?? 0} written, ${a.removed ?? 0} removed, ${a.kept ?? 0} kept`;
  return `synced back from the sandbox: ${a.files ?? "?"} files`;
}

function authorityLabel(n) {
  const a = n.attrs;
  switch (n.via) {
    case "axis.turn_end":
      return `turn ${a.turn ?? "?"} ended (${a.reason ?? "?"}): ${a.revoked.length} lease(s) revoked`;
    case "axis.authority.changed":
      return `authority changed (${a.reason ?? "?"}): lease ${a.lease_id ?? "?"}${a.revoked.length ? " revoked" : ""}`;
    case "axis.authority.carried":
      return `authority carried: ${a.label ?? "?"} from ${a.from_lease_id ?? "?"} to ${a.lease_id ?? "?"}`;
    case "axis.taint":
      return `taint: ${a.reasons.join("+") || "?"}${a.source_class ? ` (${a.source_class})` : ""}${a.cleared ? ", cleared" : ""}`;
    default: {
      // The edge to it is named `approval`; the label says which.
      const kind = n.via.slice("axis.approval.".length);
      return `${kind === "stop" ? "stopped by the approver" : kind}${a.approval_kind ? ` ${a.approval_kind}` : ""}` +
        `${a.decision ? `: ${a.decision}` : a.state ? `: ${a.state}` : ""}`;
    }
  }
}

/**
 * Build the trace DAG of a ledger.
 * @param {{ prepare(sql: string): { all(...p: unknown[]): object[] } }} db better-sqlite3 or node:sqlite, read-only is enough
 */
export function traceDag(db) {
  const nodes = new Map();
  const edges = [];
  const edgeKeys = new Set();
  const node = (id, init) => {
    if (!nodes.has(id)) nodes.set(id, { id, rows: [], attrs: {}, ...init });
    return nodes.get(id);
  };
  // The spans of a node's rows, kept off the node so the graph stays plain.
  const spansOf = new Map();
  const span = (n, r) => {
    if (!spansOf.has(n.id)) spansOf.set(n.id, { own: new Set(), parents: new Set(), links: [] });
    const s = spansOf.get(n.id);
    if (r.e.span_id) s.own.add(r.e.span_id);
    if (r.e.parent_span_id) s.parents.add(r.e.parent_span_id);
    if (Array.isArray(r.e.links)) s.links.push(...r.e.links.filter((l) => l?.span_id));
  };
  const edge = (from, to, kind, extra = {}) => {
    const key = `${from}>${to}>${kind}`;
    if (from === to || edgeKeys.has(key) || !nodes.has(from) || !nodes.has(to)) return;
    edgeKeys.add(key);
    edges.push({ from, to, kind, ...extra });
  };
  const session = (s) => node(`S:${s}`, { kind: "session", session: s, time: null });
  const turnId = (s, trace) => `T:${s}:${trace}`;
  const reqId = (s, seq) => `R:${s}:${seq}`;
  const callId = (s, id) => `C:${s}:${id}`;
  const resultId = (s, id) => `I:${s}:${id}`;

  const rows = loadRows(db);
  for (const r of rows) {
    if (!r.session) continue;
    const s = session(r.session);
    if (s.time == null || r.e.time < s.time) s.time = r.e.time;
  }

  for (const r of rows.filter((x) => x.event.endsWith("session_start") && x.session)) {
    const s = session(r.session);
    s.rows.push(r.id);
    span(s, r);
    s.attrs.client ??= r.e.harness?.client ?? null;
    s.attrs.parent_lease_id ??= r.e.parent_lease_id ?? null;
    s.attrs.user ??= r.e.identity?.user ?? null;
    if (r.e.lease_id) {
      s.attrs.lease_id ??= r.e.lease_id;
      s.attrs.campaign_id ??= r.e.campaign_id ?? null;
    }
  }
  for (const r of rows.filter((x) => x.event.endsWith("session_end") && x.session)) {
    const n = node(`E:${r.session}`, { kind: "end", session: r.session, time: r.e.time });
    n.rows.push(r.id);
    span(n, r);
    if (r.e.time > n.time) n.time = r.e.time;
    if (r.e.telemetry) n.attrs.llm_requests = r.e.telemetry.llm_requests ?? null;
  }

  for (const r of rows.filter((x) => x.event === "llm.turn_classified" && x.session && x.e.trace_id)) {
    const t = node(turnId(r.session, r.e.trace_id), { kind: "turn", session: r.session, trace_id: r.e.trace_id, time: r.e.time });
    t.rows.push(r.id);
    Object.assign(t.attrs, { turn: r.e.turn ?? null, envelope: r.e.envelope ?? null, category: r.e.category ?? null });
  }

  const requests = rows.filter((x) => x.event === "llm.request" && x.session);
  for (const r of requests) {
    const seq = r.e.request?.seq;
    if (seq == null) continue;
    const q = node(reqId(r.session, seq), { kind: "request", session: r.session, trace_id: r.e.trace_id ?? null, seq });
    q.rows.push(r.id);
    span(q, r);
    q.time = r.e.time - (Number(r.e.result?.duration_ms) || 0) / 1000;
    Object.assign(q.attrs, {
      model: r.e.request?.model ?? null,
      messages: r.e.request?.messages ?? null,
      tier: r.e.routing?.tier ?? null,
      stop_reason: r.e.result?.stop_reason ?? null,
      tokens: r.e.result?.total_tokens ?? null,
      duration_ms: r.e.result?.duration_ms ?? null,
      retry_of_turn: r.e.request?.retry_of_turn ?? null,
      decision: r.e.decision ?? null,
    });
    // A turn the classifier never wrote is still a turn: its trace names it.
    if (r.e.trace_id && !nodes.has(turnId(r.session, r.e.trace_id))) {
      const t = node(turnId(r.session, r.e.trace_id), { kind: "turn", session: r.session, trace_id: r.e.trace_id, time: q.time });
      t.attrs.turn = r.e.attributes?.["axis.turn"] ?? null;
      t.attrs.inferred = true;
    }
  }
  for (const r of rows.filter((x) => x.event === "llm.compaction" && x.session)) {
    const q = nodes.get(reqId(r.session, r.e.request_seq));
    if (q) q.attrs.compaction = r.e.compaction?.phase ?? true;
  }

  // axis.subagent.end names the subagent's session, not the call's id.
  const startedBy = new Map();
  for (const r of rows.filter((x) => x.event === "axis.subagent.start" && x.session && x.e.subagent?.session)) {
    startedBy.set(r.e.subagent.session, callId(r.session, r.e.subagent.tool_use_id || `${r.event}#${r.id}`));
  }
  for (const r of rows.filter((x) => CALL_ROWS[x.event] && x.session)) {
    const id = CALL_ROWS[r.event](r.e) || null;
    const delegate = r.event.startsWith("axis.subagent.");
    const ended = r.event === "axis.subagent.end" && !id && startedBy.get(r.e.subagent?.session);
    const c = node(ended || callId(r.session, id ?? `${r.event}#${r.id}`), {
      kind: "call", session: r.session, tool_use_id: id, trace_id: r.e.trace_id ?? null, time: r.e.time,
    });
    c.rows.push(r.id);
    span(c, r);
    if (c.via == null || c.via === "unrecorded") c.via = delegate ? "delegate" : r.event;
    if (r.event === "axis.toolcall") {
      Object.assign(c.attrs, {
        tool: r.e.attributes?.["tool.name"] ?? null,
        argv: r.e.command?.argv_redacted ?? null,
        seq: r.e.command?.seq ?? null,
        decision: r.e.decision ?? null,
        outcome: r.e.outcome ?? null,
        block_reason: r.e.block_reason ?? null,
        lease_id: r.e.lease_id ?? null,
        cites: (r.e.admission?.evidence ?? []).filter((x) => x?.kind === "ingress" && x.digest).map((x) => x.digest),
      });
    } else if (delegate) {
      const sa = r.e.subagent ?? {};
      if (sa.session && r.event === "axis.subagent.start") c.attrs.subagent_session = sa.session;
      if (sa.envelope) c.attrs.envelope = sa.envelope;
      if (sa.outcome) c.attrs.outcome = sa.outcome;
      if (sa.reason) c.attrs.reason = sa.reason;
      if (sa.depth != null) c.attrs.depth = sa.depth;
    } else {
      const rec = r.e.call ?? r.e.fetch ?? r.e.search ?? {};
      Object.assign(c.attrs, {
        server: rec.server ?? null, offered: rec.offered ?? null, host: rec.host ?? null,
        provider: rec.provider ?? null, decision: rec.decision ?? null,
      });
    }
  }

  for (const r of rows.filter((x) => x.event === "llm.ingress" && x.session)) {
    const g = r.e.ingress ?? {};
    const key = g.tool_use_id ?? `${g.tool ?? "result"}#${r.id}`;
    const i = node(resultId(r.session, key), {
      kind: "result", session: r.session, tool_use_id: g.tool_use_id ?? null, trace_id: r.e.trace_id ?? null, time: r.e.time,
    });
    i.rows.push(r.id);
    span(i, r);
    i.attrs.tool ??= g.tool ?? null;
    i.attrs.digest ??= g.digest ?? null;
    i.attrs.chars ??= g.chars ?? null;
    i.attrs.request_seq ??= r.e.request_seq ?? null;
    i.attrs.taint = [...new Set([...(i.attrs.taint ?? []), ...(g.taint ?? [])])];
    if (g.withheld) i.attrs.withheld = true;
    if (g.tool_use_id) {
      // The model asked for it even when the gateway did not see it run.
      const c = node(callId(r.session, g.tool_use_id), {
        kind: "call", session: r.session, tool_use_id: g.tool_use_id, trace_id: r.e.trace_id ?? null, time: r.e.time, via: "unrecorded",
      });
      if (c.via === "unrecorded") c.attrs.tool ??= g.tool ?? null;
    }
  }

  // Edges, by key.
  for (const r of requests) {
    const from = reqId(r.session, r.e.request?.seq);
    for (const id of Array.isArray(r.e.result?.tool_use_ids) ? r.e.result.tool_use_ids : []) {
      const c = node(callId(r.session, id), {
        kind: "call", session: r.session, tool_use_id: id, trace_id: r.e.trace_id ?? null, time: r.e.time, via: "unrecorded",
      });
      c.attrs.asked_in ??= r.e.request?.seq;
      edge(from, c.id, "asked");
    }
  }
  const byDigest = new Map();
  for (const n of nodes.values()) {
    if (n.kind === "result") {
      if (n.tool_use_id) edge(callId(n.session, n.tool_use_id), n.id, "returned");
      if (n.attrs.request_seq != null) edge(n.id, reqId(n.session, n.attrs.request_seq), "fed");
      if (n.attrs.digest) byDigest.set(n.attrs.digest, [...(byDigest.get(n.attrs.digest) ?? []), n]);
    }
    if (n.kind === "call" && n.attrs.subagent_session) edge(n.id, session(n.attrs.subagent_session).id, "delegated");
  }
  for (const n of nodes.values()) {
    for (const d of n.attrs.cites ?? []) {
      for (const i of byDigest.get(d) ?? []) if (i.time <= n.time) edge(i.id, n.id, "cited");
    }
  }

  // The session's lifecycle around its turns.
  const sessions = [...nodes.values()].filter((n) => n.kind === "session");
  for (const s of sessions) edge(s.id, `E:${s.session}`, "ended");
  const works = new Map();
  for (const s of sessions) {
    if (!s.attrs.lease_id || s.attrs.lease_id !== s.attrs.campaign_id) continue;
    if (!works.has(s.attrs.lease_id)) works.set(s.attrs.lease_id, []);
    works.get(s.attrs.lease_id).push(s);
  }
  for (const list of works.values()) {
    list.sort((a, b) => a.time - b.time);
    for (let k = 1; k < list.length; k += 1) {
      const before = nodes.get(`E:${list[k - 1].session}`) ?? list[k - 1];
      edge(before.id, list[k].id, "continued");
    }
  }
  for (const c of nodes.values()) {
    if (c.kind !== "call" || !c.attrs.subagent_session || !c.tool_use_id) continue;
    edge(`E:${c.attrs.subagent_session}`, resultId(c.session, c.tool_use_id), "answered");
  }

  // Which turn held each lease, from the rows that name both.
  const turnOfLease = new Map();
  const holds = (lease, s, trace) => {
    const t = lease && s && trace && nodes.get(turnId(s, trace));
    if (t && !turnOfLease.has(lease)) turnOfLease.set(lease, t);
  };
  for (const r of rows) {
    if (r.event === "axis.toolcall") holds(r.e.lease_id, r.session, r.e.trace_id);
    if (r.event === "axis.turn_end") holds(r.e.turn_end?.lease_id, r.session, r.e.trace_id);
  }

  const lastOut = new Map();
  for (const r of rows.filter((x) => EFFECTS.includes(x.event) && x.session)) {
    if (r.event === "axis.sandbox_release" && r.e.synced !== true) continue;
    const lease = r.e.lease_id ?? r.e.sandbox?.lease_id ?? null;
    const x = node(`X:${r.session}:${r.id}`, { kind: "effect", via: r.event, session: r.session, time: r.e.time });
    x.rows.push(r.id);
    span(x, r);
    Object.assign(x.attrs, {
      lease_id: lease, files: r.e.files ?? r.e.sync_back?.files ?? null,
      written: r.e.written ?? null, removed: r.e.removed ?? null, kept: r.e.kept ?? null,
    });
    const turn = turnOfLease.get(lease);
    if (r.event === "axis.project_landed" && lastOut.has(lease)) edge(lastOut.get(lease).id, x.id, "landed");
    else if (turn) edge(turn.id, x.id, r.event === "axis.project_out" ? "sent_out" : r.event === "axis.project_landed" ? "landed" : "synced_back");
    if (r.event === "axis.project_out") lastOut.set(lease, x);
  }

  const turnNumbered = (s, turn) =>
    turn == null ? null : [...nodes.values()].find((n) => n.kind === "turn" && n.session === s && n.attrs.turn === turn) ?? null;
  for (const r of rows.filter((x) => AUTHORITY.includes(x.event))) {
    const lease = r.e.lease_id ?? null;
    const sessionOf = r.session ?? turnOfLease.get(r.event === "axis.authority.carried" ? r.e.from_lease_id : lease)?.session ?? null;
    const a = node(`A:${sessionOf ?? "ledger"}:${r.id}`, { kind: "authority", via: r.event, session: sessionOf, time: r.e.time, layer: "authority" });
    a.rows.push(r.id);
    span(a, r);
    const at = (t, kind) => t && edge(t.id, a.id, kind);
    if (r.event === "axis.turn_end") {
      const te = r.e.turn_end ?? {};
      Object.assign(a.attrs, { turn: te.turn ?? null, reason: te.reason ?? null, revoked: te.revoked ?? [] });
      at(r.e.trace_id && nodes.get(turnId(sessionOf, r.e.trace_id)), "revoked");
    } else if (r.event === "axis.authority.changed") {
      Object.assign(a.attrs, { reason: r.e.reason ?? null, lease_id: lease, revoked: r.e.revoked === true ? [lease] : [] });
      at(turnOfLease.get(lease), "revoked");
    } else if (r.event === "axis.authority.carried") {
      Object.assign(a.attrs, { lease_id: lease, from_lease_id: r.e.from_lease_id ?? null, label: r.e.label ?? null });
      at(turnOfLease.get(r.e.from_lease_id), "carried");
    } else if (r.event === "axis.taint") {
      const t = r.e.taint ?? {};
      Object.assign(a.attrs, { reasons: t.reasons ?? [], source_class: t.source_class ?? null, cleared: Boolean(t.cleared) });
      if (t.source_class === "project_memory" || t.source_class === "skills") at(nodes.get(`S:${sessionOf}`), "memory");
      else for (const i of byDigest.get(t.digest) ?? []) if (i.session === sessionOf && i.time <= a.time) edge(i.id, a.id, "tainted");
      if (!edges.some((e) => e.to === a.id)) at(turnNumbered(sessionOf, t.turn), "tainted");
    } else {
      const ap = r.e.approval ?? {};
      Object.assign(a.attrs, {
        approval_kind: ap.kind ?? null, state: ap.state ?? null, decision: ap.decision ?? null, approval_id: ap.approval_id ?? null,
      });
      const forTurn = (r.e.links ?? []).find((l) => l?.attributes?.["gas.link.type"] === "for_turn");
      const t = (forTurn && nodes.get(turnId(sessionOf, forTurn.trace_id))) || turnNumbered(sessionOf, ap.turn);
      at(t ?? (r.event === "axis.approval.stop" ? nodes.get(`S:${sessionOf}`) : null), "approval");
    }
    // The calls the revoke refused afterwards.
    for (const lid of a.attrs.revoked ?? []) {
      for (const c of nodes.values()) {
        if (c.kind === "call" && c.attrs.lease_id === lid && c.attrs.decision === "block" &&
          STOPPED_BY.has(c.attrs.block_reason) && c.time >= a.time) edge(a.id, c.id, "stopped");
      }
    }
  }

  // Turns in order within a session; whatever no key reached hangs off its
  // turn, or its session.
  const turnsBySession = new Map();
  for (const n of nodes.values()) {
    if (n.kind !== "turn") continue;
    if (!turnsBySession.has(n.session)) turnsBySession.set(n.session, []);
    turnsBySession.get(n.session).push(n);
  }
  for (const [s, list] of turnsBySession) {
    list.sort((a, b) => a.time - b.time);
    edge(session(s).id, list[0].id, "opened");
    for (let k = 1; k < list.length; k += 1) edge(list[k - 1].id, list[k].id, "next_turn");
  }
  const hasParent = new Set(edges.filter((e) => !CROSS.has(e.kind)).map((e) => e.to));
  const ordered = [...nodes.values()].sort((a, b) => (a.time ?? 0) - (b.time ?? 0));
  for (const n of ordered) {
    if (n.kind === "session" || n.kind === "turn" || hasParent.has(n.id)) continue;
    if (!n.session) {
      // A writer's row about a lease no turn of this ledger names.
      n.loose = true;
      continue;
    }
    const turn = n.trace_id && nodes.get(turnId(n.session, n.trace_id));
    if (n.kind === "request" && turn) {
      edge(turn.id, n.id, "prompted");
      continue;
    }
    n.loose = true;
    edge(turn ? turn.id : session(n.session).id, n.id, turn ? "in_turn" : "in_session");
  }

  checkSpans(nodes, edges, spansOf);

  for (const n of nodes.values()) {
    n.layer ??= "work";
    if (n.kind === "call") n.label = callLabel(n);
    else if (n.kind === "end") n.label = `end of session ${n.session}`;
    else if (n.kind === "effect") n.label = effectLabel(n);
    else if (n.kind === "authority") n.label = authorityLabel(n);
    else if (n.kind === "session") n.label = `session ${n.session}${n.attrs.client ? ` (${n.attrs.client})` : ""}`;
    else if (n.kind === "turn") n.label = `turn ${n.attrs.turn ?? "?"}${n.attrs.envelope ? ` ${n.attrs.envelope}` : ""}${n.attrs.inferred ? " (from its trace)" : ""}`;
    else if (n.kind === "request") {
      const a = n.attrs;
      n.label = `request ${n.seq}: ${a.model ?? "?"}, ${a.messages ?? "?"} msgs` +
        `${a.stop_reason ? `, ${a.stop_reason}` : ""}${a.compaction ? `, compaction ${a.compaction}` : ""}` +
        `${a.retry_of_turn != null ? ", retry" : ""}`;
    } else if (n.kind === "result") {
      const a = n.attrs;
      n.label = `result ${a.tool ?? "?"}${a.chars != null ? `, ${a.chars} chars` : ""}` +
        `${a.taint.length ? `, taints: ${a.taint.join("+")}` : ""}${a.withheld ? ", withheld" : ""}`;
    }
  }

  return finish([...nodes.values()], edges);
}

// Marks each edge the spans speak to: `agree` when they name the same parent
// or link, `disagree` when they name another node of the graph. A row whose
// parent is its turn's root, as every row before span parentage was, says
// nothing either way.
function checkSpans(nodes, edges, spansOf) {
  const EMPTY = { own: new Set(), parents: new Set(), links: [] };
  const of = (id) => spansOf.get(id) ?? EMPTY;
  const owner = new Map();
  for (const [id, s] of spansOf) for (const sp of s.own) owner.set(sp, id);
  const meet = (a, b) => [...a].some((x) => b.has(x));
  const linked = (id, type) => new Set(of(id).links.filter((l) => l.attributes?.["gas.link.type"] === type).map((l) => l.span_id));
  const askers = new Map();
  for (const e of edges) if (e.kind === "asked") askers.set(e.to, [...(askers.get(e.to) ?? []), e.from]);
  const calls = new Map();
  for (const e of edges) if (e.kind === "returned") calls.set(e.to, e.from);
  const verdict = (agree, named, expected) => {
    if (agree) return "agree";
    return [...named].some((sp) => owner.has(sp) && !expected.has(owner.get(sp))) ? "disagree" : null;
  };
  for (const e of edges) {
    let v = null;
    if (e.kind === "asked") {
      v = verdict(meet(of(e.from).own, of(e.to).parents), of(e.to).parents, new Set([e.from]));
    } else if (e.kind === "returned") {
      // Under the call, or under the request that asked for it when the call has
      // no span in the result's trace (not recorded, or a row of the session's trace).
      const under = [e.from, ...(askers.get(e.from) ?? [])];
      const want = new Set(under.flatMap((id) => [...of(id).own]));
      v = verdict(meet(want, of(e.to).parents), of(e.to).parents, new Set(under));
    } else if (e.kind === "fed") {
      const fed = linked(e.to, "fed_by");
      v = meet(of(e.from).own, fed) ? "agree" : fed.size ? verdict(false, fed, new Set([e.from])) : null;
    } else if (e.kind === "delegated") {
      const by = linked(e.to, "delegated_by");
      v = meet(of(e.from).own, by) ? "agree" : by.size ? verdict(false, by, new Set([e.from])) : null;
    } else if (e.kind === "ended") {
      const by = linked(e.to, "ends");
      v = meet(of(e.from).own, by) ? "agree" : by.size ? verdict(false, by, new Set([e.from])) : null;
    } else if (e.kind === "landed" && nodes.get(e.from)?.kind === "effect") {
      const by = linked(e.to, "landed_from");
      v = meet(of(e.from).own, by) ? "agree" : by.size ? verdict(false, by, new Set([e.from])) : null;
    } else if (e.kind === "answered") {
      // The subagent's end is a row of the call that delegated to it.
      const call = calls.get(e.to);
      const by = call ? linked(call, "returned_by") : new Set();
      v = meet(of(e.from).own, by) ? "agree" : by.size ? verdict(false, by, new Set([e.from])) : null;
    } else if (e.kind === "approval" && nodes.get(e.from)?.kind === "turn") {
      const traces = of(e.to).links.filter((l) => l.attributes?.["gas.link.type"] === "for_turn").map((l) => l.trace_id);
      const turnTraces = new Set([...nodes.values()].filter((n) => n.kind === "turn").map((n) => n.trace_id));
      v = traces.includes(nodes.get(e.from).trace_id) ? "agree" : traces.some((t) => turnTraces.has(t)) ? "disagree" : null;
    }
    if (v) e.span = v;
  }
}

// Kahn's order; anything left over sits on a cycle, which a ledger whose keys
// agree with its clock never has.
function finish(nodeList, edges) {
  const indeg = new Map(nodeList.map((n) => [n.id, 0]));
  const out = new Map(nodeList.map((n) => [n.id, []]));
  for (const e of edges) {
    indeg.set(e.to, indeg.get(e.to) + 1);
    out.get(e.from).push(e.to);
  }
  const time = new Map(nodeList.map((n) => [n.id, n.time ?? 0]));
  const ready = nodeList.filter((n) => indeg.get(n.id) === 0).map((n) => n.id);
  const order = [];
  while (ready.length) {
    ready.sort((a, b) => time.get(b) - time.get(a));
    const id = ready.pop();
    order.push(id);
    for (const to of out.get(id)) {
      indeg.set(to, indeg.get(to) - 1);
      if (indeg.get(to) === 0) ready.push(to);
    }
  }
  const placed = new Set(order);
  const byId = new Map(nodeList.map((n) => [n.id, n]));
  const calls = nodeList.filter((n) => n.kind === "call");
  const returned = new Set(edges.filter((e) => e.kind === "returned").map((e) => e.from));
  const fed = new Set(edges.filter((e) => e.kind === "fed").map((e) => e.from));
  return {
    nodes: order.map((id) => byId.get(id)).concat(nodeList.filter((n) => !placed.has(n.id))),
    edges,
    acyclic: placed.size === nodeList.length,
    cycle: nodeList.filter((n) => !placed.has(n.id)).map((n) => n.id),
    roots: order.filter((id) => !edges.some((e) => e.to === id)),
    spans: {
      edges: edges.filter((e) => e.span).length,
      agree: edges.filter((e) => e.span === "agree").length,
      disagree: edges.filter((e) => e.span === "disagree").map((e) => `${e.kind} ${e.from} -> ${e.to}`),
    },
    gaps: {
      not_recorded: calls.filter((c) => c.via === "unrecorded").map((c) => c.id),
      no_result: calls.filter((c) => c.tool_use_id && !returned.has(c.id)).map((c) => c.id),
      result_not_fed: nodeList.filter((n) => n.kind === "result" && !fed.has(n.id)).map((n) => n.id),
      loose: nodeList.filter((n) => n.loose).map((n) => n.id),
    },
  };
}

/**
 * The part of the graph under the given nodes: a session with its turns and
 * its subagents' sessions, or one turn without the turns after it.
 */
export function subDag(dag, rootIds) {
  const out = new Map();
  for (const e of dag.edges) {
    if (CROSS.has(e.kind)) continue;
    if (!out.has(e.from)) out.set(e.from, []);
    out.get(e.from).push(e.to);
  }
  const keep = new Set();
  const stack = [...rootIds];
  while (stack.length) {
    const id = stack.pop();
    if (keep.has(id)) continue;
    keep.add(id);
    stack.push(...(out.get(id) ?? []));
  }
  const nodes = dag.nodes.filter((n) => keep.has(n.id));
  const edges = dag.edges.filter((e) => keep.has(e.from) && keep.has(e.to));
  return finish(nodes, edges);
}

/** Only the nodes of these layers (trace_layers.js), e.g. ["work"]. */
export function selectLayers(dag, layers) {
  const keep = new Set(layers);
  const nodes = dag.nodes.filter((n) => keep.has(n.layer));
  const ids = new Set(nodes.map((n) => n.id));
  return finish(nodes, dag.edges.filter((e) => ids.has(e.from) && ids.has(e.to)));
}

/** The nodes of one session (with its subagents) or one turn, by session id or trace id. */
export function selectDag(dag, { session = null, trace = null } = {}) {
  if (!session && !trace) return dag;
  const roots = dag.nodes
    .filter((n) => (trace ? n.kind === "turn" && n.trace_id === trace : n.kind === "session" && n.session === session))
    .map((n) => n.id);
  return subDag(dag, roots);
}

/**
 * An indented tree, one line a node; a node with more than one parent is
 * printed once and pointed at after. A citation is noted on the citing call.
 */
export function formatDagText(dag) {
  const byId = new Map(dag.nodes.map((n) => [n.id, n]));
  const children = new Map();
  const cites = new Map();
  for (const e of dag.edges) {
    if (e.kind === "cited") {
      cites.set(e.to, [...(cites.get(e.to) ?? []), byId.get(e.from).label]);
      continue;
    }
    if (!children.has(e.from)) children.set(e.from, []);
    children.get(e.from).push(e);
  }
  for (const list of children.values()) list.sort((a, b) => (byId.get(a.to).time ?? 0) - (byId.get(b.to).time ?? 0));
  const printed = new Set();
  const lines = [];
  const walk = (id, depth, via) => {
    const n = byId.get(id);
    const pad = "  ".repeat(depth);
    const arrow = via ? `${via} ` : "";
    if (printed.has(id)) {
      lines.push(`${pad}${arrow}-> (see ${n.label})`);
      return;
    }
    printed.add(id);
    const cited = cites.has(id) ? `  [cites: ${cites.get(id).join("; ")}]` : "";
    const layer = n.layer === "work" ? "" : `  [${n.layer}]`;
    lines.push(`${pad}${arrow}${n.label}${layer}${n.loose ? "  [no key links it]" : ""}${cited}`);
    for (const e of children.get(id) ?? []) walk(e.to, depth + 1, e.kind);
  };
  for (const id of dag.roots) walk(id, 0, null);
  for (const n of dag.nodes) if (!printed.has(n.id)) walk(n.id, 0, null);
  const g = dag.gaps;
  lines.push(
    "",
    `${dag.nodes.length} nodes (${dag.nodes.filter((n) => n.layer === "authority").length} of authority), ` +
      `${dag.edges.length} edges, ${dag.acyclic ? "acyclic" : `NOT acyclic: ${dag.cycle.join(", ")}`}`,
    `calls the gateway did not record: ${g.not_recorded.length}; calls with no result row: ${g.no_result.length}; ` +
      `results that name no request: ${g.result_not_fed.length}; placed by turn or session only: ${g.loose.length}`,
    dag.spans.edges
      ? `edges the OpenTelemetry spans confirm: ${dag.spans.agree} of ${dag.spans.edges}` +
          (dag.spans.disagree.length ? `; they contradict: ${dag.spans.disagree.join(", ")}` : "")
      : "the spans do not name these edges (rows from before span parentage, or the two-process connector)",
  );
  return lines;
}

const groupName = (s) => (s ? `session ${s}` : "the ledger's writer, no session");

const SHAPES = {
  session: ["([", "])"], turn: ["{{", "}}"], request: ["[", "]"], call: ["[[", "]]"], result: ["(", ")"],
  end: ["((", "))"], effect: [">", "]"], authority: ["{", "}"],
};

/** A Mermaid flowchart, one subgraph a session. */
export function formatDagMermaid(dag) {
  const short = new Map(dag.nodes.map((n, i) => [n.id, `n${i}`]));
  const esc = (s) => String(s).replace(/"/g, "#quot;");
  const lines = ["flowchart TD"];
  const bySession = new Map();
  for (const n of dag.nodes) {
    if (!bySession.has(n.session)) bySession.set(n.session, []);
    bySession.get(n.session).push(n);
  }
  let k = 0;
  for (const [s, list] of bySession) {
    lines.push(`  subgraph s${k++}["${esc(groupName(s))}"]`);
    for (const n of list) {
      const [a, b] = SHAPES[n.kind];
      lines.push(`    ${short.get(n.id)}${a}"${esc(n.label)}"${b}`);
    }
    lines.push("  end");
  }
  for (const e of dag.edges) {
    lines.push(`  ${short.get(e.from)} ${DASHED.has(e.kind) ? "-.->" : "-->"}|${e.kind}| ${short.get(e.to)}`);
  }
  return lines;
}

/** Graphviz DOT, one cluster a session. */
export function formatDagDot(dag) {
  const q = (s) => `"${String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
  const shape = {
    session: "oval", turn: "hexagon", request: "box", call: "component", result: "note",
    end: "doublecircle", effect: "cds", authority: "diamond",
  };
  const lines = ["digraph trace {", "  rankdir=TB;", "  node [fontname=Helvetica, fontsize=10];"];
  const bySession = new Map();
  for (const n of dag.nodes) {
    if (!bySession.has(n.session)) bySession.set(n.session, []);
    bySession.get(n.session).push(n);
  }
  let k = 0;
  for (const [s, list] of bySession) {
    lines.push(`  subgraph cluster_${k++} {`, `    label=${q(groupName(s))};`);
    for (const n of list) lines.push(`    ${q(n.id)} [label=${q(n.label)}, shape=${shape[n.kind]}${n.loose ? ", style=dashed" : ""}];`);
    lines.push("  }");
  }
  for (const e of dag.edges) {
    lines.push(`  ${q(e.from)} -> ${q(e.to)} [label=${q(e.kind)}${DASHED.has(e.kind) ? ", style=dashed" : ""}];`);
  }
  lines.push("}");
  return lines;
}

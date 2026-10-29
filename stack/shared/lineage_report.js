// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What one ledger can link, from a prompt to the next call: whether each tool
// call carries the harness's tool_use_id, whether its result reached an
// llm.ingress row under the same id, which turns each session opened and with
// how many requests, which requests overlapped another, and where a session's
// message count dropped (a compaction, or a request with a history of its
// own). Given the scripted API's request log (fake_anthropic.js --log-shape),
// it also checks that every tool_use id the API handed out reached
// axis.toolcall and llm.ingress. Reads `events` only.

const TOOL = "mcp__axis__run";

function rows(db, event) {
  return db
    .prepare("SELECT id, session, data FROM events WHERE event = ? ORDER BY id")
    .all(event)
    .map((r) => ({ id: r.id, session: r.session, e: JSON.parse(r.data) }));
}

const seqOf = (r) => r.e.request?.seq ?? null;
const bySeq = (a, b) => (seqOf(a) ?? 0) - (seqOf(b) ?? 0);
// llm.request is written when the call ends; it started duration_ms earlier.
const startOf = (r) => r.e.time - (Number(r.e.result?.duration_ms) || 0) / 1000;

/** The scripted API's request log: one JSON object per line. */
export function parseRequestsLog(text) {
  return String(text)
    .split("\n")
    .filter((line) => line.trim())
    .map((line) => JSON.parse(line));
}

function groupBySession(list) {
  const out = new Map();
  for (const r of list) {
    if (!out.has(r.session)) out.set(r.session, []);
    out.get(r.session).push(r);
  }
  return out;
}

function turnsOf(llm, classified) {
  const opened = classified.length
    ? classified.map((t) => ({ session: t.session, turn: t.e.turn ?? null, trace_id: t.e.trace_id ?? null }))
    : [...new Map(llm.map((r) => [
        `${r.session}|${r.e.trace_id}`,
        { session: r.session, turn: r.e.attributes?.["axis.turn"] ?? null, trace_id: r.e.trace_id ?? null },
      ])).values()];
  return opened.map((t) => {
    const inTurn = llm.filter((r) => r.session === t.session && t.trace_id && r.e.trace_id === t.trace_id).sort(bySeq);
    return {
      ...t,
      requests: inTurn.length,
      first_seq: inTurn.length ? seqOf(inTurn[0]) : null,
      first_messages: inTurn[0]?.e.request?.messages ?? null,
    };
  });
}

// From each call a request asked for (llm.request.result.tool_use_ids): did it
// run (axis.toolcall or axis.outside_call under that id), was its result
// recorded (llm.ingress under that id), and does that row name a request of
// the session (request_seq)? `broken` names the first link missing.
function chainOf(llm, ran, results) {
  const resultOf = new Map(results.map((r) => [r.e.ingress?.tool_use_id, r]).filter(([id]) => id));
  const requestKeys = new Set(llm.map((r) => `${r.session}|${seqOf(r)}`));
  const asked = llm.flatMap((r) => (Array.isArray(r.e.result?.tool_use_ids) ? r.e.result.tool_use_ids : []));
  const chain = { asked: asked.length, ran: 0, results: 0, fed: 0, broken: [] };
  for (const id of asked) {
    const result = resultOf.get(id);
    const fed = result && result.e.request_seq != null && requestKeys.has(`${result.session}|${result.e.request_seq}`);
    if (ran.has(id)) chain.ran += 1;
    if (result) chain.results += 1;
    if (fed) chain.fed += 1;
    const missing = !ran.has(id) ? "call" : !result ? "result" : !fed ? "request_seq" : null;
    if (missing) chain.broken.push({ id, missing });
  }
  return chain;
}

function apiReport(requests, callIds, resultIds) {
  const handedOut = requests.filter((q) => q.answer?.type === "tool_use").map((q) => q.answer.id);
  return {
    seen: requests.length,
    without_tool: requests.filter((q) => !(q.offered ?? []).includes(TOOL)).length,
    handed_out: handedOut.length,
    not_in_toolcall: handedOut.filter((id) => !callIds.has(id)),
    not_in_ingress: handedOut.filter((id) => !resultIds.has(id)),
    shapes: requests.map((q, i) => ({
      i,
      messages: q.messages ?? null,
      last: q.last ?? null,
      has_tool: (q.offered ?? []).includes(TOOL),
      input_tokens: q.input_tokens ?? null,
      answer: q.answer ?? null,
      first_text: q.first_text ?? "",
      last_text: q.last_text ?? "",
    })),
  };
}

/**
 * @param {import("better-sqlite3").Database} db a ledger, read-only is enough
 * @param {{ requests?: object[] | null }} [opts] the scripted API's log, parsed
 */
export function lineageReport(db, { requests = null } = {}) {
  const calls = rows(db, "axis.toolcall");
  const results = rows(db, "llm.ingress");
  const llm = rows(db, "llm.request");
  const outside = rows(db, "axis.outside_call");
  const compactions = rows(db, "llm.compaction");
  const turns = turnsOf(llm, rows(db, "llm.turn_classified"));

  const idOf = (c) => c.e.harness?.tool_use_id || null;
  const withId = calls.filter(idOf);
  const callIds = new Set(withId.map(idOf));
  const resultIds = new Set(results.map((r) => r.e.ingress?.tool_use_id).filter(Boolean));
  const ranIds = new Set([...callIds, ...outside.map((o) => o.e.call?.tool_use_id).filter(Boolean)]);

  const overlaps = [];
  const drops = [];
  for (const [session, list] of groupBySession(llm)) {
    for (let i = 0; i < list.length; i += 1) {
      for (let k = i + 1; k < list.length; k += 1) {
        if (startOf(list[k]) < list[i].e.time) overlaps.push({ session, seq: seqOf(list[i]), with_seq: seqOf(list[k]) });
      }
    }
    const ordered = [...list].sort(bySeq);
    for (let i = 1; i < ordered.length; i += 1) {
      const from = ordered[i - 1].e.request?.messages;
      const to = ordered[i].e.request?.messages;
      if (Number.isFinite(from) && Number.isFinite(to) && to < from) drops.push({ session, seq: seqOf(ordered[i]), from, to });
    }
  }

  return {
    counts: {
      sessions: new Set([...llm, ...calls].map((r) => r.session)).size,
      requests: llm.length,
      tool_calls: calls.length,
      results: results.length,
      outside_calls: outside.length,
      turns: turns.length,
      compactions: compactions.length,
    },
    compactions: {
      requested: compactions.filter((c) => c.e.compaction?.phase === "requested").length,
      continued: compactions.filter((c) => c.e.compaction?.phase === "continued").length,
      summaries_withheld: compactions.filter((c) => c.e.compaction?.summary?.withheld === true).length,
    },
    tool_use_ids: {
      calls: calls.length,
      from_claude_code: calls.filter((c) => c.e.harness?.client === "claude-code").length,
      with_id: withId.length,
      without_id: calls.filter((c) => !idOf(c)).map((c) => ({ session: c.session, seq: c.e.command?.seq ?? null })),
    },
    results: {
      with_id: withId.length,
      matched: withId.filter((c) => resultIds.has(idOf(c))).length,
      unmatched: withId.filter((c) => !resultIds.has(idOf(c))).map(idOf),
    },
    outside_calls: {
      calls: outside.length,
      with_id: outside.filter((o) => o.e.call?.tool_use_id || o.e.harness?.tool_use_id).length,
    },
    chain: chainOf(llm, ranIds, results),
    turns,
    overlaps,
    drops,
    api: requests ? apiReport(requests, callIds, resultIds) : null,
  };
}

const oneLine = (s, n) => JSON.stringify(String(s ?? "").replace(/\s+/g, " ").slice(0, n));
const list = (xs, n = 8) => (xs.length > n ? `${xs.slice(0, n).join(", ")}, … (${xs.length})` : xs.join(", "));

/** The report as printable lines. */
export function formatLineageReport(label, r) {
  const c = r.counts;
  const out = [
    `ledger ${label}`,
    `  sessions ${c.sessions}, llm.request ${c.requests}, axis.toolcall ${c.tool_calls}, ` +
      `llm.ingress ${c.results}, axis.outside_call ${c.outside_calls}, turns ${c.turns}, llm.compaction ${c.compactions}`,
    `  tool calls with the harness's tool_use_id: ${r.tool_use_ids.with_id} of ${r.tool_use_ids.calls}` +
      ` (${r.tool_use_ids.from_claude_code} from claude-code)`,
  ];
  if (r.tool_use_ids.without_id.length) {
    out.push(`    without one: ${list(r.tool_use_ids.without_id.map((x) => `${x.session} seq ${x.seq}`))}`);
  }
  out.push(`  of those, with an llm.ingress row for the same id: ${r.results.matched} of ${r.results.with_id}`);
  if (r.results.unmatched.length) out.push(`    no result row: ${list(r.results.unmatched)}`);
  out.push(`  outside calls with a tool_use_id: ${r.outside_calls.with_id} of ${r.outside_calls.calls}`);
  const ch = r.chain;
  out.push(
    ch.asked
      ? `  calls a request asked for: ${ch.asked}; ran ${ch.ran}, result recorded ${ch.results}, ` +
          `result names the request it fed ${ch.fed}`
      : "  calls a request asked for: none named (llm.request.result.tool_use_ids is empty or absent)",
  );
  if (ch.broken.length) out.push(`    broken: ${list(ch.broken.map((b) => `${b.id} (no ${b.missing})`))}`);
  out.push("  turns opened:");
  for (const t of r.turns) {
    out.push(
      `    ${t.session} turn ${t.turn ?? "?"}: ${t.requests} request(s)` +
        (t.first_seq == null ? "" : `, the first (seq ${t.first_seq}) with ${t.first_messages ?? "?"} message(s)`),
    );
  }
  if (!r.turns.length) out.push("    none");
  out.push(
    `  requests overlapping another: ${r.overlaps.length ? list(r.overlaps.map((o) => `${o.session} seq ${o.seq} with ${o.with_seq}`)) : "none"}`,
  );
  out.push(
    `  message count dropped: ${r.drops.length ? list(r.drops.map((d) => `${d.session} seq ${d.seq}: ${d.from} to ${d.to}`)) : "never"}`,
  );
  if (c.compactions) {
    const k = r.compactions;
    out.push(`  compactions: ${k.requested} requested, ${k.continued} continued, ${k.summaries_withheld} summary withheld`);
  }
  if (r.api) {
    const a = r.api;
    out.push(
      `  the scripted API saw ${a.seen} request(s), ${a.without_tool} without the run tool, and handed out ` +
        `${a.handed_out} tool_use id(s): ${a.not_in_toolcall.length} missing from axis.toolcall, ` +
        `${a.not_in_ingress.length} missing from llm.ingress`,
    );
    out.push("    #  msgs  last message               run  input   answer    first text | last text");
    for (const s of a.shapes) {
      const last = s.last ? `${s.last.role} ${s.last.blocks.join("+")}` : "-";
      const answer = s.answer?.type === "tool_use" ? "tool_use" : (s.answer?.type ?? "-");
      out.push(
        `    ${String(s.i).padStart(2)}  ${String(s.messages ?? "-").padStart(4)}  ${last.padEnd(24).slice(0, 24)}  ` +
          `${(s.has_tool ? "yes" : "no").padEnd(3)}  ${String(s.input_tokens ?? "-").padEnd(6)}  ${answer.padEnd(8)}  ` +
          `${oneLine(s.first_text, 50)} | ${oneLine(s.last_text, 50)}`,
      );
    }
  }
  return out;
}

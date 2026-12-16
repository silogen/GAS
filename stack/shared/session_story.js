// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A session as the person at the desk reads it: turn by turn, what was asked
// for, what ran and how each command ended, what was refused or held, which
// approvals were asked and who answered, and what is still waiting. Reads the
// ledger's `events` only, from a read-only handle; `gas log` and the dashboard
// print it. Commands are the redacted argv the ledger keeps, never more.

const COMMAND_CHARS = 160;

/** Each session, newest first: who it was, when, and how much it did. */
export function listSessions(db, { user = null, limit = 20 } = {}) {
  const rows = db
    .prepare(
      `SELECT session, MIN(time) AS first, MAX(time) AS last, MAX(id) AS last_id,
              SUM(event = 'axis.toolcall') AS commands,
              SUM(event = 'axis.toolcall' AND json_extract(data, '$.decision') = 'block') AS stopped,
              SUM(event = 'llm.turn_classified') AS turns,
              SUM(event = 'llm.request') AS model_calls,
              SUM(event = 'axis.session_end') AS ended
         FROM events WHERE session IS NOT NULL GROUP BY session ORDER BY last_id DESC`,
    )
    .all();
  const userOf = db.prepare(
    `SELECT json_extract(data, '$.identity.user') AS user FROM events
      WHERE session = ? AND json_extract(data, '$.identity.user') IS NOT NULL ORDER BY id LIMIT 1`,
  );
  const out = [];
  for (const r of rows) {
    const who = userOf.get(r.session)?.user ?? null;
    if (user && who !== user) continue;
    out.push({
      session: r.session,
      user: who,
      started: r.first,
      last: r.last,
      ended: r.ended > 0,
      turns: r.turns,
      commands: r.commands,
      stopped: r.stopped,
      model_calls: r.model_calls,
    });
    if (out.length >= limit) break;
  }
  return out;
}

/** The sessions whose id starts with `prefix`, newest first. */
export function findSessions(db, prefix) {
  return db
    .prepare("SELECT session FROM events WHERE session IS NOT NULL AND substr(session, 1, ?) = ? GROUP BY session ORDER BY MAX(id) DESC")
    .all(prefix.length, prefix)
    .map((r) => r.session);
}

function parse(row) {
  try {
    return JSON.parse(row.data);
  } catch {
    return { event: "unreadable" };
  }
}

/** A redacted argv as one line: `bash -c X` is X, clipped. */
export function commandText(argv) {
  if (!Array.isArray(argv) || !argv.length) return "";
  const parts = argv.length === 3 && /(^|\/)(ba)?sh$/.test(argv[0]) && argv[1] === "-c" ? [argv[2]] : argv;
  const text = parts.map(String).join(" ").replace(/\s+/g, " ").trim();
  return text.length > COMMAND_CHARS ? `${text.slice(0, COMMAND_CHARS - 1)}…` : text;
}

/** How one axis.toolcall ended, in a word, and why when it did not run. */
export function commandResult(e) {
  if (e.decision === "block") {
    if (e.admission?.decision === "require_approval") return { status: "held", why: e.admission?.reason ?? null };
    const why = e.block_reason === "policy" ? (e.admission?.reason ?? "policy") : (e.block_reason ?? null);
    return { status: "refused", why };
  }
  switch (e.outcome) {
    case "ok":
      return { status: "ok", why: null };
    case "command_error":
      return { status: "failed", why: e.result?.exit != null ? `exit ${e.result.exit}` : null };
    case "sandbox_error":
      return { status: "contained", why: "the sandbox stopped it" };
    case "timeout":
      return { status: "timeout", why: null };
    default:
      return { status: e.outcome ?? "unknown", why: null };
  }
}

function approvalWhat(a) {
  const kind = a.kind ?? "turn";
  if (kind === "turn") return [a.category, a.envelope].filter(Boolean).join(" / ") || "turn";
  if (kind === "command") return `command #${a.seq ?? "?"}`;
  if (kind === "plan") return `plan (needs ${a.needs ?? "?"})`;
  if (kind === "web_fetch") return a.url ? `page ${a.url}` : "page";
  if (kind === "search") return `search (${a.provider ?? "?"})`;
  return kind;
}

// Who answers a pending approval: the developer with `gas ask`, or an approver.
function answeredBy(a) {
  const kind = a.kind ?? "turn";
  return a.approver_rule === "self" || ["plan", "question", "release"].includes(kind) ? "you" : "an approver";
}

function newTurn(n, e) {
  return {
    turn: n,
    trace_id: e?.trace_id ?? null,
    time: e?.time ?? null,
    category: e?.category ?? null,
    envelope: e?.envelope ?? null,
    approval: e?.approval ?? null,
    model: { calls: 0, local: 0, frontier: 0, other: 0, refused: 0, input_tokens: 0, output_tokens: 0 },
    steps: [],
  };
}

/** One session, turn by turn. Null when the ledger has no row for it. */
export function sessionStory(db, session) {
  const rows = db.prepare("SELECT id, data FROM events WHERE session = ? ORDER BY id").all(session);
  if (!rows.length) return null;
  const story = {
    session,
    user: null,
    user_source: null,
    started: null,
    ended: null,
    last: null,
    profile: null,
    turns: [],
    pending: [],
    counts: { turns: 0, commands: 0, ok: 0, failed: 0, refused: 0, held: 0, model_calls: 0, approvals: 0, exports: 0, pushes: 0 },
  };
  const before = newTurn(null, null);
  const byTrace = new Map();
  const pending = new Map();
  let current = before;
  const turnFor = (e) => (e.trace_id && byTrace.get(e.trace_id)) || current;

  for (const row of rows) {
    const e = parse(row);
    story.last = e.time ?? story.last;
    if (!story.user && e.identity?.user) {
      story.user = e.identity.user;
      story.user_source = e.identity.user_source ?? null;
    }
    switch (e.event) {
      case "axis.session_start":
        story.started ??= e.time ?? null;
        story.profile ??= e.profile ?? null;
        if (e.identity?.user) [story.user, story.user_source] = [e.identity.user, e.identity.user_source ?? null];
        break;
      case "axis.session_end":
        story.ended = e.time ?? null;
        break;
      case "llm.turn_classified": {
        current = newTurn(e.turn ?? story.turns.length + 1, e);
        story.turns.push(current);
        if (e.trace_id) byTrace.set(e.trace_id, current);
        story.counts.turns += 1;
        break;
      }
      case "llm.request": {
        const m = turnFor(e).model;
        m.calls += 1;
        story.counts.model_calls += 1;
        if (e.decision === "refused" || e.decision === "block") m.refused += 1;
        const tier = e.routing?.tier;
        if (tier === "local") m.local += 1;
        else if (tier === "frontier") m.frontier += 1;
        else if (tier) m.other += 1;
        m.input_tokens += Number(e.result?.prompt_tokens) || 0;
        m.output_tokens += Number(e.result?.completion_tokens) || 0;
        break;
      }
      case "axis.toolcall": {
        const argv = e.command?.argv_redacted ?? [];
        const result = commandResult(e);
        const step = {
          kind: "command",
          time: e.time ?? null,
          seq: e.command?.seq ?? null,
          tool: e.attributes?.["tool.name"] ?? "run",
          command: commandText(argv),
          ...result,
          ms: e.result?.duration_ms ?? null,
        };
        if (argv[0] === "export") step.leaves = "export";
        else if (argv.includes("git") && argv.includes("push")) step.leaves = "push";
        else if (/^git push\b/.test(step.command)) step.leaves = "push";
        turnFor(e).steps.push(step);
        story.counts.commands += 1;
        if (result.status === "ok") story.counts.ok += 1;
        else if (result.status === "refused") story.counts.refused += 1;
        else if (result.status === "held") story.counts.held += 1;
        else story.counts.failed += 1;
        if (step.leaves && result.status === "ok") story.counts[step.leaves === "export" ? "exports" : "pushes"] += 1;
        break;
      }
      case "axis.approval.pending": {
        const a = e.approval ?? {};
        const step = {
          kind: "approval",
          time: e.time ?? null,
          approval_id: a.approval_id ?? null,
          what: approvalWhat(a),
          approval_kind: a.kind ?? "turn",
          reason: a.reason ?? a.held_by ?? null,
          answered_by: answeredBy(a),
          decision: null,
          approver: null,
        };
        turnFor(e).steps.push(step);
        if (step.approval_id) pending.set(step.approval_id, step);
        story.counts.approvals += 1;
        break;
      }
      case "axis.approval.decided": {
        const a = e.approval ?? {};
        const step = pending.get(a.approval_id);
        if (step) {
          step.decision = a.decision ?? null;
          step.approver = a.approver ?? null;
          step.decided_reason = a.reason ?? null;
          pending.delete(a.approval_id);
        }
        break;
      }
      case "axis.approval.stop":
        turnFor(e).steps.push({ kind: "stop", time: e.time ?? null, approver: e.approval?.approver ?? e.approver ?? null, reason: e.approval?.reason ?? e.reason ?? null });
        break;
      case "axis.taint": {
        const t = e.taint ?? {};
        turnFor(e).steps.push(
          t.cleared
            ? { kind: "taint_cleared", time: e.time ?? null, by: t.cleared.by ?? null, reason: t.cleared.reason ?? null }
            : { kind: "taint", time: e.time ?? null, tool: t.tool ?? null, reasons: Array.isArray(t.reasons) ? t.reasons : [] },
        );
        break;
      }
      default:
        break;
    }
  }
  if (before.steps.length || before.model.calls) story.turns.unshift(before);
  story.pending = [...pending.values()];
  return story;
}

const pad = (n) => String(n).padStart(2, "0");
function clock(t, withDate = false) {
  if (t == null) return "?";
  const d = new Date(t * 1000);
  const hm = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return withDate ? `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${hm}` : hm;
}
function span(a, b) {
  if (a == null || b == null) return "";
  const s = Math.max(0, Math.round(b - a));
  return s < 120 ? `${s} s` : s < 7200 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`;
}
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : /(s|sh|ch)$/.test(word) ? "es" : "s"}`;

// Why a turn or command waits, as the approval and admission rows name it.
const HELD_BY = {
  envelope: "it can write (WriteCapable)",
  row: "its catalog row asks for approval",
  confirm: "DefenseClaw asked for a person",
  tainted: "the session is tainted",
};
const heldBy = (why) => HELD_BY[why] ?? why;
const tokens = (n) => (n >= 10_000 ? `${Math.round(n / 1000)}k` : String(n));

const STATUS = { ok: "ok", failed: "failed", contained: "contained", timeout: "timed out", refused: "REFUSED", held: "HELD" };

/** A pending approval's next step, as the person at the desk types it. */
export function approvalHint(p, gas = "gas") {
  return p.answered_by === "you" ? `${gas} ask show ${p.approval_id}` : `waits for an approver (${gas} approve show ${p.approval_id})`;
}

/** The list of sessions as lines. */
export function formatSessions(list, { gas = "gas" } = {}) {
  if (!list.length) return ["No sessions in this ledger yet."];
  const lines = [];
  for (const s of list) {
    const state = s.ended ? `ended after ${span(s.started, s.last)}` : `last active ${clock(s.last)}`;
    const stopped = s.stopped ? `, ${s.stopped} refused or held` : "";
    lines.push(`${s.session}  ${clock(s.started, true)}  ${s.user ?? "?"}  ${plural(s.turns, "turn")}, ${plural(s.commands, "command")}${stopped}  (${state})`);
  }
  lines.push("", `${gas} log SESSION shows one, turn by turn; the start of its id is enough.`);
  return lines;
}

/** One session's story as lines. */
export function formatStory(story, { gas = "gas" } = {}) {
  const c = story.counts;
  const lines = [];
  const who = story.user ? `${story.user}${story.user_source === "kernel" ? "" : ` (${story.user_source ?? "unverified"})`}` : "unknown user";
  const end = story.ended != null ? `ended ${clock(story.ended)} (${span(story.started ?? story.last, story.ended)})` : `still open, last event ${clock(story.last)}`;
  lines.push(`Session ${story.session}, ${who}`);
  lines.push(`Started ${clock(story.started ?? story.last, true)}, ${end}`);
  const stopped = [c.refused && `${c.refused} refused`, c.held && `${c.held} held`, c.failed && `${c.failed} failed`].filter(Boolean).join(", ");
  lines.push(`${plural(c.turns, "turn")}, ${plural(c.commands, "command")}${stopped ? ` (${stopped})` : ""}, ${plural(c.model_calls, "model call")}${c.exports || c.pushes ? `, ${plural(c.exports, "export")}, ${plural(c.pushes, "push")}` : ""}`);
  for (const t of story.turns) {
    lines.push("");
    if (t.turn == null) lines.push("Before the first prompt");
    else {
      const what = [t.category, t.envelope && `(${t.envelope})`].filter(Boolean).join(" ") || "unclassified";
      lines.push(`Turn ${t.turn}  ${clock(t.time)}  ${what}${t.approval === "require_approval" ? ", needs approval" : ""}`);
    }
    const m = t.model;
    if (m.calls) {
      const where = [m.local && `${m.local} local`, m.frontier && `${m.frontier} frontier`, m.other && `${m.other} other`, m.refused && `${m.refused} refused`].filter(Boolean).join(", ");
      lines.push(`  model     ${plural(m.calls, "call")}${where ? ` (${where})` : ""}, ${tokens(m.input_tokens)} in / ${tokens(m.output_tokens)} out tokens`);
    }
    for (const s of t.steps) {
      if (s.kind === "command") {
        const took = s.ms != null && s.status !== "refused" && s.status !== "held" ? (s.ms < 1000 ? `${s.ms} ms` : `${(s.ms / 1000).toFixed(1)} s`) : null;
        const details = [s.status === "held" ? heldBy(s.why) : s.why, took].filter(Boolean).join(", ");
        lines.push(`  ${(STATUS[s.status] ?? s.status).padEnd(9)} ${s.command}${details ? `  (${details})` : ""}`);
      } else if (s.kind === "approval") {
        const answer = s.decision ? `${s.decision}${s.approver ? ` by ${s.approver}` : ""}${s.decided_reason ? ` (${s.decided_reason})` : ""}` : `waiting for ${s.answered_by}`;
        lines.push(`  approval  ${s.what}${s.reason ? `, because ${heldBy(s.reason)}` : ""}: ${answer}  [${s.approval_id}]`);
      } else if (s.kind === "taint") {
        lines.push(`  tainted   by a ${s.tool ?? "tool"} result${s.reasons.length ? ` (${s.reasons.join(", ")})` : ""}: later commands run narrowed until an approver clears it`);
      } else if (s.kind === "taint_cleared") {
        lines.push(`  cleared   taint lifted by ${s.by ?? "an approver"}${s.reason ? ` (${s.reason})` : ""}`);
      } else if (s.kind === "stop") {
        lines.push(`  STOPPED   by ${s.approver ?? "an approver"}${s.reason ? ` (${s.reason})` : ""}: the session's leases were revoked`);
      }
    }
  }
  if (story.pending.length) {
    lines.push("", `Waiting: ${plural(story.pending.length, "approval")}`);
    for (const p of story.pending) lines.push(`  ${p.approval_id}  ${p.what}  ->  ${approvalHint(p, gas)}`);
  }
  return lines;
}

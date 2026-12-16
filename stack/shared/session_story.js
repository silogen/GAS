// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A session as the person at the desk reads it: turn by turn, what was asked
// for, what ran and how each command ended, what was refused or held, which
// approvals were asked and who answered, and what is still waiting. Pages
// fetched, searches, pull requests, outside tools, package installs,
// sub-agents and services are told as commands are; the events it does not
// tell are counted. Reads the ledger's `events` only, from a read-only handle;
// `gas log` and the dashboard print it. Commands are the redacted argv the
// ledger keeps, never more. The agent chose much of this text (a command, a
// URL, a branch), so the printed forms escape what a terminal would act on.

import { shown } from "../approver/show.js";

const COMMAND_CHARS = 160;

// `data` where it is JSON, else null: one unreadable row must not fail a list.
const ROWS = "(SELECT id, time, event, session, CASE WHEN json_valid(data) THEN data END AS data FROM events WHERE session IS NOT NULL)";

/** Each session, newest first: who it was, when, and how much it did. */
export function listSessions(db, { user = null, limit = 20 } = {}) {
  const rows = db
    .prepare(
      `SELECT session, MIN(time) AS first, MAX(time) AS last, MAX(id) AS last_id,
              COUNT(DISTINCT CASE WHEN event IN ('axis.toolcall', 'axis.toolcall.intent')
                                  THEN COALESCE(json_extract(data, '$.command_id'), 'row ' || id) END) AS commands,
              SUM(COALESCE(CASE event
                WHEN 'axis.toolcall' THEN json_extract(data, '$.decision') = 'block'
                WHEN 'axis.fetch' THEN json_extract(data, '$.fetch.decision') = 'refused'
                WHEN 'axis.search' THEN json_extract(data, '$.search.decision') = 'refused'
                WHEN 'axis.pull_request' THEN json_extract(data, '$.pull_request.decision') = 'refused'
                WHEN 'axis.outside_call' THEN json_extract(data, '$.call.decision') = 'refused'
                WHEN 'axis.registry_call' THEN json_extract(data, '$.registry.decision') = 'refused'
                WHEN 'axis.subagent.refused' THEN 1
              END, 0)) AS stopped,
              SUM(event = 'llm.turn_classified') AS turns,
              SUM(event = 'llm.request') AS model_calls,
              SUM(event = 'axis.session_end') AS ended
         FROM ${ROWS} GROUP BY session ORDER BY last_id DESC`,
    )
    .all();
  // Whose session it is: who started it, as sessionStory says. A start the
  // door refused names its caller, and can come first.
  const firstUser = (where) =>
    db.prepare(
      `SELECT json_extract(data, '$.identity.user') AS user FROM ${ROWS}
        WHERE session = ? ${where} AND json_extract(data, '$.identity.user') IS NOT NULL ORDER BY id LIMIT 1`,
    );
  const starter = firstUser("AND event = 'axis.session_start'");
  const anyone = firstUser("");
  const out = [];
  for (const r of rows) {
    const who = (starter.get(r.session) ?? anyone.get(r.session))?.user ?? null;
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

const oneLine = (value) => {
  const text = String(value ?? "").replace(/\s+/g, " ").trim();
  return text.length > COMMAND_CHARS ? `${text.slice(0, COMMAND_CHARS - 1)}…` : text;
};

/** A redacted argv as one line: `bash -c X` is X, clipped. */
export function commandText(argv) {
  if (!Array.isArray(argv) || !argv.length) return "";
  const parts = argv.length === 3 && /(^|\/)(ba)?sh$/.test(argv[0]) && argv[1] === "-c" ? [argv[2]] : argv;
  return oneLine(parts.map(String).join(" "));
}

// Why a turn or command waits, as the approval and admission rows name it.
const HELD_BY = {
  envelope: "it can write (WriteCapable)",
  row: "its catalog row asks for approval",
  confirm: "DefenseClaw asked for a person",
  tainted: "the session is tainted",
  other: "the request needs approval",
  not_in_row: "no catalog row of this turn names the tool",
  destination_held: "the user did not name where it goes",
};

// The rows give one reason, a list of them (a turn's held_by), or a list as
// one string (a page's or a search's reason).
function heldBy(why) {
  if (why == null) return null;
  const all = Array.isArray(why) ? why : String(why).split(",").every((w) => Object.hasOwn(HELD_BY, w)) ? String(why).split(",") : [why];
  return [...new Set(all.map((w) => (Object.hasOwn(HELD_BY, w) ? HELD_BY[w] : String(w))))].join(" and ") || null;
}

// A held command's admission says only require_approval; the engine that held
// it says why.
function heldCommand(admission) {
  if (admission.reason && admission.reason !== "require_approval") return heldBy(admission.reason);
  const why = admission.engine?.reason;
  return why ? `needs approval: ${oneLine(why)}` : "needs approval";
}

// The outcomes under which an approved request took effect, and what the
// others mean. A row without an outcome does not say.
const TOOK_EFFECT = new Set(["approved", "ran", "released", "nothing_to_release"]);
const NO_EFFECT = {
  stale: "the turn had already moved on",
  epoch_changed: "the catalog or its tools changed first",
  taint_changed: "the session read more outside content first",
  changes_changed: "the files changed first",
  changes_unread: "the files could not be compared",
  stale_base: "the work's files moved on first",
  mint_failed: "its lease could not be made",
};

/** How one axis.toolcall ended, in a word, and why when it did not run. */
export function commandResult(e) {
  if (e.decision === "block") {
    if (e.admission?.decision === "require_approval") return { status: "held", why: heldCommand(e.admission) };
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

const listed = (v) => (Array.isArray(v) ? v.map(String).join(", ") : "");
const packageName = (p) => (typeof p === "string" ? p : [p?.name, p?.version].filter(Boolean).join("@"));

// How the rows of the calls that are not commands end, as commandResult does.
const CALL_STATUS = {
  sent: "ok", opened: "ok", installed: "ok", answered: "ok",
  refused: "refused", timed_out: "timeout",
};

/**
 * The rows of a call that is not a command. `phase` is start, end, or both in
 * one row (only); `key` joins a start to its end; `text` is the call as one
 * line. Null for any other row.
 */
function callRow(e) {
  const ended = (r, why = null) => ({ status: CALL_STATUS[r.decision] ?? "failed", why: why || null, ms: r.latency_ms ?? null });
  const refusedOr = (r) => (r.decision === "refused" ? listed(r.reasons) || r.reason : r.reason);
  switch (e.event) {
    case "axis.fetch.intent":
    case "axis.fetch": {
      const r = e.fetch ?? {};
      return { call: "fetch", phase: e.event === "axis.fetch" ? "end" : "start", key: r.tool_use_id ?? r.url_digest, text: `fetch ${r.url_redacted ?? r.host ?? "?"}`, ...ended(r, refusedOr(r)) };
    }
    case "axis.search.intent":
    case "axis.search": {
      const r = e.search ?? {};
      return { call: "search", phase: e.event === "axis.search" ? "end" : "start", key: r.tool_use_id ?? r.query_digest, text: `search ${r.query_redacted ?? "?"}`, ...ended(r, refusedOr(r)) };
    }
    case "axis.pull_request.intent":
    case "axis.pull_request": {
      const r = e.pull_request ?? {};
      const why = r.decision === "opened" ? [r.number != null && `#${r.number}`, r.url].filter(Boolean).join(" ") : r.reason;
      return { call: "pull_request", phase: e.event === "axis.pull_request" ? "end" : "start", key: r.tool_use_id ?? r.digest, text: `pull request ${r.repo ?? "?"} ${r.head ?? "?"} -> ${r.base ?? "?"}`, ...ended(r, why) };
    }
    case "axis.outside_call": {
      const r = e.call ?? {};
      const end = ended(r, refusedOr(r));
      if (r.decision === "sent" && r.is_error) [end.status, end.why] = ["failed", (r.reasons ?? []).includes("result_too_large") ? "result_too_large" : "the tool reported an error"];
      return { call: "outside_call", phase: "only", key: null, text: `tool ${[r.server, r.tool].filter(Boolean).join("/") || r.offered || "?"}`, ...end };
    }
    case "axis.registry_call": {
      const r = e.registry ?? {};
      const asked = Array.isArray(r.requested) && r.requested.length ? r.requested : (r.resolved ?? []);
      const names = r.lockfile ?? (Array.isArray(asked) ? asked.map(packageName).filter(Boolean).join(" ") : "");
      const why = r.reason ?? (CALL_STATUS[r.decision] ? null : r.decision);
      return { call: "install", phase: r.stage === "receipt" ? "start" : "end", key: r.receipt, text: `install ${names || r.ecosystem || "packages"}`, ...ended(r, why) };
    }
    case "axis.subagent.refused":
      return { call: "subagent", phase: "only", key: null, text: "sub-agent", status: "refused", why: e.subagent?.reason ?? null, ms: null };
    case "axis.subagent.start":
    case "axis.subagent.end": {
      const r = e.subagent ?? {};
      const status = CALL_STATUS[r.outcome] ?? "failed";
      const why = status === "failed" ? (r.error ?? (r.outcome === "failed" && r.exit_code != null ? `exit ${r.exit_code}` : r.outcome)) : null;
      return { call: "subagent", phase: e.event === "axis.subagent.end" ? "end" : "start", key: r.session, text: `sub-agent ${r.session ?? "?"}${r.envelope ? ` (${r.envelope})` : ""}`, status, why: why ?? null, ms: r.duration_ms ?? null };
    }
    case "axis.service_open":
    case "axis.service_close": {
      const r = e.service ?? {};
      return { call: "service", phase: e.event === "axis.service_close" ? "end" : "start", key: r.service_id, text: `service ${r.command_redacted ?? r.service_id ?? "?"}`, status: "closed", why: r.reason ?? null, ms: r.duration_s != null ? r.duration_s * 1000 : null };
    }
    default:
      return null;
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
    counts: { turns: 0, commands: 0, ok: 0, failed: 0, refused: 0, held: 0, model_calls: 0, approvals: 0, exports: 0, pushes: 0, running: 0, calls: 0, calls_refused: 0, calls_failed: 0 },
    // Events the turns do not tell, by kind, most first.
    not_shown: [],
  };
  const before = newTurn(null, null);
  const byTrace = new Map();
  const pending = new Map();
  const running = new Map();
  const taints = new Set();
  const notShown = new Map();
  let startedBy = false;
  let current = before;
  const turnFor = (e) => (e.trace_id && byTrace.get(e.trace_id)) || current;
  // A call's start takes its place in the turn; its end completes that step.
  const begin = (key, e, step) => {
    turnFor(e).steps.push(step);
    running.set(key, [...(running.get(key) ?? []), step]);
  };
  const finish = (key, e, step) => {
    const open = running.get(key)?.shift();
    if (!open) turnFor(e).steps.push(step);
    else Object.assign(open, step, { time: open.time ?? step.time });
    return open ?? step;
  };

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
        if (e.identity?.user && !startedBy) {
          [story.user, story.user_source] = [e.identity.user, e.identity.user_source ?? null];
          startedBy = true;
        }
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
      case "axis.toolcall.intent":
        if (e.command_id) {
          begin(`command ${e.command_id}`, e, {
            kind: "command", time: e.time ?? null, seq: e.command?.seq ?? e.seq ?? null, tool: "run",
            command: commandText(e.command?.argv_redacted), status: "running", why: null, ms: null,
          });
        }
        break;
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
        finish(`command ${e.command_id}`, e, step);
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
          reason: heldBy(a.reason ?? a.held_by ?? null),
          answered_by: answeredBy(a),
          decision: null,
          approver: null,
          outcome: null,
          took_effect: null,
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
          step.outcome = a.outcome ?? null;
          if (a.decision === "approved" && a.outcome != null) step.took_effect = TOOK_EFFECT.has(a.outcome);
          pending.delete(a.approval_id);
        }
        break;
      }
      case "axis.approval.stop":
        turnFor(e).steps.push({ kind: "stop", time: e.time ?? null, approver: e.approval?.approver ?? e.approver ?? null, reason: e.approval?.reason ?? e.reason ?? null });
        break;
      case "axis.taint": {
        const t = e.taint ?? {};
        // A taint already told is written again when the session first runs a
        // command that can change files (`wrote_on`). A new tainting result
        // under the same taint has no `wrote_on`, and is told.
        if (!t.cleared && t.wrote_on !== undefined && taints.has(t.taint_id)) break;
        if (t.taint_id) taints.add(t.taint_id);
        turnFor(e).steps.push(
          t.cleared
            ? { kind: "taint_cleared", time: e.time ?? null, by: t.cleared.by ?? null, reason: t.cleared.reason ?? null }
            : { kind: "taint", time: e.time ?? null, tool: t.tool ?? null, reasons: Array.isArray(t.reasons) ? t.reasons : [] },
        );
        break;
      }
      default: {
        const row = callRow(e);
        if (!row) {
          const kind = String(e.event ?? "unnamed");
          notShown.set(kind, (notShown.get(kind) ?? 0) + 1);
          break;
        }
        const { phase, key, ...told } = row;
        const step = { kind: "call", time: e.time ?? null, ...told, text: oneLine(told.text), why: told.why == null ? null : oneLine(told.why) };
        const id = `${row.call} ${key}`;
        if (phase === "start") {
          begin(id, e, { ...step, status: "running", why: null, ms: null });
          break;
        }
        // An end can say less than its start did (a service's close has no command).
        const open = phase === "end" ? running.get(id)?.[0] : null;
        if (open && ["service", "subagent"].includes(row.call)) step.text = open.text;
        if (phase === "end") finish(id, e, step);
        else turnFor(e).steps.push(step);
        story.counts.calls += 1;
        if (step.status === "refused") story.counts.calls_refused += 1;
        else if (step.status === "failed" || step.status === "timeout") story.counts.calls_failed += 1;
      }
    }
  }
  // What the ledger has no end for: still running, unless the session is over.
  for (const step of [...running.values()].flat()) {
    if (story.ended != null) [step.status, step.why] = ["unfinished", "the ledger has no end for it"];
    else story.counts.running += 1;
    story.counts[step.kind === "command" ? "commands" : "calls"] += 1;
  }
  story.not_shown = [...notShown].map(([event, n]) => ({ event, n })).sort((a, b) => b.n - a.n);
  if (before.steps.length || before.model.calls) story.turns.unshift(before);
  story.pending = [...pending.values()];
  return story;
}

/** Every approval still waiting, across the ledger, oldest first. */
export function pendingApprovals(db, { user = null } = {}) {
  const decided = new Set(
    db
      .prepare("SELECT json_extract(data, '$.approval.approval_id') AS id FROM events WHERE event = 'axis.approval.decided'")
      .all()
      .map((r) => r.id),
  );
  const out = [];
  for (const row of db.prepare("SELECT id, session, data FROM events WHERE event = 'axis.approval.pending' ORDER BY id").all()) {
    const e = parse(row);
    const a = e.approval ?? {};
    if (!a.approval_id || decided.has(a.approval_id)) continue;
    if (user && e.identity?.user !== user && a.requester?.user !== user) continue;
    out.push({ approval_id: a.approval_id, session: row.session, turn: a.turn ?? null, time: e.time ?? null, what: approvalWhat(a), answered_by: answeredBy(a) });
  }
  return out;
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
const tokens = (n) => (n >= 10_000 ? `${Math.round(n / 1000)}k` : String(n));

const STATUS = { ok: "ok", failed: "failed", contained: "contained", timeout: "timed out", refused: "REFUSED", held: "HELD", running: "running", unfinished: "no end", closed: "closed" };

// Every string of `value` with what a terminal acts on or hides escaped, so
// no line below can print ledger text raw.
function printable(value) {
  if (typeof value === "string") return shown(value);
  if (Array.isArray(value)) return value.map(printable);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, printable(v)]));
  return value;
}

function approvalAnswer(s) {
  if (!s.decision) return `waiting for ${s.answered_by}`;
  const by = `${s.decision}${s.approver ? ` by ${s.approver}` : ""}${s.decided_reason ? ` (${s.decided_reason})` : ""}`;
  if (s.took_effect !== false) return by;
  const why = Object.hasOwn(NO_EFFECT, s.outcome) ? `${NO_EFFECT[s.outcome]} (${s.outcome})` : s.outcome;
  return `${by}, but it had no effect: ${why}`;
}

/** A pending approval's next step, as the person at the desk types it. */
export function approvalHint(p, gas = "gas") {
  return p.answered_by === "you" ? `${gas} ask show ${p.approval_id}` : `waits for an approver (${gas} approve show ${p.approval_id})`;
}

/** The list of sessions as lines. */
export function formatSessions(list, { gas = "gas" } = {}) {
  if (!list.length) return ["No sessions in this ledger yet."];
  const lines = [];
  for (const s of printable(list)) {
    const state = s.ended ? `ended after ${span(s.started, s.last)}` : `last active ${clock(s.last)}`;
    const stopped = s.stopped ? `, ${s.stopped} refused or held` : "";
    lines.push(`${s.session}  ${clock(s.started, true)}  ${s.user ?? "?"}  ${plural(s.turns, "turn")}, ${plural(s.commands, "command")}${stopped}  (${state})`);
  }
  lines.push("", `${gas} log SESSION shows one, turn by turn; the start of its id is enough.`);
  return lines;
}

/** One session's story as lines. */
export function formatStory(raw, { gas = "gas" } = {}) {
  const story = printable(raw);
  const c = story.counts;
  const lines = [];
  const who = story.user ? `${story.user}${story.user_source === "kernel" ? "" : ` (${story.user_source ?? "unverified"})`}` : "unknown user";
  const end = story.ended != null ? `ended ${clock(story.ended)} (${span(story.started ?? story.last, story.ended)})` : `still open, last event ${clock(story.last)}`;
  lines.push(`Session ${story.session}, ${who}`);
  lines.push(`Started ${clock(story.started ?? story.last, true)}, ${end}`);
  const stopped = [c.refused && `${c.refused} refused`, c.held && `${c.held} held`, c.failed && `${c.failed} failed`].filter(Boolean).join(", ");
  const callsStopped = [c.calls_refused && `${c.calls_refused} refused`, c.calls_failed && `${c.calls_failed} failed`].filter(Boolean).join(", ");
  const calls = c.calls ? `, ${plural(c.calls, "other call")}${callsStopped ? ` (${callsStopped})` : ""}` : "";
  lines.push(`${plural(c.turns, "turn")}, ${plural(c.commands, "command")}${stopped ? ` (${stopped})` : ""}${calls}${c.running ? `, ${c.running} still running` : ""}, ${plural(c.model_calls, "model call")}${c.exports || c.pushes ? `, ${plural(c.exports, "export")}, ${plural(c.pushes, "push")}` : ""}`);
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
      if (s.kind === "command" || s.kind === "call") {
        const took = s.ms != null && s.status !== "refused" && s.status !== "held" ? (s.ms < 1000 ? `${s.ms} ms` : `${(s.ms / 1000).toFixed(1)} s`) : null;
        const details = [s.why, took].filter(Boolean).join(", ");
        lines.push(`  ${(STATUS[s.status] ?? s.status).padEnd(9)} ${s.command ?? s.text}${details ? `  (${details})` : ""}`);
      } else if (s.kind === "approval") {
        lines.push(`  approval  ${s.what}${s.reason ? `, because ${s.reason}` : ""}: ${approvalAnswer(s)}  [${s.approval_id}]`);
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
  if (story.not_shown.length) {
    const total = story.not_shown.reduce((n, k) => n + k.n, 0);
    lines.push("", `Not shown: ${plural(total, "other event")} (${story.not_shown.map((k) => `${k.event} ${k.n}`).join(", ")})`);
  }
  return lines;
}

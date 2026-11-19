// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Per-turn trace ids — INFERENCE-plane authority.
//
// The trace model: one USER PROMPT plus every LLM call and every tool call
// that happens until the NEXT user prompt is ONE trace. So a single agent session
// (one identity.session) contains MANY trace_ids — one per conversational turn.
//
// The two planes are separate processes, so — exactly like identity.session —
// they can only share a trace_id through an out-of-band seam. The proxy is the
// authority: it is the only component that sees the raw user prompt, so it detects
// a new turn, mints a fresh trace_id + root span, and writes them to a shared
// STATEFILE. The tool-plane connector READS that statefile to stamp its
// axis.toolcall events with the same trace_id (see gateway/tool_plane/trace.js).
//
// Statefile path: AXIS_TRACE_STATE (exported by the launcher to BOTH planes, like
// AXIS_SESSION); default ${TMPDIR}/axis-trace-<session>.json. Ids are OpenTelemetry
// format: trace_id = 32 lowercase hex, span_id = 16 lowercase hex.

import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const nowEpoch = () => Date.now() / 1000;

/** 32 lowercase hex chars (16 bytes) — OTEL trace_id. */
export function newTraceId() {
  return randomBytes(16).toString("hex");
}

/** 16 lowercase hex chars (8 bytes) — OTEL span_id. */
export function newSpanId() {
  return randomBytes(8).toString("hex");
}

/** W3C traceparent for a span: how a span is handed to another process (the
 *  TRACEPARENT environment variable, as OpenTelemetry's env carrier names it). */
export function traceparent({ trace_id, span_id } = {}) {
  return /^[0-9a-f]{32}$/.test(trace_id ?? "") && /^[0-9a-f]{16}$/.test(span_id ?? "") ? `00-${trace_id}-${span_id}-01` : null;
}

/** The span a traceparent names, or null. */
export function parseTraceparent(value) {
  const m = /^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/.exec(String(value ?? "").trim());
  return m ? { trace_id: m[1], span_id: m[2] } : null;
}

/** An OpenTelemetry span link: a causal edge to a span that is not the parent. */
export function spanLink(span, type, attributes = {}) {
  return { trace_id: span.trace_id, span_id: span.span_id, attributes: { "gas.link.type": type, ...attributes } };
}

/** Links of one type to each span that has ids; null when none has. */
export function linksTo(type, ...spans) {
  const out = spans.filter((s) => s?.trace_id && s?.span_id).map((s) => spanLink(s, type));
  return out.length ? out : null;
}

// Enough for the calls of the turns in flight; the oldest is forgotten first.
const SPAN_MEMORY = 1024;

function remember(map, key, value) {
  map.delete(key);
  map.set(key, value);
  if (map.size > SPAN_MEMORY) map.delete(map.keys().next().value);
}

/** Resolve the shared statefile path for a session. */
export function traceStatePath(session, env = process.env) {
  const override = (env.AXIS_TRACE_STATE || "").trim();
  if (override) return override;
  const safe = String(session || "nosession").replace(/[^A-Za-z0-9._-]/g, "_");
  return join(env.TMPDIR || tmpdir(), `axis-trace-${safe}.json`);
}

/** Shared per-session trace state persisted to a JSON statefile. The proxy owns
 *  writes (it advances the turn); the connector only reads (see readTraceState). */
export class TraceState {
  // Where a call's and a result's spans hang (a tool call under the model
  // call that asked for it), by the harness's
  // tool_use_id, and the results each request carried, by its seq. In memory
  // only: a tool plane in this process (the unified gateway) reads it; the
  // two-process connector keeps the turn's root as parent.
  #asked = new Map();
  #ran = new Map();
  #fed = new Map();

  constructor(session, env = process.env) {
    this.session = session;
    this.path = traceStatePath(session, env);
    this.trace_id = null;
    this.root_span_id = null;
    this.turn = -1;
  }

  /** Begin a new turn: mint a fresh trace + root span, bump the turn counter, and
   *  persist. Returns the new state. Called by the proxy when it sees a genuinely
   *  new user prompt. */
  startTurn() {
    this.trace_id = newTraceId();
    this.root_span_id = newSpanId();
    this.turn += 1;
    this.#persist();
    return this.current();
  }

  /** Ensure a trace exists without advancing the turn (e.g. first call of a
   *  session that wasn't a detectable new-user turn). */
  ensure() {
    if (!this.trace_id) return this.startTurn();
    return this.current();
  }

  current() {
    return { trace_id: this.trace_id, root_span_id: this.root_span_id, turn: this.turn };
  }

  /** A request's span asked for these calls. */
  noteAsked(ids, span) {
    if (!span?.span_id) return;
    for (const id of ids ?? []) if (typeof id === "string" && id) remember(this.#asked, id, { trace_id: span.trace_id, span_id: span.span_id });
  }

  /** The span of the row that recorded the call. */
  noteRan(id, span) {
    if (typeof id === "string" && id && span?.span_id) remember(this.#ran, id, { trace_id: span.trace_id, span_id: span.span_id });
  }

  /** A result's span arrived in request `seq`. */
  noteFed(seq, id, span) {
    if (!Number.isInteger(seq) || !span?.span_id) return;
    const links = this.#fed.get(seq) ?? new Map();
    const key = id || span.span_id;
    if (!links.has(key)) links.set(key, spanLink(span, "fed_by", id ? { "gas.tool_use_id": id } : {}));
    remember(this.#fed, seq, links);
  }

  /** The links to the results request `seq` carried, once. */
  takeFed(seq) {
    const links = this.#fed.get(seq);
    this.#fed.delete(seq);
    return links ? [...links.values()] : [];
  }

  /** The turn's trace for a call: under the request that asked for it when
   *  that request is in this trace, else linked to it. */
  forCall(id) {
    const trace = this.ensure();
    const asked = typeof id === "string" && id ? this.#asked.get(id) : null;
    if (!asked) return trace;
    return asked.trace_id === trace.trace_id
      ? { ...trace, parent_span_id: asked.span_id }
      : { ...trace, links: [spanLink(asked, "asked_by")] };
  }

  /** A result's parent span in `trace`: the call that returned it, else the
   *  request that asked for it; null for the turn's root. */
  resultParent(id, trace) {
    if (typeof id !== "string" || !id || !trace?.trace_id) return null;
    for (const span of [this.#ran.get(id), this.#asked.get(id)]) if (span?.trace_id === trace.trace_id) return span.span_id;
    return null;
  }

  /** Links from a row about call `id` that lives in another trace (the
   *  session's) to the request that asked for it. */
  askedLinks(id) {
    const asked = typeof id === "string" && id ? this.#asked.get(id) : null;
    return asked ? [spanLink(asked, "asked_by")] : [];
  }

  #persist() {
    const payload = {
      session: this.session,
      trace_id: this.trace_id,
      root_span_id: this.root_span_id,
      turn: this.turn,
      updated: nowEpoch(),
    };
    try {
      writeFileSync(this.path, JSON.stringify(payload) + "\n");
    } catch {
      /* best-effort: a statefile write failure must never break inference */
    }
  }
}

/** Read the current trace state written by the proxy. Returns null if the
 *  statefile does not exist yet or can't be parsed. Used by the tool plane. */
export function readTraceState(session, env = process.env) {
  const path = traceStatePath(session, env);
  try {
    const obj = JSON.parse(readFileSync(path, "utf8"));
    if (obj && typeof obj.trace_id === "string") return obj;
  } catch {
    /* no statefile yet / unreadable */
  }
  return null;
}

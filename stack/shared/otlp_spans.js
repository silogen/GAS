// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Ledger rows as OpenTelemetry spans, in the shape Splunk Agent Observability
// reads (the OpenTelemetry GenAI conventions). Each row already carries its
// trace, span, parent and links (TELEMETRY_CONTRACT.md §8.2); this adds what a
// span needs and a row does not have:
//
//   llm.request          `chat <model>`, kind CLIENT, its gen_ai.* attributes,
//                        from `time - result.duration_ms` to `time`
//   axis.toolcall        `execute_tool <tool.name>`, with gen_ai.tool.call.id;
//   outside, fetch,      the arguments are the redacted argv the ledger holds
//   search, subagent
//   llm.turn_classified  the turn's root span, `invoke_agent`, which no row
//                        holds: every row of a turn is under `root_span_id`.
//                        It ends at the last row of the turn's trace so far
//   any other row        a span named after its event, at its time
//
// The ledger never holds a prompt, a completion or a tool's output, and these
// spans do not either: the input and output attributes the receiver requires
// say what was withheld and how large it was. A row without a trace and span
// (the broker's rows that name only a lease) is not a span, and is counted.
// Every span carries the row as written in `gas.data`.

import { SPAN_KIND, STATUS_CODE } from "./otlp_proto.js";
import { layerOf } from "./trace_layers.js";

export const SCOPE = Object.freeze({ name: "gas.ledger", version: "1" });

const TRACE = /^(?!0{32})[0-9a-f]{32}$/;
const SPAN = /^(?!0{16})[0-9a-f]{16}$/;

const TOOL_ROWS = {
  "axis.toolcall": (e) => [e.attributes?.["tool.name"] ?? "run", e.harness?.tool_use_id],
  "axis.outside_call": (e) => [e.call?.tool ?? "outside_call", e.call?.tool_use_id ?? e.harness?.tool_use_id],
  "axis.fetch": (e) => ["fetch", e.fetch?.tool_use_id],
  "axis.search": (e) => ["search", e.search?.tool_use_id],
  "axis.subagent.start": (e) => ["delegate", e.subagent?.tool_use_id],
};

const withheld = (what) => `[withheld by GAS: ${what}]`;
const messages = (role, content) => JSON.stringify([{ role, content }]);
const nanos = (seconds) => BigInt(Math.round(seconds * 1e6)) * 1000n;
const plural = (n, word) => `${n ?? "?"} ${word}${n === 1 ? "" : "s"}`;

function error(type, message = type) {
  return { status: { code: STATUS_CODE.ERROR, message: String(message) }, attributes: { "error.type": String(type) } };
}

function chat(e) {
  const r = e.request ?? {};
  const res = e.result ?? {};
  const model = e.attributes?.["gen_ai.request.model"] ?? r.model ?? null;
  const failed = e.request?.refusal?.reason ? error(e.request.refusal.reason)
    : res.status >= 400 ? error(res.status, `HTTP ${res.status}`)
      : e.decision && e.decision !== "allow" ? error(e.decision) : null;
  return {
    name: model ? `chat ${model}` : "chat",
    kind: SPAN_KIND.CLIENT,
    duration: res.duration_ms,
    attributes: {
      ...e.attributes,
      "gen_ai.operation.name": "chat",
      "gen_ai.provider.name": e.attributes?.["gen_ai.provider.name"] ?? "unknown",
      "gen_ai.input.messages": messages("user", withheld(`${plural(r.messages, "message")}, ${plural(r.prompt_chars, "char")}`)),
      "gen_ai.output.messages": messages("assistant", withheld(plural(res.completion_chars, "char"))),
      ...failed?.attributes,
    },
    status: failed?.status,
  };
}

function tool(e, [toolName, callId]) {
  const run = e.event === "axis.toolcall";
  const failed = e.decision === "block"
    ? error(e.block_reason ?? "blocked")
    : run && e.outcome && e.outcome !== "ok" ? error(e.outcome) : null;
  return {
    name: `execute_tool ${toolName}`,
    kind: SPAN_KIND.INTERNAL,
    duration: e.result?.duration_ms,
    attributes: {
      "gen_ai.operation.name": "execute_tool",
      "gen_ai.provider.name": "gas",
      "gen_ai.tool.name": toolName,
      "gen_ai.tool.call.id": callId ?? null,
      "gen_ai.tool.call.arguments": run && e.command?.argv_redacted
        ? JSON.stringify({ argv: e.command.argv_redacted })
        : withheld("the arguments"),
      "gen_ai.tool.call.result": run
        ? JSON.stringify({ withheld_by: "GAS", outcome: e.outcome ?? null, exit: e.result?.exit ?? null })
        : withheld("the result"),
      ...failed?.attributes,
    },
    status: failed?.status,
  };
}

function turnRoot(e, end) {
  return {
    spanId: e.parent_span_id,
    parentSpanId: null,
    name: "invoke_agent",
    kind: SPAN_KIND.INTERNAL,
    end,
    attributes: {
      "gen_ai.operation.name": "invoke_agent",
      "gen_ai.provider.name": "gas",
      "gen_ai.input.messages": messages("user", withheld(`the prompt of turn ${e.turn ?? "?"}`)),
      "gen_ai.output.messages": messages("assistant", withheld(`the answer of turn ${e.turn ?? "?"}`)),
      "gas.turn.envelope": e.envelope ?? null,
      "gas.turn.category": e.category ?? null,
      "gas.turn.approval": e.approval ?? null,
    },
  };
}

/**
 * The span of one ledger row, or null when the row has no trace and span.
 *
 * @param {{ id: number, data: object }} row
 * @param {{ traceEnd?: (traceId: string) => number|null }} ctx
 *   `traceEnd`: the time of the last row of a trace in the ledger, which ends
 *   a turn's root span
 * @returns {{ resource: object, span: object }|null}
 */
export function spanOfRow({ id, data: e }, { traceEnd = () => null } = {}) {
  if (!TRACE.test(e?.trace_id ?? "")) return null;
  const root = e.event === "llm.turn_classified";
  if (!SPAN.test((root ? e.parent_span_id : e.span_id) ?? "")) return null;
  const toolRow = TOOL_ROWS[e.event];
  const shape = root
    ? turnRoot(e, traceEnd(e.trace_id))
    : e.event === "llm.request" ? chat(e)
      : toolRow ? tool(e, toolRow(e))
        : { name: e.event, kind: SPAN_KIND.INTERNAL, attributes: {} };
  const session = e.identity?.session ?? null;
  const time = Number(e.time);
  const start = Number.isFinite(shape.duration) && shape.duration > 0 ? time - shape.duration / 1000 : time;
  const end = Math.max(time, Number(shape.end) || time);
  return {
    resource: { ...e.resource, ...(session ? { "splunk_ao.session.id": session } : {}) },
    span: {
      traceId: e.trace_id,
      spanId: shape.spanId ?? e.span_id,
      parentSpanId: "parentSpanId" in shape ? shape.parentSpanId : SPAN.test(e.parent_span_id ?? "") ? e.parent_span_id : null,
      name: shape.name,
      kind: shape.kind,
      startNs: nanos(start),
      endNs: nanos(end),
      attributes: {
        ...shape.attributes,
        "gen_ai.conversation.id": session,
        "gas.event": e.event,
        "gas.event_id": e.event_id ?? null,
        "gas.ledger.row": id,
        "gas.layer": layerOf(e.event),
        "gas.session": session,
        "gas.lease_id": e.lease_id ?? null,
        "gas.campaign_id": e.campaign_id ?? null,
        "gas.data": JSON.stringify(e),
      },
      links: (Array.isArray(e.links) ? e.links : [])
        .filter((l) => TRACE.test(l?.trace_id ?? "") && SPAN.test(l?.span_id ?? ""))
        .map((l) => ({ traceId: l.trace_id, spanId: l.span_id, attributes: l.attributes ?? {} })),
      status: shape.status ?? null,
    },
  };
}

/** Spans grouped by resource, as encodeExportTraceRequest takes them. */
export function groupByResource(converted) {
  const groups = new Map();
  for (const { resource, span } of converted) {
    const key = JSON.stringify(Object.entries(resource).sort(([a], [b]) => (a < b ? -1 : 1)));
    if (!groups.has(key)) groups.set(key, { resource: { attributes: resource }, scope: SCOPE, spans: [] });
    groups.get(key).spans.push(span);
  }
  return [...groups.values()];
}

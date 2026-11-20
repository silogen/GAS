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
//   any other row        a workflow span named after its event, at its time,
//                        its input and output naming the row
//
// Splunk Agent Observability names the span types it takes (agent, LLM, tool,
// retriever, workflow) and what each must hold. `genai` spans are the first
// three, which is what it asks for; the other rows (results, turn ends,
// sessions, the authority layer) are sent only with the span set `all`.
//
// Every span of a turn is a child of the turn's root. The ledger's parents are
// causal (a tool call under the model request that asked for it, its result
// under the call), but Splunk Agent Observability gives a model call's span no
// children, as the GenAI conventions put chat and execute_tool side by side
// under invoke_agent. The ledger's parent, where it is not the root, is kept
// as a link of type `caused_by`, and a model call's output names the tool
// calls it asked for.
//
// The ledger never holds a prompt, a completion or a tool's output, and these
// spans do not either: the input and output attributes the receiver requires
// say what was withheld and how large it was. A row without a trace and span
// (the broker's rows that name only a lease) is not a span, and is counted.
// Every span carries the row as written in `gas.data`.

import { SPAN_KIND, STATUS_CODE } from "./otlp_proto.js";
import { layerOf } from "./trace_layers.js";

export const SCOPE = Object.freeze({ name: "gas.ledger", version: "1" });

/**
 * The spans to send: `genai` (the default) only agent, model-call and tool
 * spans, Splunk Agent Observability's documented types; `all` every traced
 * row, the others as workflow spans. Anything else is refused.
 */
export function parseSpanSet(value) {
  const v = String(value ?? "").trim();
  if (v === "") return "genai";
  if (v === "genai" || v === "all") return v;
  throw new Error(`unknown span set ${v} (genai or all)`);
}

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

/** The tool and call id of a row that runs a tool, or null. */
export function toolCallOf(e) {
  return TOOL_ROWS[e?.event]?.(e) ?? null;
}
export const TOOL_EVENTS = Object.freeze(Object.keys(TOOL_ROWS));

function chat(e, toolName) {
  const r = e.request ?? {};
  const res = e.result ?? {};
  const asked = (Array.isArray(res.tool_use_ids) ? res.tool_use_ids : []).filter((id) => typeof id === "string" && id);
  const output = {
    role: "assistant",
    content: withheld(plural(res.completion_chars, "char")),
    ...(asked.length ? {
      tool_calls: asked.map((id) => ({
        id, type: "function", function: { name: toolName(id) ?? "unknown", arguments: withheld("the arguments") },
      })),
    } : {}),
  };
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
      "gen_ai.output.messages": JSON.stringify([output]),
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

function workflow(e) {
  return {
    workflow: true,
    name: e.event,
    kind: SPAN_KIND.INTERNAL,
    attributes: {
      "gen_ai.input.messages": messages("user", `[GAS ledger row: ${e.event}]`),
      "gen_ai.output.messages": messages("assistant", "[the row as written is in gas.data]"),
    },
  };
}

/**
 * The span of one ledger row, or null when the row has no trace and span.
 *
 * @param {{ id: number, data: object }} row
 * @param {{ traceEnd?: (traceId: string) => number|null, turnRoot?: (traceId: string) => string|null,
 *           toolName?: (toolUseId: string) => string|null }} ctx
 *   `traceEnd`: the time of the last row of a trace in the ledger, which ends
 *   a turn's root span; `turnRoot`: the root span of a trace's turn, which
 *   every span of the turn is under (the parent as written when unknown);
 *   `toolName`: the tool a call id ran, named in a model call's output
 * @returns {{ genai: boolean, resource: object, span: object }|null}
 *   `genai`: an agent, model-call or tool span, not a workflow span
 */
export function spanOfRow({ id, data: e }, { traceEnd = () => null, turnRoot: rootOf = () => null, toolName = () => null } = {}) {
  if (!TRACE.test(e?.trace_id ?? "")) return null;
  const root = e.event === "llm.turn_classified";
  if (!SPAN.test((root ? e.parent_span_id : e.span_id) ?? "")) return null;
  const toolRow = TOOL_ROWS[e.event];
  const shape = root
    ? turnRoot(e, traceEnd(e.trace_id))
    : e.event === "llm.request" ? chat(e, toolName)
      : toolRow ? tool(e, toolRow(e))
        : workflow(e);
  const written = SPAN.test(e.parent_span_id ?? "") ? e.parent_span_id : null;
  const turn = root ? null : rootOf(e.trace_id);
  const parentSpanId = root ? null : SPAN.test(turn ?? "") ? turn : written;
  const causedBy = !root && written && written !== parentSpanId
    ? [{ traceId: e.trace_id, spanId: written, attributes: { "gas.link.type": "caused_by" } }]
    : [];
  const session = e.identity?.session ?? null;
  const time = Number(e.time);
  const start = Number.isFinite(shape.duration) && shape.duration > 0 ? time - shape.duration / 1000 : time;
  const end = Math.max(time, Number(shape.end) || time);
  return {
    genai: !shape.workflow,
    resource: { ...e.resource, ...(session ? { "splunk_ao.session.id": session } : {}) },
    span: {
      traceId: e.trace_id,
      spanId: shape.spanId ?? e.span_id,
      parentSpanId,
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
      links: [...causedBy, ...(Array.isArray(e.links) ? e.links : [])
        .filter((l) => TRACE.test(l?.trace_id ?? "") && SPAN.test(l?.span_id ?? ""))
        .map((l) => ({ traceId: l.trace_id, spanId: l.span_id, attributes: l.attributes ?? {} }))],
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

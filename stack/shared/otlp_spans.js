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
//   the row that closes  the turn's root span, `invoke_agent`, which no row
//   a turn               holds: every row of a turn is under `root_span_id`.
//                        Its `llm.turn_classified` gives its start, prompt and
//                        id; the first model call GAS refused or that
//                        succeeded asking for no tool, else the turn's
//                        `axis.turn_end`, closes it and sends it, with that
//                        call's answer or refusal, so a turn is sent once and
//                        whole as soon as it has its outcome
//                        (turnRootOfRow). `llm.turn_classified` itself is a
//                        workflow span
//   an authority row     a control span, `policy <event>`, gas.span.type
//                        `control`, with its decision and reason as gas.policy.*
//                        attributes and as a `gas.policy` span event. A row
//                        that names only a lease gets ids made from it: its
//                        lease's trace, and a span from its event_id
//   any other row        a workflow span named after its event, at its time,
//                        its input and output naming the row
//
// Splunk Agent Observability names the span types it takes (agent, LLM, tool,
// retriever, workflow) and what each must hold. `genai` spans are the first
// three and the control spans; the other rows (results, turn ends, sessions)
// are sent only with the span set `all`.
//
// Every span of a turn is a child of the turn's root. The ledger's parents are
// causal (a tool call under the model request that asked for it, its result
// under the call), but Splunk Agent Observability gives a model call's span no
// children, as the GenAI conventions put chat and execute_tool side by side
// under invoke_agent. The ledger's parent, where it is not the root, is kept
// as a link of type `caused_by`, and a model call's output names the tool
// calls it asked for.
//
// By default the ledger holds no prompt, completion or tool output, and the
// input and output attributes the receiver requires say what was withheld and
// how large it was. A desk that set GAS_LEDGER_CONTENT=on writes the text, as
// redacted and cut, under `content` (gateway/ledger_content.js), and these
// spans carry it: a model call's input and answer, a turn's prompt and
// answer, a tool's stdout and stderr. Any other row
// without a trace and span is not a span, and is counted.
// Every span carries the row as written in `gas.data`.

import { createHash } from "node:crypto";

import { SPAN_KIND, STATUS_CODE } from "./otlp_proto.js";
import { layerOf } from "./trace_layers.js";

export const SCOPE = Object.freeze({ name: "gas.ledger", version: "1" });

/**
 * The spans to send: `genai` (the default) agent, model-call and tool spans,
 * Splunk Agent Observability's documented types, and the authority layer's
 * control spans; `all` every traced row, the others as workflow spans.
 * Anything else is refused.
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
const said = (c) => (typeof c?.text === "string" ? `${c.text}${c.truncated ? `\n[cut by GAS at ${c.text.length} of ${c.chars} chars]` : ""}` : null);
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

/** Whether the model itself refused (its provider's safety classifier):
 *  stop_reason `refusal`. The harness then tries again, often in the same turn. */
export function modelRefused(e) {
  if (e?.event !== "llm.request") return false;
  const finish = e.attributes?.["gen_ai.response.finish_reasons"];
  return e.result?.stop_reason === "refusal" || (Array.isArray(finish) && finish.includes("refusal"));
}

const MODEL_REFUSED = "[refused by the model: its provider's safety classifier stopped the answer]";

/** A model call's answer as the turn's root shows it, or null when it has none. */
export function answerOf(e) {
  if (!modelRefused(e)) return e?.content?.output ?? null;
  const partial = said(e.content?.output);
  return { text: partial ? `${MODEL_REFUSED}\n${partial}` : MODEL_REFUSED };
}

function chat(e, toolName) {
  const r = e.request ?? {};
  const res = e.result ?? {};
  const asked = (Array.isArray(res.tool_use_ids) ? res.tool_use_ids : []).filter((id) => typeof id === "string" && id);
  const output = {
    role: "assistant",
    content: modelRefused(e) ? answerOf(e).text : said(e.content?.output) ?? withheld(plural(res.completion_chars, "char")),
    ...(asked.length ? {
      tool_calls: asked.map((id) => ({
        id, type: "function", function: { name: toolName(id) ?? "unknown", arguments: withheld("the arguments") },
      })),
    } : {}),
  };
  const requested = e.attributes?.["gen_ai.request.model"] ?? null;
  const sent = r.model ?? requested;
  const model = e.attributes?.["gen_ai.response.model"] ?? sent;
  const failed = e.request?.refusal?.reason ? error(e.request.refusal.reason)
    : res.status >= 400 ? error(res.status, `HTTP ${res.status}`)
      : e.decision && e.decision !== "allow" ? error(e.decision)
        : modelRefused(e) ? error("model_refusal", "the model's safety classifier refused") : null;
  return {
    name: model ? `chat ${model}` : "chat",
    kind: SPAN_KIND.CLIENT,
    duration: res.duration_ms,
    attributes: {
      ...e.attributes,
      "gen_ai.operation.name": "chat",
      "gen_ai.provider.name": e.attributes?.["gen_ai.provider.name"] ?? "unknown",
      "gen_ai.input.messages": messages("user", said(e.content?.input)
        ?? withheld(`${plural(r.messages, "message")}, ${plural(r.prompt_chars, "char")}`)),
      "gen_ai.output.messages": JSON.stringify([output]),
      "gen_ai.request.model": sent,
      "gas.harness.requested_model": requested,
      "gas.model.replaced": Boolean(requested && sent && requested !== sent),
      ...failed?.attributes,
    },
    status: failed?.status,
  };
}

const VERDICT_WORD = { admit: "admitted", refuse: "refused", require_approval: "held for approval" };
const verdictWord = (v) => VERDICT_WORD[v] ?? v ?? "?";

/** One policy engine's verdict as `<prefix>.*` attributes, and how it reads in a line. */
function engineOf(prefix, g) {
  if (!g) return { attributes: {}, line: null };
  const rules = Array.isArray(g.rule_ids) ? g.rule_ids.map(String) : [];
  const said = g.reachable === false ? `gave no verdict${g.reason ? ` (${g.reason})` : ""}`
    : `${verdictWord(g.verdict)}${g.severity && g.severity !== "NONE" ? `, severity ${g.severity}` : ""}${rules.length ? `, rules ${rules.join(", ")}` : ""}` +
      `${g.reason ? ` (${g.reason})` : ""}`;
  return {
    attributes: {
      [`${prefix}.verdict`]: g.verdict ?? null,
      [`${prefix}.reason`]: g.reason ?? null,
      [`${prefix}.severity`]: g.severity ?? null,
      [`${prefix}.rule_ids`]: rules,
      [`${prefix}.reachable`]: g.reachable ?? null,
      [`${prefix}.policy_digest`]: g.policy_digest ?? null,
      [`${prefix}.version`]: g.version ?? null,
      [`${prefix}.evaluation_id`]: g.evaluation_id ?? null,
    },
    line: `${prefix === "defenseclaw" ? "DefenseClaw" : prefix === "amd_rules" ? "AMD rules" : prefix}${g.version ? ` ${g.version}` : ""} ${said}`,
  };
}

/** Who decided a tool call and under which policy: GAS's admission, the lease
 *  and catalog row it ran under, the AXIS policy in force, and each policy
 *  engine's verdict, as attributes and a line. */
function decisionOf(e) {
  const a = e.admission;
  if (!a || typeof a !== "object") return { attributes: {}, line: null };
  const g = a.engine && typeof a.engine === "object" ? a.engine : null;
  const each = Array.isArray(g?.engines) ? g.engines : g ? [g] : [];
  const dc = engineOf("defenseclaw", each.find((x) => x?.name === "defenseclaw"));
  const amd = engineOf("amd_rules", each.find((x) => x?.name === "amd-rules"));
  const auth = a.authority && typeof a.authority === "object" ? a.authority : null;
  const axisPolicy = e.policy_digest ?? a.evidence?.find?.((x) => x?.kind === "policy")?.digest ?? null;
  const under = auth?.label ? `catalog row ${auth.label}${auth.row != null ? ` (version ${auth.row})` : ""}`
    : e.route?.by === "turn" ? "the turn's lease" : e.route?.by ? `route ${e.route.by}` : null;
  const gas = e.decision === "block"
    ? `GAS blocked it (${e.block_reason ?? a.reason ?? "?"})`
    : `GAS ${verdictWord(a.decision)} it${a.reason ? ` (${a.reason})` : ""}`;
  const line = [
    `${gas}${e.envelope ? ` under ${e.envelope}` : ""}${under ? `, ${under}` : ""}`,
    dc.line, amd.line,
    !axisPolicy ? null
      : e.outcome === "not_run" ? `not run, so AXIS policy ${short(axisPolicy)} was not reached`
        : `AXIS ${e.axis_enforced === false ? "did not enforce" : "enforced"} policy ${short(axisPolicy)}${e.sandbox?.backend ? ` in ${e.sandbox.backend}` : ""}` +
          `${Array.isArray(e.axis_degraded) && e.axis_degraded.length ? ` (degraded: ${e.axis_degraded.join(", ")})` : ""}`,
  ].filter(Boolean).join("; ");
  return {
    attributes: {
      "gas.admission.decision": a.decision ?? null,
      "gas.admission.reason": a.reason ?? null,
      "gas.admission.policy_digest": a.policy_digest ?? null,
      "gas.lease.envelope": e.envelope ?? null,
      "gas.authority.label": auth?.label ?? null,
      "gas.authority.row": auth?.row ?? null,
      "gas.authority.route": e.route?.by ?? null,
      "gas.axis.policy_digest": axisPolicy,
      "gas.axis.enforced": e.axis_enforced ?? null,
      "gas.axis.degraded": Array.isArray(e.axis_degraded) ? e.axis_degraded.map(String) : [],
      "gas.axis.degraded_lines": Array.isArray(e.axis_degraded_lines) ? e.axis_degraded_lines.map(String) : [],
      "gas.sandbox.backend": e.sandbox?.backend ?? null,
      "gas.engine.name": g?.name ?? null,
      "gas.engine.verdict": g?.verdict ?? null,
      ...dc.attributes,
      ...amd.attributes,
      "gas.decision.summary": line,
    },
    line,
  };
}

function tool(e, [toolName, callId]) {
  const run = e.event === "axis.toolcall";
  const failed = e.decision === "block"
    ? error(e.block_reason ?? "blocked")
    : run && e.outcome && e.outcome !== "ok" ? error(e.outcome) : null;
  const decided = decisionOf(e);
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
      "gen_ai.tool.call.result": run && e.content
        ? [said(e.content.stdout), e.content.stderr ? `[stderr]\n${said(e.content.stderr)}` : null, `[exit ${e.result?.exit ?? "?"}]`]
          .filter(Boolean).join("\n")
        : run
          ? JSON.stringify({ withheld_by: "GAS", outcome: e.outcome ?? null, exit: e.result?.exit ?? null })
          : withheld("the result"),
      ...decided.attributes,
      ...failed?.attributes,
    },
    status: failed?.status,
    events: decided.line ? [{ name: "gas.decision", attributes: { "gas.decision.summary": decided.line } }] : [],
  };
}

function turnRoot(e, { end, answer, closedBy, refused }) {
  const failed = refused ? error(refused) : null;
  const consult = e.consult && typeof e.consult === "object" ? e.consult : null;
  const prompt = engineOf("defenseclaw.prompt", consult);
  return {
    spanId: e.parent_span_id,
    name: "invoke_agent",
    kind: SPAN_KIND.INTERNAL,
    end,
    attributes: {
      "gen_ai.operation.name": "invoke_agent",
      "gen_ai.provider.name": "gas",
      "gen_ai.input.messages": messages("user", said(e.content?.prompt) ?? withheld(`the prompt of turn ${e.turn ?? "?"}`)),
      "gen_ai.output.messages": messages("assistant", said(answer) ?? withheld(`the answer of turn ${e.turn ?? "?"}`)),
      "gas.turn.envelope": e.envelope ?? null,
      "gas.turn.category": e.category ?? null,
      "gas.turn.approval": e.approval ?? null,
      "gas.turn.closed_by_row": closedBy,
      "gas.turn.selector": e.source ?? null,
      "defenseclaw.prompt.checked": consult !== null,
      ...prompt.attributes,
      "defenseclaw.prompt.class": consult?.class ?? null,
      ...failed?.attributes,
    },
    status: failed?.status,
  };
}

const text = (v) => (v == null || v === "" ? null : typeof v === "string" ? v : JSON.stringify(v));

/** What an authority row decided and why, from the fields its kinds use. */
export function policyOf(e) {
  const result = e.result && typeof e.result === "object" ? e.result : { outcome: e.result };
  return {
    "gas.policy.event": e.event,
    "gas.policy.decision": text(e.decision ?? e.outcome ?? e.verdict ?? e.state ?? e.status ?? result.outcome ?? result.decision),
    "gas.policy.reason": text(e.reason ?? e.block_reason ?? e.refusal?.reason ?? result.reason),
    "gas.policy.lease_id": e.lease_id ?? null,
    "gas.policy.approver": text(e.approver?.id ?? e.approver),
  };
}

const short = (d) => (typeof d === "string" && d ? d.replace(/^sha256:/, "").slice(0, 12) : "?");
const onLease = (e) => (e.lease_id ? ` on lease ${e.lease_id}${e.lease_epoch != null ? ` (epoch ${e.lease_epoch})` : ""}` : "");

// What an authority row says, in a line, for the kinds whose fields name no
// decision; the wording is trace_dag.js's authorityLabel.
const SUMMARIES = {
  "axis.receipt.redeemed": (e) => ["redeemed", `run receipt ${e.command_id ?? "?"} redeemed${onLease(e)}, policy ${short(e.policy_digest)}`],
  "axis.harness.redeemed": (e) => ["redeemed", `harness ${short(e.harness_sha256)} started${onLease(e)}`],
  "axis.service.redeemed": (e) => ["redeemed", `service ${short(e.service_sha256)} started${onLease(e)}, policy ${short(e.policy_digest)}`],
  "axis.ticket.checked": (e) => [e.ok ? "good" : "refused",
    `${[e.kind, e.purpose].filter(Boolean).join(" ") || "?"} ticket ${e.ok ? "good" : `refused (${e.reason ?? "?"})`}${e.command_id ? ` for ${e.command_id}` : ""}`],
  "axis.terminal.attach": (e) => ["attached", `terminal of uid ${e.uid ?? "?"} attached to ${e.sandbox_id ?? "?"}${onLease(e)}`],
  "axis.terminal.detach": (e) => ["detached", `terminal detached (${e.reason ?? "?"}): ${e.bytes_in ?? "?"} bytes in, ${e.bytes_out ?? "?"} out`],
  "axis.policy_probe.admitted": (e) => {
    const leases = Array.isArray(e.leases) ? e.leases : [];
    return ["admitted", `policy probe admitted ${plural(leases.length, "lease")}: ${leases.map((l) => l?.envelope ?? "?").join(", ") || "none"}`];
  },
  "axis.catalog.admit": (e) => {
    const roles = Array.isArray(e.authorities) ? e.authorities : [];
    const heldRows = Array.isArray(e.held) ? e.held : [];
    const held = heldRows.length;
    const heldWhat = heldRows.map((h) => [h?.label, h?.envelope].filter(Boolean).join(" ")).filter(Boolean).join(", ");
    const what = roles.map((a) => `${a?.label ?? a?.role_id ?? "?"} ${a?.action ?? "?"}`).join(", ");
    return ["admitted", `catalog admitted ${plural(roles.length, "role")}${what ? ` (${what})` : ""}, ` +
      `${roles.filter((a) => a?.lease_id).length} minted${held ? `, ${held} held for approval${heldWhat ? ` (${heldWhat})` : ""}` : ""}` +
      `${e.jev_source ? `; selector ${e.jev_source}` : ""}`];
  },
  "axis.approval.pending": (e) => {
    const a = e.approval ?? {};
    const what = [a.label, a.envelope].filter(Boolean).join(" ");
    return ["pending", `${a.kind ?? "approval"}${what ? ` ${what}` : ""} held for an approver${a.approval_id ? ` (approval ${short(a.approval_id)})` : ""}`];
  },
  "axis.approval.decided": (e) => {
    const a = e.approval ?? {};
    const outcome = a.outcome ?? a.decision ?? e.outcome ?? "?";
    const by = a.approver ?? e.approver;
    const ms = a.latency_ms ?? e.latency_ms;
    return [outcome, `${a.kind ?? "approval"}${a.approval_id ? ` ${short(a.approval_id)}` : ""} ${outcome}${by ? ` by ${by}` : ""}` +
      `${Number.isFinite(ms) ? ` after ${Math.round(ms / 1000)}s` : ""}`];
  },
  "axis.lineage.authority_mismatch": (e) => ["not_honoured",
    `${e.reason === "omitted" ? "the call named no authority" : `authority claim ${e.claimed_role_id ?? "?"} not honoured (${e.reason ?? "?"})`}; ` +
      `ran as ${e.derived_role_id ?? "the turn's lease"}`],
  "axis.turn_end": (e) => {
    const te = e.turn_end ?? {};
    const revoked = Array.isArray(te.revoked) ? te.revoked.length : 0;
    return ["ended", `turn ${te.turn ?? "?"} ended (${te.reason ?? "?"}): ${plural(revoked, "lease")} revoked`];
  },
};

function control(e) {
  const policy = policyOf(e);
  const [decision, summary] = SUMMARIES[e.event]?.(e) ?? [null, null];
  if (!policy["gas.policy.decision"] && decision) policy["gas.policy.decision"] = decision;
  if (summary) policy["gas.policy.summary"] = summary;
  const verdict = summary ?? [policy["gas.policy.decision"], policy["gas.policy.reason"]].filter(Boolean).join(": ");
  return {
    name: `policy ${e.event}`,
    kind: SPAN_KIND.INTERNAL,
    attributes: {
      "gas.span.type": "control",
      ...policy,
      "gen_ai.input.messages": messages("user", `[GAS policy: ${e.event}]`),
      "gen_ai.output.messages": messages("assistant", verdict || "[the row as written is in gas.data]"),
    },
    events: [{ name: "gas.policy", attributes: policy }],
  };
}

const digest = (s) => createHash("sha256").update(s, "utf8").digest("hex");

/** Ids for an authority row the ledger wrote without them: the trace of its
 *  work (else lease, else session), and a span from its event_id, else its
 *  prev_hash (the broker's rows have no event_id). The same row always gets
 *  the same ids, so a resent span is the same span. */
function controlIds(e) {
  const scope = e.campaign_id ?? e.lease_id ?? e.identity?.session ?? null;
  const row = e.event_id ?? e.prev_hash ?? null;
  if (!scope || !row) return null;
  return { traceId: digest(`gas.control.trace:${scope}`).slice(0, 32), spanId: digest(`gas.control.span:${row}`).slice(0, 16) };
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

/** Why GAS refused a model call, or null when it let the call through. */
function refusalOf(e) {
  if (e?.request?.refusal?.reason) return String(e.request.refusal.reason);
  return e?.decision && e.decision !== "allow" && e.decision !== "unknown" ? String(e.decision) : null;
}

/** Whether a row can close its turn: a model call GAS refused, one that
 *  succeeded and asked for no tool (not one the model refused, which the
 *  harness retries), or the turn's end. The shipper's
 *  `closesTurn` asks the ledger which such row of a trace came first. */
export function closesTurnKind(e) {
  if (e?.event === "axis.turn_end") return true;
  if (e?.event !== "llm.request") return false;
  if (refusalOf(e)) return true;
  if (modelRefused(e)) return false;
  const status = Number(e.result?.status);
  const asked = Array.isArray(e.result?.tool_use_ids) ? e.result.tool_use_ids.length : 0;
  return (e.decision ?? "allow") === "allow" && status >= 200 && status < 300 && asked === 0;
}

/**
 * The span of one ledger row, or null when the row has no trace and span.
 *
 * @param {{ id: number, data: object }} row
 * @param {{ turnRoot?: (traceId: string) => string|null, toolName?: (toolUseId: string) => string|null }} ctx
 *   `turnRoot`: the root span of a trace's turn, which every span of the turn
 *   is under (the parent as written when unknown); `toolName`: the tool a call
 *   id ran, named in a model call's output
 * @returns {{ genai: boolean, resource: object, span: object }|null}
 *   `genai`: an agent, model-call, tool or control span, not a workflow span
 */
export function spanOfRow(row, ctx = {}) {
  return toSpan(row, ctx, null);
}

/**
 * The turn's root span, `invoke_agent`, when this row is the one that closes
 * its turn; else null. A turn with no `llm.turn_classified` has no root.
 *
 * @param {{ id: number, data: object }} row
 * @param {{ turnOpener?: (traceId: string) => { id: number, data: object }|null,
 *           closesTurn?: (traceId: string, id: number) => boolean,
 *           turnAnswer?: (traceId: string) => object|null }} ctx
 *   `turnOpener`: the trace's `llm.turn_classified` row; `closesTurn`: whether
 *   the row with this id is the first of its trace that closesTurnKind; and
 *   `turnAnswer`: the `content.output` of the last model call of a trace that
 *   has one, for a turn its `axis.turn_end` closes
 */
export function turnRootOfRow({ id, data: e }, { turnOpener = () => null, closesTurn = () => false, turnAnswer = () => null } = {}) {
  if (!closesTurnKind(e) || !TRACE.test(e.trace_id ?? "") || !closesTurn(e.trace_id, id)) return null;
  const open = turnOpener(e.trace_id);
  if (!open || !SPAN.test(open.data?.parent_span_id ?? "")) return null;
  const refused = e.event === "llm.request" ? refusalOf(e) : null;
  const answer = refused ? { text: `[refused by GAS: ${refused}]` }
    : e.event === "llm.request" && answerOf(e) ? answerOf(e) : turnAnswer(e.trace_id);
  return toSpan(open, {}, { end: Number(e.time), answer, closedBy: id, refused });
}

function toSpan({ id, data: e }, { turnRoot: rootOf = () => null, toolName = () => null }, closing) {
  const root = closing !== null;
  const authority = layerOf(e?.event) === "authority";
  const made = authority ? controlIds(e) : null;
  const ownTrace = TRACE.test(e?.trace_id ?? "");
  const traceId = ownTrace ? e.trace_id : made?.traceId;
  const spanId = root ? e.parent_span_id : SPAN.test(e?.span_id ?? "") ? e.span_id : made?.spanId;
  if (!TRACE.test(traceId ?? "") || !SPAN.test(spanId ?? "")) return null;
  const toolRow = TOOL_ROWS[e.event];
  const shape = root
    ? turnRoot(e, closing)
    : e.event === "llm.request" ? chat(e, toolName)
      : toolRow ? tool(e, toolRow(e))
        : authority ? control(e)
          : workflow(e);
  const written = ownTrace && SPAN.test(e.parent_span_id ?? "") ? e.parent_span_id : null;
  const turn = root || !ownTrace ? null : rootOf(traceId);
  const parentSpanId = root ? null : SPAN.test(turn ?? "") && turn !== spanId ? turn : written;
  const causedBy = !root && written && written !== parentSpanId
    ? [{ traceId, spanId: written, attributes: { "gas.link.type": "caused_by" } }]
    : [];
  const session = e.identity?.session ?? null;
  const time = Number(e.time);
  const start = Number.isFinite(shape.duration) && shape.duration > 0 ? time - shape.duration / 1000 : time;
  const end = Math.max(time, Number(shape.end) || time);
  return {
    genai: !shape.workflow,
    resource: { ...e.resource, ...(session ? { "splunk_ao.session.id": session } : {}) },
    span: {
      traceId,
      spanId,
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
      events: (shape.events ?? []).map((ev) => ({ ...ev, timeNs: nanos(time) })),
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

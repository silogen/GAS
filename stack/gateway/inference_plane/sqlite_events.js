// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// SQLite event sink + builder functions for the INFERENCE plane.
//
// Writes all audit events synchronously to a local SQLite database using
// better-sqlite3.
//
// Privacy: we record METADATA ONLY — model, timing, token counts, and
// prompt/completion CHAR COUNTS. The raw prompt and completion text are never
// stored. This plane has no guardrail integration. Rows go directly to SQLite.
//
//   llm.session_start { event, time, identity, policy{id,source}, platform?,
//                       governance?{ungoverned_tools, harness_qualification{mode,digest,reason}} }
//   llm.request       { event, time, identity, policy, campaign_id/lease_id when
//                       bound, harness{client, client_version, release?}, request{...},
//                       decision, result{...}, routing{...}, gpu }
//   llm.ingress       { event, time, identity, turn, ingress{tool, source_class,
//                       digest, consult, withheld, taint[]} } — one per tool result
//   llm.ingress_classified { event, time, identity, turn, ingress{tool,
//                       source_class, digest, classifier{verdict, ...}, taint[]} }
//                       — one per result the background classifier read
//   llm.session_end   { event, time, identity }
//
// Schema:
//   events (id INTEGER PRIMARY KEY AUTOINCREMENT,
//            time REAL,
//            event TEXT,
//            session TEXT,
//            data TEXT)

import { SqliteSink } from "../../shared/sqlite_sink.js";
import { readPlatformSnapshot } from "../../shared/platform_snapshot.js";
import { otelEnvelope, genAiAttributes } from "./otel.js";
import { newSpanId, newTraceId } from "./trace.js";

function clipHarness(v) {
  return typeof v === "string" && v !== "" ? v.slice(0, 256) : null;
}

// A response asks for a handful of calls; the cap keeps a client from bloating
// the record through them.
const MAX_TOOL_USE_IDS = 64;

function toolUseIdList(ids) {
  if (!Array.isArray(ids)) return [];
  return ids.map(clipHarness).filter(Boolean).slice(0, MAX_TOOL_USE_IDS);
}

/** Harness join on llm.request. Same client/version, agent and conversation
 *  as axis.toolcall.harness; tool_use_id is a tool-call join only. */
function llmHarnessBlock(harness) {
  const client = harness?.client;
  return {
    client: clipHarness(typeof client === "string" ? client : client?.name),
    client_version:
      clipHarness(typeof client === "object" && client ? client.version : null) ||
      clipHarness(harness?.client_version),
    agent_id: clipHarness(harness?.agentId),
    conversation_id: clipHarness(harness?.conversationId),
  };
}

/** The harness release a call's User-Agent names (shared/harness_release.js). */
function releaseBlock(release) {
  if (!release) return null;
  return {
    status: clipHarness(release.status),
    harness: clipHarness(release.harness),
    version: clipHarness(release.version),
  };
}

function sessionTelemetry(t) {
  if (!t) return undefined;
  return {
    llm_requests: Number(t.llm_requests) || 0,
    llm_with_tokens: Number(t.llm_with_tokens) || 0,
    last_event_time: t.last_event_time ?? null,
  };
}

// Re-export the shared sink under the inference-plane name. The shared sink is
// fail-soft (a bad AUDIT_DB path degrades to a no-op instead of crashing the
// proxy) and opens in WAL mode so it coexists with the tool plane's writer.
export { SqliteSink as SqliteLlmEventSink };

function nowEpoch() {
  return Date.now() / 1000;
}

function policyBlock(identity) {
  return { id: identity.policyId, source: identity.policySource };
}

/** The vLLM Semantic Router decision, shaped for the audit record. `upstream`
 *  is the base URL the proxy actually forwarded to. */
/** True for an upstream on this machine (a loopback host). */
function onThisMachine(url) {
  try {
    return ["127.0.0.1", "localhost", "[::1]", "::1"].includes(new URL(String(url)).hostname);
  } catch {
    return false;
  }
}

function routingBlock(r) {
  if (!r) return null;
  return {
    enabled: Boolean(r.enabled),
    reachable: Boolean(r.reachable),
    decision: r.decision ?? null,
    complexity: r.complexity ?? null,
    selected_model: r.selectedModel ?? null,
    tier: r.tier ?? null,
    upstream: r.upstream ?? null,
    classify_ms: r.classifyMs ?? null,
    fallback_reason: r.fallbackReason ?? null,
  };
}

const ERROR_TYPE = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;

/** The llm selector's cross-check, shaped for the audit record: its labels,
 *  whether they agreed, and LAYA's error by its code or name. Anything else in
 *  `error`, a message among them, is recorded as "Error". */
function crossCheckBlock(cc) {
  if (!cc || typeof cc !== "object") return null;
  const label = (v) => (typeof v === "string" && v !== "" ? v.slice(0, 256) : null);
  const error = typeof cc.error === "string" && ERROR_TYPE.test(cc.error) ? cc.error : "Error";
  return {
    label: label(cc.label),
    laya_top: label(cc.laya_top),
    agreed: cc.agreed === true,
    granted: label(cc.granted),
    ...(cc.error ? { error } : {}),
  };
}

// Session lifecycle events carry a SESSION-SCOPED trace (not a per-turn trace):
// per-turn traces cover the request/toolcall events, but session_start/end
// bracket the whole session, so they share one session trace_id, each get their
// own span_id, and have no parent (root). Per TELEMETRY_CONTRACT §8, every event
// must carry non-null trace_id/span_id. The caller passes a shared session trace
// so start/end correlate; if omitted we mint one so the fields are never null.
export function buildLlmSessionStart(identity, trace, platform, governance = null) {
  const sessionTrace = trace ?? { trace_id: newTraceId() };
  const snap = platform === undefined ? readPlatformSnapshot() : platform;
  return {
    event: "llm.session_start",
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: sessionTrace, spanId: newSpanId(), parentSpanId: null }),
    identity: identity.identityBlock(),
    policy: policyBlock(identity),
    ...(snap ? { platform: snap } : {}),
    ...(governance ? { governance } : {}),
  };
}

// `started`: the session's llm.session_start, which this row links to (`ends`).
export function buildLlmSessionEnd(identity, trace, telemetry = null, lineage = null, started = null) {
  const sessionTrace = trace ?? { trace_id: newTraceId() };
  const stats = sessionTelemetry(telemetry);
  const links = started?.span_id
    ? [{ trace_id: started.trace_id, span_id: started.span_id, attributes: { "gas.link.type": "ends" } }]
    : null;
  return {
    event: "llm.session_end",
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: sessionTrace, spanId: newSpanId(), parentSpanId: null, links }),
    ...lineageJoin(identity, lineage),
    identity: identity.identityBlock(),
    ...(stats ? { telemetry: stats } : {}),
  };
}

/** Per-turn envelope PROPOSAL (the ledger seam to the tool plane). The proxy
 *  classifies the prompt. On the unified daemon the broker mints the turn child
 *  in that classify callback, before inference. The two-process connector still
 *  reads this row on the first tool call. Privacy: carries no prompt text unless
 *  the desk set GAS_LEDGER_CONTENT=on (`content.prompt`, ledger_content.js) —
 *  only the envelope/category/approval, the cross-check's labels and error code,
 *  and a digest of the JEV scores. */
export function buildTurnClassified(identity, trace, classification = {}, content = null) {
  return {
    event: "llm.turn_classified",
    time: nowEpoch(),
    ...otelEnvelope({
      identity,
      trace,
      spanId: newSpanId(),
      parentSpanId: trace?.root_span_id ?? null,
    }),
    identity: identity.identityBlock(),
    turn: trace?.turn ?? 0,
    envelope: classification.envelope ?? "ReadOnly",
    category: classification.category ?? null,
    approval: classification.approval ?? "allow",
    egress: Array.isArray(classification.egress) ? classification.egress : [],
    scores_digest: classification.scores_digest ?? null,
    source: classification.source ?? null,
    cross_check: crossCheckBlock(classification.cross_check),
    task_digest: classification.task_digest ?? null,
    task_source: classification.task_source ?? null,
    consult: classification.consult ?? null,
    classify_ms: classification.classify_ms ?? null,
    hidden_chars: classification.hidden_chars ?? 0,
    ...(classification.continuation ? { continuation: true } : {}),
    ...(content ? { content } : {}),
  };
}

/** One tool result the proxy screened before the model saw it
 *  (inference_plane/ingress_screen.js). Names the result by digest and the tool
 *  that returned it; never carries its text. `request_seq` is the request it
 *  first arrived in: the llm.request with that request.seq is the call it fed.
 *  `parentSpanId`: the call that returned it, when known; else the turn's root. */
export function buildLlmIngress(identity, trace, ingress, lineage = null, requestSeq = null, { parentSpanId = null } = {}) {
  return {
    event: "llm.ingress",
    time: nowEpoch(),
    ...otelEnvelope({
      identity,
      trace,
      spanId: newSpanId(),
      parentSpanId: parentSpanId ?? trace?.root_span_id ?? null,
    }),
    ...lineageJoin(identity, lineage),
    identity: identity.identityBlock(),
    turn: trace?.turn ?? 0,
    request_seq: requestSeq,
    ingress,
  };
}

/** One of Claude Code's own file calls held at the response
 *  (GAS_NATIVE_FILE_TOOLS=staged, inference_plane/native_hold.js), or a GAS
 *  call split from a native write: its verdict, against the call's id, with
 *  the file relative to the work's root (every lease shows at the same path
 *  in the session VM, so only the lease and that path say whose it is). A
 *  native Bash GAS ran adds whether it ran, its command's digest and the
 *  run's command_id, never the command.
 *  `request_seq` is the request whose response carried the call. */
export function buildLlmNativeCall(identity, trace, call, lineage = null, requestSeq = null) {
  return {
    event: "llm.native_call",
    time: nowEpoch(),
    ...otelEnvelope({
      identity,
      trace,
      spanId: newSpanId(),
      parentSpanId: trace?.root_span_id ?? null,
    }),
    ...lineageJoin(identity, lineage),
    identity: identity.identityBlock(),
    turn: trace?.turn ?? 0,
    request_seq: requestSeq,
    native_call: {
      tool_use_id: call.id ?? null,
      tool: call.name ?? null,
      path: call.path ?? null,
      verdict: call.allow ? "allow" : "deny",
      reason: call.allow ? null : (call.reason ?? null),
      split: Boolean(call.split),
      expired: Boolean(call.expired),
      ...(typeof call.ran === "boolean" ? { ran: call.ran } : {}),
      ...(call.command_sha256 ? { command_sha256: call.command_sha256 } : {}),
      ...(call.command_id ? { command_id: call.command_id } : {}),
    },
  };
}

/** A commit at a sync point (GAS_NATIVE_FILE_TOOLS=staged,
 *  tool_plane/native_session.js): what the harness wrote in its view since
 *  the last commit, applied to the turn's lease by the tool user, each file
 *  by its path relative to the work's root with its hashes before and after
 *  and the calls that made it; the conflicts, the baseline taken, and the
 *  divergence that stopped the session. `request_seq` is the request it ran
 *  before. */
export function buildLlmNativeCommit(identity, trace, commit, lineage = null, requestSeq = null) {
  return {
    event: "llm.native_commit",
    time: nowEpoch(),
    ...otelEnvelope({
      identity,
      trace,
      spanId: newSpanId(),
      parentSpanId: trace?.root_span_id ?? null,
    }),
    ...lineageJoin(identity, lineage),
    identity: identity.identityBlock(),
    turn: trace?.turn ?? 0,
    request_seq: requestSeq,
    native_commit: commit,
  };
}

/** Claude Code compacted the conversation (inference_plane/server.js):
 *  `requested` when a request asks the model for a summary, `continued` when
 *  the next one carries only the summary. Neither opened a turn. Counts and the
 *  summary's digest (its llm.ingress row when it was screened); never text. */
export function buildLlmCompaction(identity, trace, compaction, lineage = null, requestSeq = null) {
  return {
    event: "llm.compaction",
    time: nowEpoch(),
    ...otelEnvelope({
      identity,
      trace,
      spanId: newSpanId(),
      parentSpanId: trace?.root_span_id ?? null,
    }),
    ...lineageJoin(identity, lineage),
    identity: identity.identityBlock(),
    turn: trace?.turn ?? 0,
    request_seq: requestSeq,
    compaction,
  };
}

/** The background classifier's verdict on one result the rules let through
 *  (inference_plane/ingress_screen.js). Joins llm.ingress by digest; never
 *  carries the text. */
export function buildLlmIngressClassified(identity, trace, record, lineage = null, requestSeq = null, { parentSpanId = null } = {}) {
  return {
    event: "llm.ingress_classified",
    time: nowEpoch(),
    ...otelEnvelope({
      identity,
      trace,
      spanId: newSpanId(),
      parentSpanId: parentSpanId ?? trace?.root_span_id ?? null,
    }),
    ...lineageJoin(identity, lineage),
    identity: identity.identityBlock(),
    turn: trace?.turn ?? 0,
    request_seq: requestSeq,
    ingress: record,
  };
}

/** Derived attribution fields once a lease is bound. Same rule as event indexes. */
function lineageJoin(identity, lineage) {
  const src = lineage || (identity?.lineageBound ? identity.lineage : null);
  if (!src?.lease_id) return {};
  return {
    campaign_id: src.campaign_id ?? null,
    lease_id: src.lease_id,
  };
}

/** One event per LLM call through the proxy.
 *  `decision` is the proxy's final disposition:
 *    allow   — forwarded and completed (upstream status < 400)
 *    unknown — upstream error / no status observed
 *    refused — not forwarded: request.refusal says why. ungoverned_tool: the
 *              session called a tool it was not offered (GAS_UNGOVERNED_TOOLS=refuse);
 *              harness_release: the harness release may not run here
 *              (GAS_HARNESS_QUALIFICATION=enforce) */
export function buildLlmRequest({
  identity,
  seq,
  model,
  requestedModel,
  endpoint,
  stream,
  messages,
  promptChars,
  decision,
  result,
  routing,
  trace,
  gpu,
  lineage,
  harness = null,
  toolsRemoved = [],
  serverSideRemoved = [],
  fieldsRemoved = [],
  betasRemoved = [],
  headersDropped = [],
  ungovernedToolUses = [],
  namespacesExpanded = [],
  retryOfTurn = null,
  providerRefusal = null,
  release = null,
  refusal = null,
  links = null,
  content = null,
}) {
  const spanId = newSpanId();
  const placed = releaseBlock(release);
  const tier = routing?.tier ?? "local";
  const provider = tier === "frontier" ? "frontier" : tier === "responses" ? "responses" : "lemonade";
  const executionLocation = tier === "frontier" || (tier === "responses" && !onThisMachine(routing?.upstream)) ? "cloud" : "deskside";
  const promptTokens = result?.promptTokens ?? null;
  const cacheReadTokens = result?.cacheReadTokens ?? null;
  const cacheCreationTokens = result?.cacheCreationTokens ?? null;
  const completionTokens = result?.completionTokens ?? null;
  const tokensMeasured = promptTokens != null || completionTokens != null;
  const totalTokens = tokensMeasured
    ? (Number(promptTokens) || 0) + (Number(completionTokens) || 0)
    : null;
  return {
    event: "llm.request",
    time: nowEpoch(),
    ...otelEnvelope({
      identity,
      trace,
      spanId,
      parentSpanId: trace?.root_span_id ?? null,
      links,
    }),
    ...lineageJoin(identity, lineage),
    attributes: {
      ...genAiAttributes({
        requestedModel: requestedModel ?? model,
        servedModel: model,
        provider,
        executionLocation,
        inputTokens: promptTokens,
        cacheReadTokens,
        cacheCreationTokens,
        outputTokens: completionTokens,
        stopReason: result?.stopReason ?? null,
      }),
      "axis.turn": trace?.turn ?? null,
    },
    identity: identity.identityBlock(),
    policy: policyBlock(identity),
    harness: { ...llmHarnessBlock(harness), ...(placed ? { release: placed } : {}) },
    request: {
      seq,
      model,
      endpoint,
      stream: Boolean(stream),
      messages: messages ?? null,
      prompt_chars: promptChars ?? null,
      ...(toolsRemoved.length ? { tools_removed: toolsRemoved } : {}),
      ...(serverSideRemoved.length ? { server_side_removed: serverSideRemoved } : {}),
      ...(fieldsRemoved.length ? { fields_removed: fieldsRemoved } : {}),
      ...(betasRemoved.length ? { betas_removed: betasRemoved } : {}),
      ...(headersDropped.length ? { headers_dropped: headersDropped } : {}),
      ...(ungovernedToolUses.length ? { ungoverned_tool_uses: ungovernedToolUses } : {}),
      ...(namespacesExpanded.length ? { namespaces_expanded: namespacesExpanded } : {}),
      ...(Number.isInteger(retryOfTurn) ? { retry_of_turn: retryOfTurn } : {}),
      ...(refusal ? { refusal } : {}),
    },
    decision,
    routing: routingBlock(routing),
    // GPU consumption for LOCAL inference (null on frontier / when unavailable).
    gpu: gpu ?? null,
    result: result
      ? {
          status: result.status ?? null,
          duration_ms: result.durationMs ?? null,
          prompt_tokens: promptTokens,
          ...(cacheReadTokens != null ? { cache_read_tokens: cacheReadTokens } : {}),
          ...(cacheCreationTokens != null ? { cache_creation_tokens: cacheCreationTokens } : {}),
          completion_tokens: completionTokens,
          total_tokens: totalTokens,
          completion_chars: result.completionChars ?? null,
          stop_reason: result.stopReason ?? null,
          tokens_measured: tokensMeasured,
          tool_use_ids: toolUseIdList(result.toolUseIds),
          ...(providerRefusal ? { provider_refusal: providerRefusal } : {}),
        }
      : {
          status: null,
          duration_ms: null,
          prompt_tokens: null,
          completion_tokens: null,
          total_tokens: null,
          completion_chars: null,
          stop_reason: null,
          tokens_measured: false,
          tool_use_ids: [],
        },
    // Only with GAS_LEDGER_CONTENT=on (ledger_content.js): { input, output }.
    ...(content ? { content } : {}),
  };
}

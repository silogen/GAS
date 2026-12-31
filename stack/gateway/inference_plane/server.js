#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Lemonade telemetry proxy — the client-side INFERENCE-plane audit choke point.
//
// A transparent HTTP reverse proxy in front of the local Lemonade server. The
// agent host (Claude Code / gaia) points its ANTHROPIC_BASE_URL / LEMONADE_BASE_URL
// at this proxy instead of directly at Lemonade. Every request is forwarded
// byte-for-byte to the upstream, except a tool result the ingress screen
// withholds (GAS_INGRESS=on), which is replaced by a notice, and what
// GAS_UNGOVERNED_TOOLS=strip, strip-all or refuse takes out of it. A streamed
// response comes back as the upstream sent it, plus a ping between events
// while the upstream is silent (GAS_SSE_PING_MS): Anthropic's ping event on
// /v1/messages, an SSE comment on the OpenAI wires. On the side
// it:
//   1. identity    — emit llm.session_start once; assign a per-request seq.
//   1a. release    — place the harness release by the User-Agent; under
//                    GAS_HARNESS_QUALIFICATION=enforce refuse one that is neither
//                    pinned nor qualified behind refuse (shared/harness_release.js).
//   1b. screen     — with GAS_INGRESS=on, screen each new tool result before
//                    anything is classified or routed (ingress_screen.js).
//   2. route       — consult the vLLM Semantic Router (consult-only) and escalate
//                    hard prompts to the frontier tier; simple prompts stay local.
//   3. forward     — proxy method/path/body, and the headers on the upstream's
//                    allow-list, to the chosen upstream, streaming the
//                    response back to the client while tee-ing it.
//   4. audit       — build an llm.request event (identity + model + timing +
//                    token counts + routing + gpu) -> a local SQLite DB.
// On shutdown emit llm.session_end.
//
// The request-handling logic is packaged as `createInferenceProxy(...)` so BOTH
// the standalone proxy (this file's default instance) AND the unified gateway
// (gateway/unified_server.js) run the exact same inference pipeline — router,
// frontier escalation, Lemonade forwarding, GPU telemetry, SSE/translate, and
// llm.request events. The unified gateway passes `onTurnClassified` to feed its
// in-memory per-turn envelope seam.

import { createHash } from "node:crypto";
import http from "node:http";

import { ProxyIdentity } from "./identity.js";
import { SemanticRouterClient, applyFrontierKey, FALLBACK_REASON } from "./router.js";
import { TraceState, newTraceId } from "./trace.js";
import { sampleGpu, gpuBlock } from "./gpu.js";
import {
  SqliteLlmEventSink,
  buildLlmSessionStart,
  buildLlmSessionEnd,
  buildLlmRequest,
  buildLlmCompaction,
  buildLlmIngress,
  buildLlmIngressClassified,
  buildLlmNativeCall,
  buildTurnClassified,
} from "./sqlite_events.js";
import { createNativeHold } from "./native_hold.js";
import { conversationDigest, extractResponseJson, offersTools, parseAnthropicSSE } from "./anthropic.js";
import { anthropicToOpenAI, openAIToAnthropic, openAISSEtoAnthropic } from "./translate.js";
import { wireFor, wirePaths, wiresInForce } from "./wires.js";
import { expandNamespaces, namespaceRestorer, restoreNamespaces } from "./responses.js";
import { classifyTurn } from "./turn_classify.js";
import { applyUpstreamTimeout } from "./upstream_timeout.js";
import { llmSelectorConfig } from "../../shared/llm_selector.js";
import { selectorPortFetch } from "../../shared/selector_owner.js";
import { assertIngressReadable, createIngressScreen } from "./ingress_screen.js";
import {
  governBetas,
  ingressConfig,
  ingressDigest,
  ingressPosture,
  offerOnlyServedTools,
  stripProviderFields,
  stripServerSide,
  stripUngovernedTools,
  systemTexts,
  ungovernedToolUses,
  withNativeFileTools,
} from "../../shared/ingress.js";
import { toolNaming, userText } from "../../shared/harness_profile.js";
import { assertNoRemovedSettings, assertSessionSeam, gasProfile, isProduction, loadPinnedCatalog } from "../../shared/gas_profile.js";
import { sessionEnabled } from "../../shared/admit_consult.js";
import { createReleaseGate, refusalMessage } from "../../shared/harness_release.js";
import { brokerLedgerFromEnv } from "../../broker/client.js";
import { enforceLayout } from "../../shared/gas_layout.js";
import { contentText, lastMessageText, ledgerContentConfig } from "../ledger_content.js";

const upstreamTimeoutMs = (await applyUpstreamTimeout()) ?? undefined;

function parseJsonEnv(v) {
  if (!v) return {};
  try {
    const o = JSON.parse(v);
    return o && typeof o === "object" ? o : {};
  } catch {
    return {};
  }
}

const CREDENTIAL_LIKE = /auth|cookie|key|token|secret|passw|session|credential|signature/i;
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]+$/;

/** GAS_FORWARD_HEADERS: a comma list of header names. A name that could carry
 *  a credential, or that the proxy sets itself, refuses the start. */
export function forwardHeadersFrom(value, credentials, hopByHop) {
  const names = String(value || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const refused = names.filter((n) => !HEADER_NAME.test(n) || CREDENTIAL_LIKE.test(n) || credentials.has(n) || hopByHop.has(n));
  if (refused.length) {
    throw new Error(`GAS_FORWARD_HEADERS refused: ${refused.join(", ")} (a credential, or a header the proxy sets, is never forwarded)`);
  }
  return names;
}

const USAGE_POLICY_TEXT = /usage[\s-]*policy/i;
const USAGE_POLICY_LOG_CHARS = 400;

const SSE_PING = 'event: ping\ndata: {"type": "ping"}\n\n';
// An OpenAI client decodes every event as a chunk of its wire, so it gets an
// SSE comment instead, which every SSE parser skips.
const SSE_COMMENT_PING = ": ping\n\n";
const NO_KEEPALIVE = { sent() {}, stop() {} };

// A usage-policy refusal is a 400 whose provider error message says so.
// Anthropic and Bedrock put that text on error.message; an AWS body uses a
// top-level message. The rest of the body can quote the prompt, so it is not
// searched, and any other status is handed on as it came.
export function usagePolicyMessage(status, bodyText) {
  if (status !== 400) return null;
  let parsed;
  try {
    parsed = JSON.parse(String(bodyText ?? ""));
  } catch {
    return null;
  }
  const message = providerErrorMessage(parsed);
  if (typeof message !== "string" || !USAGE_POLICY_TEXT.test(message)) return null;
  return message;
}

function providerErrorMessage(parsed) {
  if (!parsed || typeof parsed !== "object") return null;
  const nested = parsed.error && typeof parsed.error === "object" ? parsed.error.message : undefined;
  if (typeof nested === "string") return nested;
  return typeof parsed.message === "string" ? parsed.message : null;
}

// The provider's wording can quote the prompt, so it stays out of the harness
// and the ledger. The gateway log keeps it, clipped, for whoever debugs it.
function logUsagePolicyRefusal(message) {
  const clipped = message.length > USAGE_POLICY_LOG_CHARS ? `${message.slice(0, USAGE_POLICY_LOG_CHARS)}...` : message;
  console.error(`[lemon-proxy] usage-policy refusal: ${clipped}`);
}

// One line for the harness. The upstream's own text stays off this path: it
// can quote the prompt. The request stays refused; this only names the refusal.
export function usagePolicyNotice(toolsRemoved) {
  const named = toolsRemoved.slice(0, 5);
  const which = named.length ? ` The gateway had taken ${named.join(", ")} out of the tools the model was offered.` : "";
  return `The model provider refused this request under its usage policy.${which}`;
}

/**
 * Build an inference-plane proxy over a config/env. Returns the HTTP request
 * `handle`, plus lifecycle hooks and the resolved cfg/identity/sink.
 *
 * @param {{
 *   env?: object,
 *   sink?: object|null,                 // share a sink (unified gateway); else owns one
 *   onTurnClassified?: ((session: string, turn: number, cls: object, said: { ownWords: string }) => void|Promise<void>)|null,
 *   onIngress?: ((session: string, turn: number, ingress: object) => void|Promise<void>)|null,
 *   onIngressCheck?: ((session: string, check: Promise<void>) => void)|null,
 *   onIngressClassified?: ((record: object) => void)|null,
 *   onSystemPrompt?: ((session: string, turn: number, texts: string[]) => void|Promise<void>)|null,
 *   onAuditedRequest?: (() => void|Promise<void>)|null,
 *   onNewTurn?: ((session: string, turn: number, trace: object) => void|Promise<void>)|null,
 *   lineageOf?: (() => { campaign_id?: string, lease_id?: string }|null)|null,
 *   harnessOf?: (() => { client?: object|string, client_version?: string }|null)|null,
 *   harnessInVm?: boolean,              // the session channel of a harness in the VM: messages only
 *   catalog?: object|null,               // the process's startup catalog (classifyTurn)
 *   trustedOrigin?: ((r: object) => boolean)|null,  // WebFetch trusted prefix (gateway/web_fetch.js)
 *   ownTools?: (() => Iterable<string>)|null,       // the names the gateway's /mcp lists; else any mcp__<server>__* is its own
 *   nativeJudge?: ((call: { id: string, name: string, input: object }) => Promise<{ allow: boolean, reason?: string, path?: string }>)|null,
 *                                       // GAS_NATIVE_FILE_TOOLS=staged: the verdict on each native file call (unified gateway)
 *   nativeBash?: { run: Function, splitReason?: string, display?: Function }|null,
 *                                       // the same: each native Bash call run by GAS at the hold (native_hold.js runBash)
 *   nativeSync?: ((body: object) => Promise<{ changed?: boolean, refuse?: string }>)|null,
 *                                       // before a request goes upstream: the commit at a sync point, and conflicted results rewritten
 *   onNativeCalls?: ((calls: object[]) => void)|null,  // after a held response: the verdicts, so released writes are announced
 * }} [opts]
 */
export function createInferenceProxy({
  env = process.env,
  sink = null,
  onTurnClassified = null,
  onIngress = null,
  onIngressCheck = null,
  onIngressClassified = null,
  onSystemPrompt = null,
  onAuditedRequest = null,
  onNewTurn = null,
  lineageOf = null,
  harnessOf = null,
  harnessInVm = false,
  catalog = undefined,
  trustedOrigin = null,
  ownTools = null,
  nativeJudge = null,
  nativeBash = null,
  nativeSync = null,
  onNativeCalls = null,
} = {}) {
  assertNoRemovedSettings(env);
  assertSessionSeam(env);
  assertIngressReadable(env);
  const cfg = {
    port: Number(env.LEMON_PROXY_PORT || 13399),
    upstream: (env.LEMON_UPSTREAM || "http://127.0.0.1:13305").replace(/\/+$/, ""),
    auditDb: env.AUDIT_DB || "./audit.db",
    routerEnabled: env.LEMON_ROUTER === "on",
    routerUrl: env.SEMANTIC_ROUTER_URL || "http://127.0.0.1:8088",
    forceFrontier: env.LEMON_FORCE_FRONTIER === "1",
    routerClassifyInput: env.LEMON_ROUTER_CLASSIFY_INPUT === "last_user" ? "last_user" : "full",
    routerClassifyTimeoutMs: Number(env.ROUTER_CLASSIFY_TIMEOUT_MS || 0) || undefined,
    translateLocal: env.LEMON_TRANSLATE_LOCAL === "1",
    lemonadeOpenAIPath: env.LEMONADE_OPENAI_PATH || "/api/v1/chat/completions",
    localModel: env.LEMON_MODEL || "Qwen3-Coder-30B-A3B-Instruct-GGUF",
    frontierUpstream: (env.FRONTIER_UPSTREAM || "https://api.anthropic.com").replace(/\/+$/, ""),
    frontierModel: env.FRONTIER_MODEL || "claude-opus-4-8",
    frontierAuthHeader: env.FRONTIER_AUTH_HEADER || "x-api-key",
    frontierAuthKey:
      env.FRONTIER_AUTH_KEY ||
      env.GATEWAY_KEY ||
      ((env.FRONTIER_AUTH_HEADER || "x-api-key") === "x-api-key" ? env.ANTHROPIC_API_KEY : "") ||
      "",
    frontierExtraHeaders: parseJsonEnv(env.FRONTIER_EXTRA_HEADERS),
    // The Responses API's upstream (wires.js): unset, it is not governed, and
    // a Responses call is refused or passed through as any ungoverned path.
    responses: {
      upstream: String(env.GAS_RESPONSES_UPSTREAM || "").trim().replace(/\/+$/, ""),
      path: env.GAS_RESPONSES_PATH || "/v1/responses",
      authHeader: String(env.GAS_RESPONSES_AUTH_HEADER || "authorization").trim().toLowerCase(),
      authKey: env.GAS_RESPONSES_AUTH_KEY || "",
      model: env.GAS_RESPONSES_MODEL || "",
      namespaces: String(env.GAS_RESPONSES_NAMESPACES || "keep").trim(),
    },
    ssePingMs: env.GAS_SSE_PING_MS == null || String(env.GAS_SSE_PING_MS).trim() === "" ? 15_000 : Number(env.GAS_SSE_PING_MS),
  };
  if (!Number.isInteger(cfg.ssePingMs) || cfg.ssePingMs < 0) {
    throw new Error(`GAS_SSE_PING_MS must be a whole number of ms (0: no ping), got ${env.GAS_SSE_PING_MS}`);
  }
  if (!["keep", "expand"].includes(cfg.responses.namespaces)) {
    throw new Error(`GAS_RESPONSES_NAMESPACES must be keep|expand, got ${cfg.responses.namespaces}`);
  }
  if (cfg.responses.upstream && !/^https?:\/\/[^/]+/.test(cfg.responses.upstream)) {
    throw new Error(`GAS_RESPONSES_UPSTREAM must be an http(s) URL, got ${cfg.responses.upstream}`);
  }
  if (!cfg.responses.path.startsWith("/")) throw new Error(`GAS_RESPONSES_PATH must start with /, got ${cfg.responses.path}`);
  const capture = ledgerContentConfig(env);
  const wires = wiresInForce({ responses: Boolean(cfg.responses.upstream) });
  // A local model on the selector's port gets the conversation: it is called
  // only while that port's AXIS_SELECTOR_UID answers, as the selector is.
  const upstreamFetch = selectorPortFetch(env, llmSelectorConfig(env).baseUrl, undefined, { timeoutMs: upstreamTimeoutMs });

  function requestLineage() {
    if (typeof lineageOf !== "function") return null;
    try {
      return lineageOf();
    } catch {
      return null;
    }
  }

  function requestHarness() {
    if (typeof harnessOf !== "function") return null;
    try {
      return harnessOf();
    } catch {
      return null;
    }
  }

  // A list that cannot be read serves nothing: the gateway's tools go with the rest.
  function ownToolSet() {
    if (typeof ownTools !== "function") return null;
    try {
      return new Set(ownTools());
    } catch (e) {
      console.error("[lemon-proxy] the gateway's tool list could not be read:", e.message || e);
      return new Set();
    }
  }

  const telemetry = { llm_requests: 0, llm_with_tokens: 0, last_event_time: null };
  function emitLlmRequest(args) {
    const ev = buildLlmRequest({ ...args, links: traceState.takeFed(args.seq), harness: requestHarness() });
    traceState.noteAsked(ev.result?.tool_use_ids, ev);
    telemetry.llm_requests += 1;
    if (ev.result?.tokens_measured) telemetry.llm_with_tokens += 1;
    telemetry.last_event_time = ev.time;
    theSink.emit(ev);
    return ev;
  }

  const identity = new ProxyIdentity(env);
  // This plane is the trace authority: it sees the user prompt, so it detects a
  // new turn and mints a trace.
  const traceState = new TraceState(identity.session, env);
  const sessionTrace = { trace_id: newTraceId() };
  const router = new SemanticRouterClient({
    enabled: cfg.routerEnabled,
    apiUrl: cfg.routerUrl,
    frontierModel: cfg.frontierModel,
    timeoutMs: cfg.routerClassifyTimeoutMs,
  });
  // Frontier escalation needs a configured key; without it a "frontier" decision
  // routes local (fail-safe) but is recorded so the operator sees the gap.
  const frontierReady = Boolean(cfg.frontierAuthKey);
  const ownSink = !sink;
  const theSink =
    sink ||
    brokerLedgerFromEnv(env, { production: isProduction(env) }) ||
    new SqliteLlmEventSink({ dbPath: cfg.auditDb });
  const ingressCfg = ingressConfig(env, { production: isProduction(env) });
  // Which harness releases may call (shared/harness_release.js): a qualified
  // one only while this gateway refuses ungoverned tools.
  const releases = createReleaseGate(env, { production: isProduction(env), refuse: ingressCfg.refuseUngoverned });
  const governance = {
    ungoverned_tools: ingressCfg.ungovernedTools,
    harness_qualification: { mode: releases.mode, digest: releases.digest, reason: releases.reason },
  };
  const ingress = ingressCfg.enabled
    ? createIngressScreen({
        cfg: ingressCfg,
        env,
        onIngress,
        onCheck: onIngressCheck,
        trustedOrigin,
        emit: (record, { identity: who, trace, lineage, requestSeq }) => {
          const parentSpanId = traceState.resultParent(record.tool_use_id, trace);
          const ev = buildLlmIngress(who, trace, record, lineage, requestSeq, { parentSpanId });
          traceState.noteFed(requestSeq, record.tool_use_id, ev);
          theSink.emit(ev);
        },
        emitClassified: (record, { identity: who, trace, lineage, requestSeq }) => {
          const parentSpanId = traceState.resultParent(record.tool_use_id, trace);
          theSink.emit(buildLlmIngressClassified(who, trace, record, lineage, requestSeq, { parentSpanId }));
          onIngressClassified?.(record);
        },
      })
    : null;

  // Claude Code's own file tools (GAS_NATIVE_FILE_TOOLS=staged): a response
  // is held from its first tool call, and each native call judged by the
  // unified gateway, which knows the turn's lease (native_hold.js).
  if (ingressCfg.nativeFileTools && typeof nativeJudge !== "function") {
    throw new Error("GAS_NATIVE_FILE_TOOLS=staged needs the unified gateway, which judges each native file call");
  }
  const gasNaming = toolNaming({ profile: ingressCfg.harness, server: ingressCfg.mcpServerName });
  const nativeHold = ingressCfg.nativeFileTools
    ? createNativeHold({
        deniedTool: gasNaming.spell("native_denied"),
        isGasCall: (name) => gasNaming.tool(name) !== null,
        judge: nativeJudge,
        ceilingMs: (Number(env.GAS_HOLD_WAIT_S) > 0 ? Number(env.GAS_HOLD_WAIT_S) : 120) * 1000,
        ...(typeof nativeBash?.run === "function"
          ? {
              bashTool: gasNaming.spell("native_bash"),
              runBash: nativeBash.run,
              ...(nativeBash.splitReason ? { bashSplitReason: nativeBash.splitReason } : {}),
              ...(nativeBash.display ? { bashDisplay: nativeBash.display } : {}),
            }
          : {}),
      })
    : null;

  const isCountTokens = (req, url) => req.method === "POST" && url.split("?")[0].endsWith("/v1/messages/count_tokens");
  const isRootCheck = (req, url) => (req.method === "GET" || req.method === "HEAD") && url.split("?")[0] === "/";
  const isRead = (req) => req.method === "GET" || req.method === "HEAD";
  // Under strip, strip-all or refuse, history the provider keeps (a Responses
  // call's previous_response_id or conversation) is refused.
  const governsModelPath = ingressCfg.stripUngoverned || ingressCfg.stripAll;

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => resolve(Buffer.concat(chunks)));
      req.on("error", reject);
    });
  }

  const STRIP_REQ = new Set(["host", "content-length", "accept-encoding", "connection"]);
  const STRIP_RES = new Set(["content-length", "content-encoding", "transfer-encoding", "connection"]);
  // A client's own credentials reach no upstream, in any mode: a frontier call
  // carries the gateway's (FRONTIER_AUTH_*), and Lemonade takes none.
  const CLIENT_CREDENTIALS = new Set(["authorization", "proxy-authorization", "x-api-key", cfg.frontierAuthHeader.toLowerCase(), cfg.responses.authHeader]);
  // The harness's headers each upstream gets, in every mode; any other header
  // stays behind, whatever it carries. Credentials and routing come only from
  // the gateway (FRONTIER_AUTH_*, FRONTIER_EXTRA_HEADERS). GAS_FORWARD_HEADERS
  // adds names to both lists, never a credential's.
  const extraReq = forwardHeadersFrom(env.GAS_FORWARD_HEADERS, CLIENT_CREDENTIALS, STRIP_REQ);
  const FRONTIER_REQ = new Set(["content-type", "accept", "anthropic-version", "anthropic-beta", "user-agent", ...extraReq]);
  const LEMONADE_REQ = new Set([...FRONTIER_REQ, "openai-beta"]);
  const RESPONSES_REQ = new Set(["content-type", "accept", "user-agent", "openai-beta", ...extraReq]);
  const responsesAuth =
    cfg.responses.authHeader === "authorization" && cfg.responses.authKey && !/^bearer\s/i.test(cfg.responses.authKey)
      ? `Bearer ${cfg.responses.authKey}`
      : cfg.responses.authKey;

  // Names of the harness's headers that stayed behind, each once per session
  // on the model call's event and once per process on stderr.
  const droppedSeen = new Set();
  const droppedLogged = new Set();

  function forwardReqHeaders(req, only) {
    const h = {};
    const dropped = [];
    for (const [k, v] of Object.entries(req.headers)) {
      const key = k.toLowerCase();
      if (!CLIENT_CREDENTIALS.has(key) && only.has(key)) h[k] = v;
      else if (!STRIP_REQ.has(key)) dropped.push(key);
    }
    h["accept-encoding"] = "identity";
    const unlogged = dropped.filter((name) => !droppedLogged.has(name) && droppedLogged.size < 256);
    if (unlogged.length) {
      for (const name of unlogged) droppedLogged.add(name);
      console.error(`[lemon-proxy] headers not forwarded upstream: ${unlogged.map(clipName).join(", ")} (GAS_FORWARD_HEADERS can add a name that is not a credential)`);
    }
    return { headers: h, dropped };
  }

  function newlyDropped(dropped) {
    const out = [];
    for (const name of dropped) {
      if (droppedSeen.has(name) || droppedSeen.size >= 64) continue;
      droppedSeen.add(name);
      out.push(clipName(name));
    }
    return out;
  }

  // D0 on every request (GAS_UNGOVERNED_TOOLS=strip-all|refuse): each call to a
  // tool the model was not offered is recorded once; under refuse the first
  // one stops the session's model calls.
  const ungovernedSeen = new Set();
  let ungovernedRefused = false;
  const clipName = (n) => String(n).slice(0, 128);

  let sessionStarted = null;
  async function ensureStarted() {
    if (identity.start()) {
      sessionStarted = buildLlmSessionStart(identity, sessionTrace, undefined, governance);
      theSink.emit(sessionStarted);
    }
  }

  // Claude Code compacts a long conversation in two requests: one asks the
  // model for a summary (isCompactionRequest); the next starts a new history
  // whose only user message is that summary. Neither is a user prompt, so
  // neither opens a turn: classifying the summary would let text the model
  // wrote from what it read choose the next envelope. Any other new history
  // (a /clear, then a prompt) opens one as before.
  let compactionAsked = false;
  let lastHistory = null;
  function compactionStep(body, wire) {
    const history = wire.history(body);
    const before = lastHistory;
    const asked = compactionAsked;
    lastHistory = history;
    compactionAsked = wire.isCompaction(body, ingressCfg.harness.compactionMarker);
    if (compactionAsked) return { phase: "requested", messages: history.messages };
    const replaced = Boolean(before) && (history.messages < before.messages || history.head !== before.head);
    if (asked && replaced && history.lastUser === 0) {
      return { phase: "continued", messages: history.messages, messages_before: before.messages };
    }
    return null;
  }

  // Once the session has offered the model tools, a request that offers none
  // is the harness asking beside the conversation (Claude Code's background
  // requests on its small model). It cannot call a tool, so it opens no turn
  // and is not the conversation's history. A compaction request is never one.
  let toolsOffered = false;
  function sideRequest(body, wire = wireFor("/v1/messages")) {
    if (offersTools(body)) {
      toolsOffered = true;
      return false;
    }
    return toolsOffered && !wire.isCompaction(body, ingressCfg.harness.compactionMarker);
  }

  // A harness re-sends the same request after a cut stream or an overload. A
  // prompt whose conversation (conversationDigest) is the one that opened the
  // current turn continues that turn: no new trace, no classification, no new
  // lease. It never widens authority: the turn keeps its lease as it is now,
  // narrowed or held included. Only the current turn's opening counts, so once
  // another turn has opened, the same prompt again is a new turn.
  let turnOpening = null;
  function retriedTurn(body) {
    const digest = conversationDigest(body);
    if (digest && turnOpening?.digest === digest && turnOpening.turn === traceState.turn) return turnOpening.turn;
    turnOpening = { digest, turn: traceState.turn + 1 };
    return null;
  }

  async function handle(req, res) {
    const bodyBuf = await readBody(req).catch(() => Buffer.alloc(0));
    const url = req.url || "/";
    const wire = req.method === "POST" ? wireFor(url, wires) : null;

    if (!wire) {
      // Claude Code checks the base URL's root before its first message and
      // does not start on a refusal: the gateway answers it, Lemonade never sees it.
      if (harnessInVm && isRootCheck(req, url)) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(req.method === "HEAD" ? undefined : "{}");
        return;
      }
      if (harnessInVm && !isCountTokens(req, url)) {
        await refuseOffChannel(req, res, url, bodyBuf, "the session channel carries message requests only");
        return;
      }
      // In every mode, keep included: what GAS cannot govern is refused and
      // recorded. Only reads and count_tokens pass, unrecorded.
      if (!isRead(req) && !isCountTokens(req, url)) {
        await refuseOffChannel(
          req,
          res,
          url,
          bodyBuf,
          `GAS governs model calls on ${wirePaths(wires).join(" and ")} only; ${req.method} ${url.split("?")[0]} is not forwarded` +
            (wireFor(url)?.optIn ? `: set ${wireFor(url).optIn} to an upstream that serves it to govern it` : ""),
        );
        return;
      }
      await proxyPassthrough(req, res, url, bodyBuf);
      return;
    }

    if (typeof onAuditedRequest === "function") await onAuditedRequest();
    await ensureStarted();
    const seq = identity.nextSeq();
    const started = Date.now();
    const endpoint = url.split("?")[0];

    let reqInfo = { model: "unknown", stream: false, messages: 0, promptText: "" };
    let reqBody = null;
    try {
      reqBody = JSON.parse(bodyBuf.toString("utf8") || "{}");
      reqInfo = wire.read(reqBody);
    } catch {
      /* non-JSON body: forward anyway, telemetry stays coarse */
    }

    // The hold reads Anthropic messages only: under staged, a call on another
    // wire would come back with its native calls unjudged.
    if (nativeHold && wire.id !== "anthropic-messages") {
      emitLlmRequest({
        identity, seq,
        model: reqInfo.model,
        requestedModel: reqInfo.model, endpoint, stream: reqInfo.stream,
        messages: reqInfo.messages, promptChars: reqInfo.promptText.length,
        decision: "refused", result: { status: 400, durationMs: Date.now() - started },
        routing: null, trace: traceState.ensure(), gpu: null,
        lineage: requestLineage(),
      });
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({
        type: "error",
        error: { type: "invalid_request_error", message: `GAS_NATIVE_FILE_TOOLS=staged serves /v1/messages only; ${endpoint} is not forwarded` },
      }));
      return;
    }

    const side = Boolean(reqBody) && sideRequest(reqBody, wire);
    const compaction = reqBody && !side ? compactionStep(reqBody, wire) : null;
    const opensTurn = Boolean(reqBody && wire.isNewTurn(reqBody)) && !compaction && !side;
    const retryOf = opensTurn ? retriedTurn(reqBody) : null;
    const newTurn = opensTurn && retryOf === null;
    const trace = newTurn ? traceState.startTurn() : traceState.ensure();
    if (newTurn && typeof onNewTurn === "function") {
      try {
        await onNewTurn(identity.session, trace.turn ?? 0, trace);
      } catch (e) {
        console.error("[lemon-proxy] new turn hook failed:", e.message || e);
      }
    }

    // The harness release, as the call's User-Agent names it: under
    // GAS_HARNESS_QUALIFICATION=enforce only the pinned release, or a qualified one
    // while ungoverned tools are refused, gets a model call.
    const placed = releases.check(req.headers["user-agent"]);
    if (!placed.allow) {
      emitLlmRequest({
        identity, seq,
        model: reqInfo.model,
        requestedModel: reqInfo.model, endpoint, stream: reqInfo.stream,
        messages: reqInfo.messages, promptChars: reqInfo.promptText.length,
        decision: "refused", result: { status: 400, durationMs: Date.now() - started },
        routing: null, trace, gpu: null,
        lineage: requestLineage(),
        retryOfTurn: retryOf,
        release: placed.release, refusal: "harness_release",
      });
      // Claude Code 2.1.121 prints an HTTP 403 as "Failed to authenticate.
      // API Error: 403" and drops the body. A 400 carries this message through.
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ type: "error", error: { type: "invalid_request_error", message: refusalMessage(placed.release, placed.reason, releases.harness) } }));
      return;
    }

    // MCP tools the gateway does not serve are taken out of what the model is
    // offered (GAS_UNGOVERNED_TOOLS=strip): outside servers reach it only
    // through the gateway's own tools. Under strip-all (the production
    // default) or refuse, the model is offered only what the gateway serves
    // and the harness's bookkeeping, and nothing that would make the provider
    // fetch, run or connect for the harness goes upstream. A harness in the
    // session VM gets completions and nothing else, whatever the mode
    // (stripServerSide).
    let forwardBuf = bodyBuf;
    let toolsRemoved = [];
    let fieldsRemoved = [];
    const gasTools =
      reqBody && (ingressCfg.stripAll || ingressCfg.stripUngoverned)
        ? toolNaming({ profile: ingressCfg.harness, server: ingressCfg.mcpServerName, own: ownToolSet() })
        : null;
    const naming = gasTools && nativeHold ? withNativeFileTools(gasTools) : gasTools;
    if (reqBody && ingressCfg.stripAll) {
      toolsRemoved = offerOnlyServedTools(reqBody, naming, null, wire.shape);
      fieldsRemoved = stripProviderFields(reqBody, wire.shape);
    } else if (reqBody && ingressCfg.stripUngoverned) {
      toolsRemoved = stripUngovernedTools(reqBody, naming, null, wire.shape);
    }
    const serverSideRemoved = harnessInVm && reqBody ? stripServerSide(reqBody, wire.shape) : [];
    // native_denied out of what the model is offered, and each refused native
    // call back in the history in Claude Code's own form.
    const nativePrepared = nativeHold && reqBody ? nativeHold.prepareRequest(reqBody) : null;
    if (toolsRemoved.length || fieldsRemoved.length || serverSideRemoved.length || nativePrepared?.changed) {
      forwardBuf = Buffer.from(JSON.stringify(reqBody));
    }
    // At a sync point the harness's native writes are committed before the
    // request goes upstream; a conflicted call's result comes back rewritten,
    // and divergence stops the session here.
    if (nativeHold && reqBody && typeof nativeSync === "function") {
      let synced;
      try {
        synced = await nativeSync(reqBody);
      } catch (e) {
        synced = { refuse: `GAS could not commit the files the harness changed (${e?.message || e}), so this request was not forwarded.` };
      }
      if (synced?.refuse) {
        emitLlmRequest({
          identity, seq,
          model: reqInfo.model,
          requestedModel: reqInfo.model, endpoint, stream: reqInfo.stream,
          messages: reqInfo.messages, promptChars: reqInfo.promptText.length,
          decision: "refused", result: { status: 409, durationMs: Date.now() - started },
          routing: null, trace, gpu: null,
          lineage: requestLineage(),
          toolsRemoved, serverSideRemoved, fieldsRemoved,
        });
        res.writeHead(409, { "content-type": "application/json" });
        res.end(JSON.stringify({ type: "error", error: { type: "permission_error", message: synced.refuse } }));
        return;
      }
      if (synced?.changed) forwardBuf = Buffer.from(JSON.stringify(reqBody));
    }

    // A call in the history to a tool the model was not offered means a tool
    // other than the governed ones is open: D0 has failed, mid-job.
    const ungovernedUses = [];
    if (reqBody && ingressCfg.stripAll) {
      for (const use of ungovernedToolUses(reqBody, naming, null, wire.shape)) {
        const key = use.id || `name:${use.name}`;
        if (ungovernedSeen.has(key)) continue;
        ungovernedSeen.add(key);
        ungovernedUses.push(clipName(use.name));
      }
    }
    if (ingressCfg.refuseUngoverned && (ungovernedUses.length || ungovernedRefused)) {
      ungovernedRefused = true;
      emitLlmRequest({
        identity, seq,
        model: reqInfo.model,
        requestedModel: reqInfo.model, endpoint, stream: reqInfo.stream,
        messages: reqInfo.messages, promptChars: reqInfo.promptText.length,
        decision: "refused", result: { status: 400, durationMs: Date.now() - started },
        routing: null, trace, gpu: null,
        lineage: requestLineage(),
        toolsRemoved, serverSideRemoved, fieldsRemoved, ungovernedToolUses: ungovernedUses, retryOfTurn: retryOf,
        release: placed.release, refusal: "ungoverned_tool",
      });
      const named = ungovernedUses.length ? ` (${ungovernedUses.slice(0, 5).join(", ")})` : "";
      // 400, not 403: Claude Code 2.1.121 shows a 403 as an authentication failure.
      res.writeHead(400, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          type: "error",
          error: {
            type: "invalid_request_error",
            message: `GAS refused this model call: the session called a tool it was not offered${named}. Only the gateway's tools may run (D0), so this session's model calls stop here.`,
          },
        }),
      );
      return;
    }

    // Part of the conversation kept with the provider (a Responses API
    // previous_response_id or conversation) is history the screen never read.
    const heldUpstream = reqBody && governsModelPath && wire.shape.heldUpstream ? wire.shape.heldUpstream(reqBody) : [];
    if (heldUpstream.length) {
      emitLlmRequest({
        identity, seq,
        model: reqInfo.model,
        requestedModel: reqInfo.model, endpoint, stream: reqInfo.stream,
        messages: reqInfo.messages, promptChars: reqInfo.promptText.length,
        decision: "refused", result: { status: 400, durationMs: Date.now() - started },
        routing: null, trace, gpu: null,
        lineage: requestLineage(),
        toolsRemoved, serverSideRemoved, fieldsRemoved, ungovernedToolUses: ungovernedUses,
      });
      res.writeHead(400, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          type: "error",
          error: {
            type: "invalid_request_error",
            message: `GAS refused this model call: ${heldUpstream.join(" and ")} continues a conversation the provider keeps, which GAS cannot check. Send the whole conversation (store: false), or GAS_UNGOVERNED_TOOLS=keep passes it through ungoverned.`,
          },
        }),
      );
      return;
    }

    // The system prompt, before the turn is classified (the unified gateway
    // checks it for project memory its launch record does not account for).
    // A check that fails stops the request here.
    if (reqBody && typeof onSystemPrompt === "function") {
      try {
        await onSystemPrompt(identity.session, trace?.turn ?? 0, systemTexts(reqBody));
      } catch (e) {
        console.error("[lemon-proxy] system prompt check failed:", e.message || e);
        res.writeHead(503, { "content-type": "application/json" });
        res.end(JSON.stringify({ type: "error", error: { type: "api_error", message: "system prompt check failed; request not forwarded" } }));
        return;
      }
    }

    // Tool results are screened before the turn is classified or the request
    // routed: a result that taints narrows the session first, and a withheld
    // one never goes upstream. A taint that could not be applied stops the
    // request here.
    if (ingress && reqBody) {
      try {
        const screened = await ingress.screen(reqBody, { identity, trace, lineage: requestLineage(), requestSeq: seq, shape: wire.shape });
        if (screened.changed) forwardBuf = Buffer.from(JSON.stringify(reqBody));
      } catch (e) {
        console.error("[lemon-proxy] ingress screen failed:", e.message || e);
        res.writeHead(503, { "content-type": "application/json" });
        res.end(JSON.stringify({ type: "error", error: { type: "api_error", message: "ingress screen failed; request not forwarded" } }));
        return;
      }
    }

    // The summary is screened as the content it is, where classifying it as
    // a prompt used to read it.
    if (compaction) {
      if (compaction.phase === "continued") {
        const text = wire.firstText(reqBody);
        compaction.summary = { digest: ingressDigest(text), chars: text.length };
        if (ingress) {
          try {
            const screened = await ingress.screenSummary(reqBody, { identity, trace, lineage: requestLineage(), requestSeq: seq });
            if (screened.changed) forwardBuf = Buffer.from(JSON.stringify(reqBody));
            compaction.summary = { digest: screened.ingress.digest, chars: screened.ingress.chars, withheld: screened.changed };
          } catch (e) {
            console.error("[lemon-proxy] compaction summary screen failed:", e.message || e);
            res.writeHead(503, { "content-type": "application/json" });
            res.end(JSON.stringify({ type: "error", error: { type: "api_error", message: "ingress screen failed; request not forwarded" } }));
            return;
          }
        }
      }
      theSink.emit(buildLlmCompaction(identity, trace, compaction, requestLineage(), seq));
    }

    // On a new turn, classify the prompt into ONE envelope. Write the proposal to
    // the ledger (audit) AND hand it to onTurnClassified (the unified gateway's
    // in-memory seam). Classify the LAST user message, not the full prompt (whose
    // harness boilerplate would drown out the user's ask). Fail-closed.
    if (newTurn) {
      try {
        const classifyText = userText(reqInfo.lastUserText || reqInfo.promptText, ingressCfg.harness);
        const cls = await classifyTurn(classifyText, env, { catalog, trace, lineage: requestLineage() });
        theSink.emit(buildTurnClassified(identity, trace, cls, capture ? { prompt: contentText(classifyText, capture) } : null));
        if (typeof onTurnClassified === "function") {
          const ownWords = userText(wire.userWords(reqBody), ingressCfg.harness);
          await onTurnClassified(identity.session, trace.turn ?? 0, cls, { ownWords });
        }
      } catch (e) {
        console.error("[lemon-proxy] turn classify failed:", e.message || e);
      }
    }

    // Routing decision (vLLM Semantic Router, consult-only). Escalate to the
    // frontier tier only when the router says so AND a frontier key exists;
    // otherwise stay on local Lemonade. LEMON_FORCE_FRONTIER=1 bypasses the router.
    // A Responses call goes to its own upstream (GAS_RESPONSES_UPSTREAM),
    // untranslated, past the router.
    const viaResponses = wire.id === "openai-responses";
    let routed;
    if (viaResponses) {
      routed = {
        enabled: false,
        reachable: false,
        tier: "responses",
        decision: "responses-upstream",
        complexity: null,
        selectedModel: cfg.responses.model || null,
        classifyMs: null,
        fallbackReason: null,
      };
    } else if (cfg.forceFrontier) {
      routed = {
        enabled: false,
        reachable: false,
        tier: "frontier",
        decision: "forced-frontier",
        complexity: null,
        selectedModel: cfg.frontierModel,
        classifyMs: null,
        fallbackReason: FALLBACK_REASON.forced_frontier,
      };
    } else {
      const classifyText = cfg.routerClassifyInput === "last_user" ? reqInfo.lastUserText : reqInfo.promptText;
      routed = await router.route(classifyText);
    }
    if (!viaResponses) routed = applyFrontierKey(routed, frontierReady);
    const escalate = !viaResponses && routed.tier === "frontier" && frontierReady;
    const upstreamBase = viaResponses ? cfg.responses.upstream : escalate ? cfg.frontierUpstream : cfg.upstream;
    routed.upstream = upstreamBase;

    // GPU consumption is only meaningful for LOCAL inference (frontier is cloud;
    // the Responses upstream is not known to be either).
    const onLocalGpu = !escalate && !viaResponses;
    const gpuStart = onLocalGpu ? sampleGpu() : null;

    const { headers: fwdHeaders, dropped } = forwardReqHeaders(req, viaResponses ? RESPONSES_REQ : escalate ? FRONTIER_REQ : LEMONADE_REQ);
    const headersDropped = newlyDropped(dropped);
    let fwdBody = forwardBuf.length ? forwardBuf : undefined;
    let betasRemoved = [];
    if (escalate) {
      if (ingressCfg.stripAll && fwdHeaders["anthropic-beta"] !== undefined) {
        const betas = governBetas(fwdHeaders["anthropic-beta"], ingressCfg.frontierBetas);
        betasRemoved = betas.removed;
        if (betas.value) fwdHeaders["anthropic-beta"] = betas.value;
        else delete fwdHeaders["anthropic-beta"];
      }
      fwdHeaders[cfg.frontierAuthHeader] = cfg.frontierAuthKey;
      for (const [k, v] of Object.entries(cfg.frontierExtraHeaders)) fwdHeaders[k] = v;
      try {
        const obj = JSON.parse(forwardBuf.toString("utf8") || "{}");
        obj.model = cfg.frontierModel;
        fwdBody = Buffer.from(JSON.stringify(obj));
      } catch {
        /* non-JSON body: forward as-is */
      }
    }

    // A namespace the upstream takes no namespaces for goes up as plain
    // functions, after every check ran on the request as the harness sent it.
    let namespaceAliases = null;
    if (viaResponses) {
      if (responsesAuth) fwdHeaders[cfg.responses.authHeader] = responsesAuth;
      if (cfg.responses.model || cfg.responses.namespaces === "expand") {
        try {
          const obj = JSON.parse(forwardBuf.toString("utf8") || "{}");
          if (cfg.responses.model) obj.model = cfg.responses.model;
          if (cfg.responses.namespaces === "expand") namespaceAliases = expandNamespaces(obj);
          fwdBody = Buffer.from(JSON.stringify(obj));
        } catch {
          /* non-JSON body: forward as-is */
        }
      }
    }
    const namespacesExpanded = namespaceAliases?.size ? [...new Set([...namespaceAliases.values()].map((a) => a.namespace))] : [];

    // LOCAL-tier Anthropic->OpenAI translation (opt-in). Only when NOT escalating.
    const translate = cfg.translateLocal && !escalate && !viaResponses;
    let targetUrl = viaResponses ? `${upstreamBase}${cfg.responses.path}` : `${upstreamBase}${url}`;
    if (translate) {
      targetUrl = `${upstreamBase}${cfg.lemonadeOpenAIPath}`;
      fwdHeaders["content-type"] = "application/json";
      if (reqBody) {
        try {
          fwdBody = Buffer.from(JSON.stringify(anthropicToOpenAI(reqBody, cfg.localModel)));
        } catch {
          /* fall back to the original body */
        }
      }
    }

    const servedModel = escalate ? cfg.frontierModel : translate ? cfg.localModel : viaResponses && cfg.responses.model ? cfg.responses.model : reqInfo.model;

    const routeHeaders = {
      "x-lemon-router": routed.enabled ? "on" : "off",
      "x-lemon-tier": routed.tier || "local",
    };
    if (routed.selectedModel) routeHeaders["x-lemon-selected-model"] = routed.selectedModel;
    if (routed.complexity) routeHeaders["x-lemon-complexity"] = routed.complexity;
    if (routed.fallbackReason) routeHeaders["x-lemon-fallback-reason"] = routed.fallbackReason;

    const failUpstream = (err) => {
      const durationMs = Date.now() - started;
      emitLlmRequest({
        identity, seq,
        model: servedModel,
        requestedModel: reqInfo.model, endpoint, stream: reqInfo.stream,
        messages: reqInfo.messages, promptChars: reqInfo.promptText.length,
        decision: "unknown", result: { status: res.headersSent ? res.statusCode : 502, durationMs },
        routing: routed, trace,
        gpu: gpuBlock(gpuStart, onLocalGpu ? sampleGpu() : null, durationMs),
        lineage: requestLineage(),
        toolsRemoved, serverSideRemoved, fieldsRemoved, betasRemoved, headersDropped, ungovernedToolUses: ungovernedUses,
        namespacesExpanded,
        retryOfTurn: retryOf,
        release: placed.release,
      });
      const body = JSON.stringify({ type: "error", error: { type: "api_error", message: String(err) } });
      if (res.headersSent) res.end(`event: error\ndata: ${body}\n\n`);
      else {
        res.writeHead(502, { ...routeHeaders, "content-type": "application/json" });
        res.end(body);
      }
    };

    let upstream;
    try {
      upstream = await upstreamFetch(targetUrl, { method: req.method, headers: fwdHeaders, body: fwdBody });
    } catch (err) {
      return failUpstream(err);
    }

    const resHeaders = { ...routeHeaders };
    upstream.headers.forEach((v, k) => {
      if (!STRIP_RES.has(k.toLowerCase())) resHeaders[k] = v;
    });

    const upstreamIsSSE = (upstream.headers.get("content-type") || "").includes("event-stream");
    let raw;
    let nativeCalls = [];
    let parsed = { completionText: "", promptTokens: null, completionTokens: null, stopReason: null, toolUseIds: [] };
    let providerRefusal = null;

    // A usage-policy refusal arrives as one JSON 400, not a stream. Read it
    // before anything is written, keep the status, and send one line instead
    // of the provider's text. Any other body takes the path it always did.
    let buffered = null;
    if (upstream.status >= 400 && !upstreamIsSSE && (escalate || viaResponses)) {
      buffered = await upstream.text().catch(() => "");
      const refused = usagePolicyMessage(upstream.status, buffered);
      if (refused) {
        providerRefusal = "usage_policy";
        logUsagePolicyRefusal(refused);
        raw = JSON.stringify({
          type: "error",
          error: { type: "invalid_request_error", message: usagePolicyNotice(toolsRemoved) },
        });
        resHeaders["content-type"] = "application/json";
        res.writeHead(upstream.status, resHeaders);
        res.end(raw);
        try {
          parsed = extractResponseJson(JSON.parse(raw || "{}"));
        } catch {
          /* best-effort */
        }
      }
    }
    if (providerRefusal) {
      /* the one line is already written */
    } else if (translate && upstream.ok) {
      // The whole OpenAI stream is read before it is translated, so a stream
      // starts at once and pings while it is read.
      let keepalive = NO_KEEPALIVE;
      if (upstreamIsSSE) {
        resHeaders["content-type"] = "text/event-stream";
        res.writeHead(upstream.status, resHeaders);
        keepalive = sseKeepalive(res);
      }
      let oaiRaw;
      try {
        oaiRaw = await upstream.text();
      } catch (err) {
        return failUpstream(err);
      } finally {
        keepalive.stop();
      }
      let clientBody;
      if (upstreamIsSSE) {
        const meta = {};
        clientBody = openAISSEtoAnthropic(oaiRaw, reqInfo.model, meta);
        parsed = parseAnthropicSSE(clientBody);
        if (!parsed.completionText && meta.completionText) parsed.completionText = meta.completionText;
      } else {
        let oai = {};
        try { oai = JSON.parse(oaiRaw || "{}"); } catch { /* best-effort */ }
        const anth = openAIToAnthropic(oai, reqInfo.model);
        clientBody = JSON.stringify(anth);
        resHeaders["content-type"] = "application/json";
        parsed = extractResponseJson(anth);
        if (!parsed.completionText) {
          const src = extractResponseJson(oai);
          if (src.completionText) parsed.completionText = src.completionText;
        }
        res.writeHead(upstream.status, resHeaders);
      }
      if (nativeHold) {
        const held = upstreamIsSSE
          ? await nativeHold.relaySse([clientBody], (text) => res.write(text))
          : await holdMessage(clientBody);
        if (!upstreamIsSSE) res.write(held.raw);
        raw = held.raw;
        nativeCalls = held.calls;
        if (nativeCalls.length && typeof onNativeCalls === "function") onNativeCalls(nativeCalls);
      } else {
        res.write(clientBody);
        raw = clientBody;
      }
      res.end();
    } else if (nativeHold && upstream.ok) {
      // Under staged every 2xx is held, here or above: no branch below is
      // taken with a native call in it.
      res.writeHead(upstream.status, resHeaders);
      const held = await holdNative(upstream, res, upstreamIsSSE);
      raw = held.raw;
      nativeCalls = held.calls;
      if (nativeCalls.length && typeof onNativeCalls === "function") onNativeCalls(nativeCalls);
      try {
        parsed = upstreamIsSSE ? parseAnthropicSSE(raw) : extractResponseJson(JSON.parse(raw || "{}"));
      } catch {
        /* best-effort */
      }
    } else if (namespacesExpanded.length && !upstreamIsSSE) {
      const text = buffered !== null ? buffered : await upstream.text().catch(() => "");
      let body = text;
      try {
        body = JSON.stringify(restoreNamespaces(JSON.parse(text), namespaceAliases));
      } catch {
        /* not JSON: hand it on as it came */
      }
      res.writeHead(upstream.status, resHeaders);
      res.end(body);
      raw = body;
      try {
        parsed = extractResponseJson(JSON.parse(raw || "{}"));
      } catch {
        /* best-effort */
      }
    } else if (buffered !== null) {
      res.writeHead(upstream.status, resHeaders);
      res.end(buffered);
      raw = buffered;
      try {
        parsed = extractResponseJson(JSON.parse(raw || "{}"));
      } catch {
        /* best-effort */
      }
    } else {
      res.writeHead(upstream.status, resHeaders);
      const ping = wire.id === "anthropic-messages" ? SSE_PING : SSE_COMMENT_PING;
      raw = await streamAndCollect(upstream, res, namespacesExpanded.length ? namespaceRestorer(namespaceAliases) : null, upstreamIsSSE, ping);
      try {
        parsed = upstreamIsSSE ? parseAnthropicSSE(raw) : extractResponseJson(JSON.parse(raw || "{}"));
      } catch {
        /* best-effort */
      }
    }

    const durationMs = Date.now() - started;
    const decision = upstream.status < 400 ? "allow" : "unknown";
    const gpu = gpuBlock(gpuStart, onLocalGpu ? sampleGpu() : null, durationMs);

    emitLlmRequest({
      identity, seq,
      model: servedModel,
      requestedModel: reqInfo.model, endpoint: url.split("?")[0],
      stream: reqInfo.stream, messages: reqInfo.messages,
      promptChars: reqInfo.promptText.length, decision,
      result: {
        status: upstream.status, durationMs,
        promptTokens: parsed.promptTokens, completionTokens: parsed.completionTokens,
        cacheReadTokens: parsed.cacheReadTokens ?? null, cacheCreationTokens: parsed.cacheCreationTokens ?? null,
        completionChars: parsed.completionText.length, stopReason: parsed.stopReason,
        toolUseIds: parsed.toolUseIds,
      },
      routing: routed, trace, gpu,
      lineage: requestLineage(),
      toolsRemoved, serverSideRemoved, fieldsRemoved, betasRemoved, headersDropped, ungovernedToolUses: ungovernedUses,
      namespacesExpanded,
      retryOfTurn: retryOf,
      providerRefusal,
      release: placed.release,
      content: capture
        ? { input: contentText(lastMessageText(reqBody), capture), output: contentText(parsed.completionText, capture) }
        : null,
    });
    for (const call of nativeCalls) theSink.emit(buildLlmNativeCall(identity, trace, call, requestLineage(), seq));
  }

  /** A response held from its first tool call, each native call judged
   *  (native_hold.js): streamed, or a whole message. What Claude Code got,
   *  and the verdicts. */
  async function holdNative(upstream, res, sse) {
    if (sse) {
      const held = await nativeHold.relaySse(bodyChunks(upstream), (text) => res.write(text));
      res.end();
      return held;
    }
    const held = await holdMessage(await upstream.text().catch(() => ""));
    res.end(held.raw);
    return held;
  }

  /** A whole message's text, held: what Claude Code gets, and the verdicts. */
  async function holdMessage(text) {
    let message = null;
    try {
      message = JSON.parse(text);
    } catch {
      /* not a message: as it came */
    }
    if (!message || !Array.isArray(message.content)) return { raw: text, calls: [] };
    const held = await nativeHold.relayJson(message);
    return { raw: JSON.stringify(held.message), calls: held.calls };
  }

  // A harness retries a refused request by sending the same bytes again: in
  // the same turn it gets the same answer and no second row. Another URL, its
  // query included, or any other body, if only its model or tools differ, is
  // recorded.
  const refusedRecorded = new Set();
  const REFUSED_KEPT = 64;
  function refusalRecorded(turn, method, url, bodyBuf) {
    const digest = createHash("sha256").update(bodyBuf).digest("hex");
    const key = `${turn}\0${method}\0${url}\0${digest}`;
    if (refusedRecorded.has(key)) return true;
    refusedRecorded.add(key);
    if (refusedRecorded.size > REFUSED_KEPT) refusedRecorded.delete(refusedRecorded.values().next().value);
    return false;
  }

  // Lemonade's admin API (pull, delete, load, unload, install) would act on the
  // host for the harness, and another API's model call would go up unstripped
  // and unrecorded.
  async function refuseOffChannel(req, res, url, bodyBuf, message) {
    await ensureStarted();
    const endpoint = url.split("?")[0];
    const trace = traceState.ensure();
    if (!refusalRecorded(trace.turn, req.method, url, bodyBuf)) emitLlmRequest({
      identity, seq: identity.nextSeq(),
      model: "unknown", endpoint, stream: false,
      messages: null, promptChars: null, decision: "block",
      result: { status: 404, durationMs: 0 },
      routing: { enabled: false, reachable: false, tier: "local", upstream: null },
      trace, gpu: null, lineage: requestLineage(),
    });
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({
      type: "error",
      error: { type: "not_found_error", message },
    }));
  }

  // `rewriter` ({ push(text), end() }, responses.js namespaceRestorer) hands
  // back what to write in place of what came.
  // A local model can think for minutes and send nothing meanwhile (Lemonade
  // drops Qwen3's thinking from the stream), and the harness gives up on a
  // silent stream and sends the request again. Pings go only between events
  // and never into what is recorded.
  function sseKeepalive(res, ping = SSE_PING) {
    if (!cfg.ssePingMs) return NO_KEEPALIVE;
    let between = true;
    let tail = "";
    let timer = null;
    const arm = () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (between && !res.writableEnded) res.write(ping);
        arm();
      }, cfg.ssePingMs);
    };
    arm();
    return {
      // An event's blank line can end across two reads.
      sent(buf) {
        tail = (tail + buf.subarray(-4).toString("latin1")).slice(-4);
        between = tail.endsWith("\n\n") || tail.endsWith("\r\n\r\n");
        arm();
      },
      stop() {
        clearTimeout(timer);
      },
    };
  }

  async function streamAndCollect(upstream, res, rewriter = null, sse = false, ping = SSE_PING) {
    const chunks = [];
    if (!upstream.body) {
      let txt = await upstream.text().catch(() => "");
      if (rewriter) txt = rewriter.push(txt) + rewriter.end();
      if (txt) res.write(txt);
      res.end();
      return txt;
    }
    const reader = upstream.body.getReader();
    const decoder = rewriter ? new TextDecoder() : null;
    const keepalive = sse ? sseKeepalive(res, ping) : NO_KEEPALIVE;
    const send = (out) => {
      if (!out) return;
      const buf = Buffer.from(out);
      chunks.push(buf);
      res.write(buf);
      keepalive.sent(buf);
    };
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (rewriter) send(rewriter.push(decoder.decode(value, { stream: true })));
        else send(Buffer.from(value));
      }
    } catch {
      /* client/upstream hangup: end with what we have */
    }
    if (rewriter) send(rewriter.push(decoder.decode()) + rewriter.end());
    keepalive.stop();
    res.end();
    return Buffer.concat(chunks).toString("utf8");
  }

  async function proxyPassthrough(req, res, url, bodyBuf) {
    try {
      const upstream = await upstreamFetch(`${cfg.upstream}${url}`, {
        method: req.method,
        headers: forwardReqHeaders(req, LEMONADE_REQ).headers,
        body: req.method === "GET" || req.method === "HEAD" ? undefined : bodyBuf.length ? bodyBuf : undefined,
      });
      const resHeaders = {};
      upstream.headers.forEach((v, k) => {
        if (!STRIP_RES.has(k.toLowerCase())) resHeaders[k] = v;
      });
      res.writeHead(upstream.status, resHeaders);
      await streamAndCollect(upstream, res);
    } catch (err) {
      res.writeHead(502, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: String(err) }));
    }
  }

  function shutdown() {
    if (identity.end()) {
      theSink.emit(buildLlmSessionEnd(identity, sessionTrace, telemetry, requestLineage(), sessionStarted));
    }
    if (ownSink) theSink.close();
  }

  return {
    handle,
    ensureStarted,
    shutdown,
    cfg,
    identity,
    traceState,
    sessionTrace,
    sideRequest,
    sink: theSink,
    frontierReady,
    telemetry: () => ({ ...telemetry }),
    /** What reads tool results (ingressPosture); null when GAS_INGRESS is off. */
    ingressPosture: ingressPosture(ingress?.checks),
    /** Harness tool names whose results are the user's side from now on
     *  (a trusted outside server's tools, once the gateway has listed them). */
    trustTools: (names) => {
      for (const n of names) ingressCfg.workspaceTools.add(n);
    },
  };
}

/** An upstream response's body, chunk by chunk, until it ends or hangs up. */
async function* bodyChunks(upstream) {
  if (!upstream.body) {
    const text = await upstream.text().catch(() => "");
    if (text) yield text;
    return;
  }
  const reader = upstream.body.getReader();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return;
      yield value;
    }
  } catch {
    /* client or upstream hangup: what came is judged */
  }
}

// ── Standalone default instance (two-process inference plane) ──
// Instantiated ONLY when THIS file is the entrypoint; importing this module for
// createInferenceProxy (the unified gateway, whose own file also ends in
// "server.js") has no side effects.
function invokedAsMain() {
  try {
    return process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href;
  } catch {
    return false;
  }
}
if (invokedAsMain()) {
  let profile;
  try {
    profile = gasProfile();
    enforceLayout({ env: process.env, component: "lemonade-proxy", userOnly: true });
  } catch (e) {
    console.error(e.message || e);
    process.exit(2);
  }
  if (sessionEnabled(process.env)) {
    process.stderr.write(
      "[lemonade-proxy] DEFENSECLAW_SESSION=on needs the unified gateway (gateway/unified_server.js): the session's events come from both planes\n",
    );
    process.exit(2);
  }
  const _default = createInferenceProxy({
    catalog: loadPinnedCatalog(process.env, { log: (...a) => console.error("[lemon-proxy]", ...a) }),
  });
  if (_default.ingressPosture?.note) process.stderr.write(`[lemonade-proxy] ${_default.ingressPosture.note}\n`);
  const server = http.createServer((req, res) => {
    _default.handle(req, res).catch((err) => {
      if (!res.headersSent) res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: String(err) }));
    });
  });
  const shutdown = () => {
    _default.shutdown();
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 1000).unref();
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
  server.listen(_default.cfg.port, "127.0.0.1", () => {
    const bound = server.address().port;
    const c = _default.cfg;
    const routerDesc = c.routerEnabled
      ? `on(${c.routerUrl} -> frontier ${c.frontierModel}@${c.frontierUpstream}${_default.frontierReady ? "" : " NO-KEY"})`
      : "off";
    process.stderr.write(
      `[lemonade-proxy] listening on http://127.0.0.1:${bound} -> ${c.upstream} ` +
        `(audit_db=${c.auditDb}, profile=${profile}, router=${routerDesc}, force_frontier=${c.forceFrontier}, ` +
        `classify=${c.routerClassifyInput}, translate_local=${c.translateLocal}, session=${_default.identity.session})\n`,
    );
    process.stdout.write(`LEMON_PROXY_URL=http://127.0.0.1:${bound}\n`);
  });
}

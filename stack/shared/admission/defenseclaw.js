// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Cisco DefenseClaw as an admission engine: a client for its gateway.
//
// Two deployments use it. As one of the connector's policy engines
// (GAS_POLICY_ENGINES names it by default, beside the AMD rules) its verdict
// judges every `run` call, and the connector enforces the stricter verdict
// before the broker commits the call and before AXIS runs it. Behind the optional Claude Code
// hook it only logs. Either way the client takes DefenseClaw's word as given:
// there is no client-side escalation of severities. A third caller,
// shared/admit_consult.js, asks it about each user turn's prompt
// (evaluatePrompt) before the catalog admit.
//
// What DefenseClaw is asked. Every `run` call is a shell command, so it is
// presented as Claude Code's Bash tool. DefenseClaw 1.x blocks a tool call
// only on a proof over the parsed command from a connector that can block
// before the tool runs; its Claude Code PreToolUse route is such a connector,
// the generic /api/v1/inspect/tool is not, and there ordinary sensitive reads
// stay advisory. So the default route is the PreToolUse one, under the
// harness's tool_use_id when there is one. `route: "inspect"` keeps the
// generic route. A call to one of the gateway's file tools is presented as
// the Claude Code tool it stands for (Read, Write, Edit, Glob or Grep), with
// its arguments in that tool's shape, so DefenseClaw's rules for those tools
// judge the path and the content rather than a shell string.
//
// `route: "agent-gateway"` is DefenseClaw 1.0.6's route for gateways that run
// agents through their own tools (connectors.agent_gateway, off by default):
// each call is a `pre_tool` event for GAS's own `run`, as a shell command, with
// the work's root lease as `root_session_id`. When the kernel named the
// session's user (identity.user_source "kernel", the gateway's session door),
// the event also names that uid in `acting_for`: the person GAS acts for. A
// per-user DefenseClaw ignores it and audits that it did; on a managed device
// whose signed policy lists the gateway's account as a trusted connector, it
// selects the person's profile, and DefenseClaw refuses that account's calls
// without it. A principal GAS only asserts (env, os) is never sent. `socketPath`
// sends over DefenseClaw's managed hook socket, where the kernel names the
// caller and no token is used.
//
// What is taken from the answer. `raw_action` is DefenseClaw's judgement before
// its own observe mode downgraded it to `action: allow`, so the verdict uses
// it. The rule ids and titles are kept, and the gateway's evaluation id, which
// joins the record to DefenseClaw's own audit. So are, on the hook route, the
// agent identity (agt-) and session instance (ais-) DefenseClaw derived for
// the call (1.0.6 and later), which its audit rows and telemetry carry as
// defenseclaw.agent.identity.id and defenseclaw.agent.instance_id; only ids of
// their documented shape are kept. DefenseClaw's `reason` and each finding's
// `evidence` are dropped, because they describe the command and the verdict
// is persisted.
//
// Which policy judged. The policy digest is the gateway's configuration
// content hash from /health (`provenance.content_hash`, which a managed
// gateway shows only to a caller with the token): the configuration pins the
// rule pack by digest, so the hash names the rules too. The verdict carries no
// hash of its own, so /health is read again after each verdict and the digest
// is recorded only when that read and the one before the verdict agree: a
// restart with another configuration in between is attributed to neither.
//
// A stateful session (DEFENSECLAW_SESSION=on, shared/admission/session.js)
// also sends the session's lifecycle through hook(): SessionStart, each user
// turn, how each run ended, each turn's end and SessionEnd. DefenseClaw keeps
// its attack chains, correlation and turn context on these; with only the
// PreToolUse that evaluate() sends, they stay idle. With DEFENSECLAW_SESSION off
// GAS sends only the requests it sent before.
//
// Which of GAS's ids DefenseClaw's record carries. A request made in a turn
// names that turn's trace as a W3C traceparent, and SessionStart and
// SessionEnd the session's: DefenseClaw puts the trace id of a loopback caller
// on its audit record, so its rows and GAS's share trace_id. A request on the
// hook route also names the work as root_session_id, its root lease
// (campaign_id), and a subagent's session the session that started it as
// parent_session_id. DefenseClaw resolves that against the sessions it has
// seen: it files the subagent's own agent under the parent session's agent,
// one level down, and keeps the subagent's chains under its own session id.
// Its rules read none of these.
//
// How long GAS waits. A request on the hook route names, in
// X-DefenseClaw-Hook-Answer-Within-Ms, the time left of timeoutMs when it is
// sent. DefenseClaw (1.0.6 and later) holds a PreToolUse's answer for its LLM
// judge only that long, less its own margin and up to its own cap, then
// answers with the rules' verdict. Without the header it holds the answer for
// 2 s, however long the caller waits.

import { randomBytes, randomUUID } from "node:crypto";
import { request } from "node:http";

import { ADMISSION_MODES, SEVERITIES, unreachableVerdict } from "./contract.js";

export const ENGINE_NAME = "defenseclaw";
export const ROUTES = Object.freeze(["claudecode-hook", "inspect", "agent-gateway"]);

const ROUTE_PATH = {
  "claudecode-hook": "/api/v1/claude-code/hook",
  inspect: "/api/v1/inspect/tool",
  "agent-gateway": "/api/v1/agent-gateway/hook",
};

/** Claude Code's file tools, which the gateway's file tools stand for. */
const FILE_TOOLS = new Set(["Read", "Write", "Edit", "Glob", "Grep"]);

const ANSWER_WITHIN_HEADER = "x-defenseclaw-hook-answer-within-ms";

/** Claude Code hook events a stateful session sends. DefenseClaw takes a run's
 *  outcome from the event's name: PostToolUse is success, PostToolUseFailure
 *  failure, PermissionDenied a refusal. */
export const LIFECYCLE_EVENTS = Object.freeze([
  "SessionStart",
  "UserPromptSubmit",
  "PreToolUse",
  "PostToolUse",
  "PostToolUseFailure",
  "PermissionDenied",
  "Stop",
  "SessionEnd",
]);
const TOOL_EVENTS = new Set(["PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied"]);

const TRACE_ID_RE = /^(?!0{32}$)[0-9a-f]{32}$/;
const SPAN_ID_RE = /^(?!0{16}$)[0-9a-f]{16}$/;
// DefenseClaw's are the prefix and 16 hex digits; a longer digest is kept too.
const AGENT_ID_RE = /^agt-[0-9a-f]{16,64}$/;
const INSTANCE_ID_RE = /^ais-[0-9a-f]{16,64}$/;

/** `value` when it is an id of DefenseClaw's shape, else null. */
function derivedId(value, shape) {
  return typeof value === "string" && shape.test(value) ? value : null;
}

/** The traceparent naming GAS's `trace` ({ trace_id, root_span_id? }), or null
 *  when it has no valid trace id. DefenseClaw's spans hang under the turn's
 *  root span; a trace without one (the session's) gets a span of its own. */
export function traceparent(trace) {
  const traceId = typeof trace?.trace_id === "string" ? trace.trace_id : "";
  if (!TRACE_ID_RE.test(traceId)) return null;
  const root = typeof trace.root_span_id === "string" ? trace.root_span_id : "";
  const span = SPAN_ID_RE.test(root) ? root : randomBytes(8).toString("hex");
  return `00-${traceId}-${span}-01`;
}

/** The person a call is made for, as DefenseClaw's acting_for: only a uid the kernel named. */
export function actingFor(identity) {
  if (identity?.user_source !== "kernel" || !Number.isInteger(identity.uid) || identity.uid < 0) return null;
  return { user: String(identity.uid) };
}

/** A fetch for the few calls this client makes, over a unix socket. */
export function unixSocketFetch(socketPath) {
  return (url, { method = "GET", headers = {}, body, signal } = {}) =>
    new Promise((resolve, reject) => {
      const u = new URL(url);
      const req = request({ socketPath, method, path: `${u.pathname}${u.search}`, headers }, (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("error", reject);
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          resolve({
            ok: res.statusCode >= 200 && res.statusCode < 300,
            status: res.statusCode,
            text: async () => text,
            json: async () => JSON.parse(text),
          });
        });
      });
      req.on("error", reject);
      if (signal?.aborted) req.destroy(new Error("aborted"));
      else signal?.addEventListener("abort", () => req.destroy(new Error("aborted")), { once: true });
      req.end(body);
    });
}

/** True when a request to `url` would carry the gateway token unencrypted to
 *  another machine: plain http to anything but loopback. */
export function tokenInTheClear(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  const loopback = u.hostname === "localhost" || u.hostname === "[::1]" || /^127(\.\d{1,3}){3}$/.test(u.hostname);
  return u.protocol === "http:" && !loopback;
}

const DECISION_FOR = {
  block: "refuse",
  confirm: "require_approval",
  alert: "admit",
  allow: "admit",
};

export class DefenseClawAdmission {
  #url;
  #token;
  #mode;
  #version;
  #timeoutMs;
  #fetch;
  #client;
  #connector;
  #route;
  #sessionId;
  #sessionHeader;
  #socketPath;
  #provenance = null;
  #ok = true;
  #lastError = null;

  /**
   * @param {{ url?: string, token?: string, mode?: "observe"|"enforce",
   *           version?: string|null, timeoutMs?: number, fetchImpl?: Function,
   *           clientName?: string, connector?: string|null,
   *           route?: "claudecode-hook"|"inspect"|"agent-gateway",
   *           socketPath?: string|null }} opts
   *   `connector` names a DefenseClaw connector whose scoped hook token is in
   *   use; DefenseClaw accepts such a token on the inspect route only over
   *   loopback and only with that name in X-DefenseClaw-Connector.
   *   `version` is recorded as given; without it the gateway's own
   *   binary_version is. `sessionId` is sent as X-DefenseClaw-Session-Id on
   *   every request: the inspect route reads the session only from that
   *   header, never from the body. Without one, `sessionHeader` sends each
   *   request's own session_id there. `socketPath` is the managed hook
   *   socket: `url` and `token` are then not used.
   */
  constructor({
    url = "http://127.0.0.1:18970",
    token = "",
    mode = "observe",
    version = null,
    timeoutMs = 2000,
    fetchImpl = null,
    clientName = "deskside-admission",
    connector = null,
    route = "claudecode-hook",
    sessionId = null,
    sessionHeader = false,
    socketPath = null,
  } = {}) {
    if (!ADMISSION_MODES.includes(mode)) throw new Error(`admission mode must be observe|enforce, got ${mode}`);
    if (!ROUTES.includes(route)) throw new Error(`DefenseClaw route must be ${ROUTES.join("|")}, got ${route}`);
    this.#socketPath = socketPath || null;
    this.#url = this.#socketPath ? "http://localhost" : String(url).replace(/\/+$/, "");
    this.#token = this.#socketPath ? "" : token;
    this.#mode = mode;
    this.#version = version;
    this.#timeoutMs = timeoutMs;
    this.#fetch = fetchImpl ?? (this.#socketPath ? unixSocketFetch(this.#socketPath) : globalThis.fetch);
    this.#client = clientName;
    this.#connector = connector;
    this.#route = route;
    this.#sessionId = sessionId;
    this.#sessionHeader = sessionHeader;
  }

  health() {
    const at = this.#socketPath ? `unix:${this.#socketPath}` : this.#url;
    return { ok: this.#ok, target: `${at}${ROUTE_PATH[this.#route]}`, lastError: this.#lastError };
  }

  async evaluate(call) {
    return this.#judge(this.#route, this.#requestBody(call), call?.trace);
  }

  /** A user turn's prompt, before the catalog admit (shared/admit_consult.js).
   *  Always on the generic route, as a message: the PreToolUse route judges
   *  tool calls only. */
  async evaluatePrompt({ text, identity = null, trace = null } = {}) {
    const body = { tool: "message", content: String(text || ""), direction: "prompt" };
    if (identity?.session) body.session_id = identity.session;
    return this.#judge("inspect", body, trace);
  }

  /** One lifecycle event of a stateful session (LIFECYCLE_EVENTS), always on
   *  the Claude Code hook route: the generic inspect route keeps no session.
   *  Returns the admission contract's verdict, so a caller can act on a
   *  finding about a run's result as it acts on one about its command. */
  async hook(event, fields = {}) {
    if (!LIFECYCLE_EVENTS.includes(event)) throw new Error(`not a DefenseClaw lifecycle event: ${event}`);
    return this.#judge("claudecode-hook", this.#hookBody(event, fields), fields.trace);
  }

  async #judge(route, body, trace = null) {
    const started = performance.now();
    const unreachable = (reason) => {
      this.#ok = false;
      this.#lastError = reason;
      return unreachableVerdict({
        name: ENGINE_NAME,
        version: this.#version ?? this.#provenance?.version ?? null,
        mode: this.#mode,
        reason,
        latencyMs: performance.now() - started,
      });
    };
    if (!this.#token && !this.#socketPath) return unreachable("no DefenseClaw gateway token configured");

    const headers = {
      "content-type": "application/json",
      "x-defenseclaw-client": this.#client,
    };
    if (this.#token) headers.authorization = `Bearer ${this.#token}`;
    if (this.#connector) headers["x-defenseclaw-connector"] = this.#connector;
    const session = this.#sessionId || (this.#sessionHeader && typeof body.session_id === "string" ? body.session_id : null);
    if (session) headers["x-defenseclaw-session-id"] = session;
    const parent = traceparent(trace);
    if (parent) headers.traceparent = parent;

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.#timeoutMs);
    const deadline = performance.now() + this.#timeoutMs;
    let res;
    let text;
    let before;
    let after;
    try {
      before = this.#provenance ?? (await this.#readProvenance(ctrl.signal));
      // At least 1: DefenseClaw ignores 0 and would wait its 2 s default.
      if (route === "claudecode-hook") {
        headers[ANSWER_WITHIN_HEADER] = String(Math.max(1, Math.floor(deadline - performance.now())));
      }
      res = await this.#fetch(`${this.#url}${ROUTE_PATH[route]}`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        signal: ctrl.signal,
      });
      text = await res.text();
      after = await this.#readProvenance(ctrl.signal);
      this.#provenance = after;
    } catch (e) {
      return unreachable(
        ctrl.signal.aborted
          ? `DefenseClaw did not answer within ${this.#timeoutMs} ms`
          : `DefenseClaw unreachable: ${e.message || e}`,
      );
    } finally {
      clearTimeout(timer);
    }
    if (!res.ok) {
      // The agent-gateway route refuses a principal it will not take (acting_for_required,
      // acting_for_not_allowed, ...) with 403 and action block: a deny, not an outage.
      const refusal = route === "agent-gateway" && res.status === 403 ? blockReason(text) : null;
      if (!refusal) return unreachable(`DefenseClaw ${route} returned HTTP ${res.status}`);
      this.#ok = true;
      this.#lastError = null;
      return {
        decision: "refuse",
        reachable: true,
        reason: `DefenseClaw refused the call: ${refusal}`,
        policyDigest: before && after && before.digest === after.digest ? after.digest : null,
        engine: {
          name: ENGINE_NAME,
          version: this.#version ?? after?.version ?? null,
          mode: this.#mode,
          severity: "NONE",
          ruleIds: [],
          latencyMs: performance.now() - started,
          evaluationId: null,
        },
      };
    }

    let v;
    try {
      v = JSON.parse(text);
    } catch {
      return unreachable("DefenseClaw returned a verdict that is not JSON");
    }
    const judged = String(v.raw_action || v.action || "").toLowerCase();
    const decision = DECISION_FOR[judged];
    if (!decision) return unreachable(`DefenseClaw returned an unknown action ${JSON.stringify(judged)}`);

    const findings = parseFindings(v);
    const severity = SEVERITIES.includes(String(v.severity).toUpperCase())
      ? String(v.severity).toUpperCase()
      : "NONE";
    this.#ok = true;
    this.#lastError = null;
    return {
      decision,
      reachable: true,
      reason:
        decision === "admit" || findings.length === 0
          ? null
          : `${findings[0].id}: ${findings[0].title}`,
      policyDigest: before && after && before.digest === after.digest ? after.digest : null,
      engine: {
        name: ENGINE_NAME,
        version: this.#version ?? after?.version ?? null,
        mode: this.#mode,
        severity,
        ruleIds: findings.map((f) => f.id),
        latencyMs: performance.now() - started,
        evaluationId: typeof v.evaluation_id === "string" ? v.evaluation_id : null,
        agentIdentityId: derivedId(v.agent_identity_id, AGENT_ID_RE),
        agentInstanceId: derivedId(v.agent_instance_id, INSTANCE_ID_RE),
      },
    };
  }

  async close() {}

  #requestBody(call) {
    const session = call?.identity?.session;
    const file = FILE_TOOLS.has(call?.tool) && call.input !== null && typeof call.input === "object";
    const tool = file ? call.tool : "Bash";
    const input = file ? call.input : { command: typeof call?.command === "string" ? call.command : "" };
    if (this.#route === "inspect") {
      const body = { tool, args: input };
      if (session) body.session_id = session;
      return body;
    }
    if (this.#route === "agent-gateway") {
      // The route's closed contract (schemas/connectors/agent-gateway-hook.json): nothing else may be sent.
      const body = {
        event: "pre_tool",
        session_id: session || `axis-${randomUUID()}`,
        tool_use_id: call?.toolUseId || `axis-${randomUUID()}`,
        tool: { name: "run", kind: "shell", input: { command: typeof call?.command === "string" ? call.command : "" } },
      };
      if (call?.cwd) body.cwd = call.cwd;
      const person = actingFor(call?.identity);
      if (person) body.acting_for = person;
      const root = call?.lineage?.campaign_id;
      if (typeof root === "string" && root) body.root_session_id = root;
      return body;
    }
    const body = {
      hook_event_name: "PreToolUse",
      tool_name: tool,
      tool_input: input,
      tool_use_id: call?.toolUseId || `axis-${randomUUID()}`,
    };
    if (session) body.session_id = session;
    const root = call?.lineage?.campaign_id;
    if (typeof root === "string" && root) body.root_session_id = root;
    const parent = call?.lineage?.parent_session;
    if (typeof parent === "string" && parent && parent !== session) body.parent_session_id = parent;
    if (call?.cwd) body.cwd = call.cwd;
    return body;
  }

  /** A lifecycle event's body. A run is presented as Claude Code's Bash tool,
   *  and a file tool call as the Claude Code tool it stands for with its
   *  arguments, as evaluate() presents them, so DefenseClaw pairs the two by
   *  tool_use_id. `root` is the work's root lease, `parent` the session that
   *  started a subagent's session; `trace` goes in the traceparent header. */
  #hookBody(event, { session = null, root = null, parent = null, toolUseId = null, command = "", tool = null, input = null, cwd = null, prompt = "", toolResponse, error } = {}) {
    const body = { hook_event_name: event };
    if (session) body.session_id = session;
    if (root) body.root_session_id = String(root);
    if (parent && parent !== session) body.parent_session_id = String(parent);
    if (cwd) body.cwd = cwd;
    if (event === "UserPromptSubmit") body.prompt = String(prompt ?? "");
    if (TOOL_EVENTS.has(event)) {
      const file = FILE_TOOLS.has(tool) && input !== null && typeof input === "object";
      body.tool_name = file ? tool : "Bash";
      body.tool_input = file ? input : { command: String(command ?? "") };
      body.tool_use_id = toolUseId || `axis-${randomUUID()}`;
      if (toolResponse !== undefined) body.tool_response = toolResponse;
      if (error) body.error = String(error);
    }
    return body;
  }

  /** The gateway's configuration hash and version, or null. Never throws:
   *  without it a verdict still stands, with policyDigest null. */
  async #readProvenance(signal) {
    try {
      const headers = { "x-defenseclaw-client": this.#client };
      if (this.#token) headers.authorization = `Bearer ${this.#token}`;
      const res = await this.#fetch(`${this.#url}/health`, { headers, signal });
      const p = res.ok ? (await res.json())?.provenance : null;
      const hash = typeof p?.content_hash === "string" && /^[0-9a-f]{64}$/.test(p.content_hash) ? p.content_hash : null;
      return hash
        ? { digest: `sha256:${hash}`, version: typeof p.binary_version === "string" ? p.binary_version : null }
        : null;
    } catch {
      return null;
    }
  }
}

/** The reason of a refusal answered as `{ action: "block", reason }`, or null. */
function blockReason(text) {
  try {
    const v = JSON.parse(text);
    return String(v?.action || "").toLowerCase() === "block" && typeof v.reason === "string" && v.reason
      ? v.reason.slice(0, 128)
      : null;
  } catch {
    return null;
  }
}

/** Rule ids and titles from a verdict: the structured findings when present,
 *  else the "RULE-ID:title" strings, else bare rule ids. Evidence is never read. */
function parseFindings(v) {
  if (Array.isArray(v.detailed_findings) && v.detailed_findings.length) {
    return v.detailed_findings
      .filter((f) => typeof f?.rule_id === "string")
      .map((f) => ({ id: f.rule_id, title: typeof f.title === "string" ? f.title : f.rule_id }));
  }
  if (Array.isArray(v.findings) && v.findings.length) {
    return v.findings
      .filter((f) => typeof f === "string")
      .map((f) => {
        const at = f.indexOf(":");
        return at === -1 ? { id: f, title: f } : { id: f.slice(0, at), title: f.slice(at + 1) };
      });
  }
  if (Array.isArray(v.rule_ids)) {
    return v.rule_ids.filter((id) => typeof id === "string").map((id) => ({ id, title: id }));
  }
  return [];
}

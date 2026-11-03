// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Cisco DefenseClaw as an admission engine: a client for its gateway.
//
// Two deployments use it. As the connector's policy authority
// (GAS_POLICY_AUTHORITY=defenseclaw, the default) its verdict is the policy
// decision for every `run` call, and the connector enforces it before the
// broker commits the call and before AXIS runs it. Behind the optional Claude Code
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
// generic route.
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
// joins the record to DefenseClaw's own audit. DefenseClaw's `reason` and each
// finding's `evidence` are dropped, because they describe the command and the
// verdict is persisted.
//
// Which policy judged. The policy digest is the gateway's configuration
// content hash from /health (`provenance.content_hash`, which a managed
// gateway shows only to a caller with the token): the configuration pins the
// rule pack by digest, so the hash names the rules too. The verdict carries no
// hash of its own, so /health is read again after each verdict and the digest
// is recorded only when that read and the one before the verdict agree: a
// restart with another configuration in between is attributed to neither.

import { randomUUID } from "node:crypto";
import { request } from "node:http";

import { ADMISSION_MODES, SEVERITIES, unreachableVerdict } from "./contract.js";

export const ENGINE_NAME = "defenseclaw";
export const ROUTES = Object.freeze(["claudecode-hook", "inspect", "agent-gateway"]);

const ROUTE_PATH = {
  "claudecode-hook": "/api/v1/claude-code/hook",
  inspect: "/api/v1/inspect/tool",
  "agent-gateway": "/api/v1/agent-gateway/hook",
};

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
   *   binary_version is. `socketPath` is the managed hook socket: `url` and
   *   `token` are then not used.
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
  }

  health() {
    const at = this.#socketPath ? `unix:${this.#socketPath}` : this.#url;
    return { ok: this.#ok, target: `${at}${ROUTE_PATH[this.#route]}`, lastError: this.#lastError };
  }

  async evaluate(call) {
    return this.#judge(this.#route, this.#requestBody(call));
  }

  /** A user turn's prompt, before the catalog admit (shared/admit_consult.js).
   *  Always on the generic route, as a message: the PreToolUse route judges
   *  tool calls only. */
  async evaluatePrompt({ text, identity = null } = {}) {
    const body = { tool: "message", content: String(text || ""), direction: "prompt" };
    if (identity?.session) body.session_id = identity.session;
    return this.#judge("inspect", body);
  }

  async #judge(route, body) {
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

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.#timeoutMs);
    let res;
    let text;
    let before;
    let after;
    try {
      before = this.#provenance ?? (await this.#readProvenance(ctrl.signal));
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
      },
    };
  }

  async close() {}

  #requestBody(call) {
    const command = typeof call?.command === "string" ? call.command : "";
    const session = call?.identity?.session;
    if (this.#route === "inspect") {
      const body = { tool: "Bash", args: { command } };
      if (session) body.session_id = session;
      return body;
    }
    if (this.#route === "agent-gateway") {
      // The route's closed contract (schemas/connectors/agent-gateway-hook.json): nothing else may be sent.
      const body = {
        event: "pre_tool",
        session_id: session || `axis-${randomUUID()}`,
        tool_use_id: call?.toolUseId || `axis-${randomUUID()}`,
        tool: { name: "run", kind: "shell", input: { command } },
      };
      if (call?.cwd) body.cwd = call.cwd;
      const person = actingFor(call?.identity);
      if (person) body.acting_for = person;
      if (call?.root) body.root_session_id = call.root;
      return body;
    }
    const body = {
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      tool_input: { command },
      tool_use_id: call?.toolUseId || `axis-${randomUUID()}`,
    };
    if (session) body.session_id = session;
    if (call?.cwd) body.cwd = call.cwd;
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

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
//
// How long GAS waits. A request on the hook route names, in
// X-DefenseClaw-Hook-Answer-Within-Ms, the time left of timeoutMs when it is
// sent. DefenseClaw (1.0.6 and later) holds a PreToolUse's answer for its LLM
// judge only that long, less its own margin and up to its own cap, then
// answers with the rules' verdict. Without the header it holds the answer for
// 2 s, however long the caller waits.

import { randomUUID } from "node:crypto";

import { ADMISSION_MODES, SEVERITIES, unreachableVerdict } from "./contract.js";

export const ENGINE_NAME = "defenseclaw";
export const ROUTES = Object.freeze(["claudecode-hook", "inspect"]);

const ROUTE_PATH = {
  "claudecode-hook": "/api/v1/claude-code/hook",
  inspect: "/api/v1/inspect/tool",
};

const ANSWER_WITHIN_HEADER = "x-defenseclaw-hook-answer-within-ms";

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
  #provenance = null;
  #ok = true;
  #lastError = null;

  /**
   * @param {{ url?: string, token?: string, mode?: "observe"|"enforce",
   *           version?: string|null, timeoutMs?: number, fetchImpl?: Function,
   *           clientName?: string, connector?: string|null,
   *           route?: "claudecode-hook"|"inspect" }} opts
   *   `connector` names a DefenseClaw connector whose scoped hook token is in
   *   use; DefenseClaw accepts such a token on the inspect route only over
   *   loopback and only with that name in X-DefenseClaw-Connector.
   *   `version` is recorded as given; without it the gateway's own
   *   binary_version is.
   */
  constructor({
    url = "http://127.0.0.1:18970",
    token = "",
    mode = "observe",
    version = null,
    timeoutMs = 2000,
    fetchImpl = globalThis.fetch,
    clientName = "deskside-admission",
    connector = null,
    route = "claudecode-hook",
  } = {}) {
    if (!ADMISSION_MODES.includes(mode)) throw new Error(`admission mode must be observe|enforce, got ${mode}`);
    if (!ROUTES.includes(route)) throw new Error(`DefenseClaw route must be ${ROUTES.join("|")}, got ${route}`);
    this.#url = String(url).replace(/\/+$/, "");
    this.#token = token;
    this.#mode = mode;
    this.#version = version;
    this.#timeoutMs = timeoutMs;
    this.#fetch = fetchImpl;
    this.#client = clientName;
    this.#connector = connector;
    this.#route = route;
  }

  health() {
    return { ok: this.#ok, target: `${this.#url}${ROUTE_PATH[this.#route]}`, lastError: this.#lastError };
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
    if (!this.#token) return unreachable("no DefenseClaw gateway token configured");

    const headers = {
      authorization: `Bearer ${this.#token}`,
      "content-type": "application/json",
      "x-defenseclaw-client": this.#client,
    };
    if (this.#connector) headers["x-defenseclaw-connector"] = this.#connector;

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
    if (!res.ok) return unreachable(`DefenseClaw ${route} returned HTTP ${res.status}`);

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
      const res = await this.#fetch(`${this.#url}/health`, {
        headers: { authorization: `Bearer ${this.#token}`, "x-defenseclaw-client": this.#client },
        signal,
      });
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

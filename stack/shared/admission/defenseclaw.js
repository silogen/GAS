// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Cisco DefenseClaw as an admission engine: a client for its gateway's
// POST /api/v1/inspect/tool.
//
// In this deployment it runs only behind the optional Claude Code PreToolUse
// hook, which logs its verdicts to a separate Splunk index; the connector's own
// admission is the AMD engine, and AXIS still decides what an admitted command
// can touch. So this client never enforces, and it takes DefenseClaw's word as
// given: there is no client-side escalation of severities, because two engines
// that both believe they decide will eventually disagree.
//
// What DefenseClaw is asked. Every `run` call is a shell command, so it is
// inspected as tool "Bash" with args {command}. DefenseClaw's structured shell
// rules key on shell tool names: against 0.8.10 the same download-and-exec
// command scores confidence 0.9975 as "Bash" and 0.76 as "run".
//
// What is taken from the answer. `raw_action` is DefenseClaw's judgement before
// its own observe mode downgraded it to `action: allow`, so the verdict uses
// it. The rule ids and titles are kept; DefenseClaw's `reason` and each
// finding's `evidence` are dropped, because they describe the command and the
// verdict is persisted.

import { ADMISSION_MODES, SEVERITIES, unreachableVerdict } from "./contract.js";

export const ENGINE_NAME = "defenseclaw";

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
  #ok = true;
  #lastError = null;

  /**
   * @param {{ url?: string, token?: string, mode?: "observe"|"enforce",
   *           version?: string|null, timeoutMs?: number, fetchImpl?: Function,
   *           clientName?: string, connector?: string|null }} opts
   *   `connector` names a DefenseClaw connector whose scoped hook token is in
   *   use; DefenseClaw accepts such a token on the inspect route only over
   *   loopback and only with that name in X-DefenseClaw-Connector.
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
  } = {}) {
    if (!ADMISSION_MODES.includes(mode)) throw new Error(`admission mode must be observe|enforce, got ${mode}`);
    this.#url = String(url).replace(/\/+$/, "");
    this.#token = token;
    this.#mode = mode;
    this.#version = version;
    this.#timeoutMs = timeoutMs;
    this.#fetch = fetchImpl;
    this.#client = clientName;
    this.#connector = connector;
  }

  health() {
    return { ok: this.#ok, target: `${this.#url}/api/v1/inspect/tool`, lastError: this.#lastError };
  }

  async evaluate(call) {
    const started = performance.now();
    const unreachable = (reason) => {
      this.#ok = false;
      this.#lastError = reason;
      return unreachableVerdict({
        name: ENGINE_NAME,
        version: this.#version,
        mode: this.#mode,
        reason,
        latencyMs: performance.now() - started,
      });
    };
    if (!this.#token) return unreachable("no DefenseClaw gateway token configured");

    const command = typeof call?.command === "string" ? call.command : "";
    const body = { tool: "Bash", args: { command } };
    if (call?.identity?.session) body.session_id = call.identity.session;
    const headers = {
      authorization: `Bearer ${this.#token}`,
      "content-type": "application/json",
      "x-defenseclaw-client": this.#client,
    };
    if (this.#connector) headers["x-defenseclaw-connector"] = this.#connector;

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.#timeoutMs);
    let res;
    let text;
    try {
      res = await this.#fetch(`${this.#url}/api/v1/inspect/tool`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        signal: ctrl.signal,
      });
      text = await res.text();
    } catch (e) {
      return unreachable(
        ctrl.signal.aborted
          ? `DefenseClaw did not answer within ${this.#timeoutMs} ms`
          : `DefenseClaw unreachable: ${e.message || e}`,
      );
    } finally {
      clearTimeout(timer);
    }
    if (!res.ok) return unreachable(`DefenseClaw inspect returned HTTP ${res.status}`);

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
      policyDigest: null,
      engine: {
        name: ENGINE_NAME,
        version: this.#version,
        mode: this.#mode,
        severity,
        ruleIds: findings.map((f) => f.id),
        latencyMs: performance.now() - started,
      },
    };
  }

  async close() {}
}

/** Rule ids and titles from a verdict: the structured findings when present,
 *  else the "RULE-ID:title" strings. Evidence is never read. */
function parseFindings(v) {
  if (Array.isArray(v.detailed_findings) && v.detailed_findings.length) {
    return v.detailed_findings
      .filter((f) => typeof f?.rule_id === "string")
      .map((f) => ({ id: f.rule_id, title: typeof f.title === "string" ? f.title : f.rule_id }));
  }
  if (Array.isArray(v.findings)) {
    return v.findings
      .filter((f) => typeof f === "string")
      .map((f) => {
        const at = f.indexOf(":");
        return at === -1 ? { id: f, title: f } : { id: f.slice(0, at), title: f.slice(at + 1) };
      });
  }
  return [];
}

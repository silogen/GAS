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
// there is no client-side escalation of severities.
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
// content hash from /health (`provenance.content_hash`): the configuration
// pins the rule pack by digest, so the hash names the rules too. It is read at
// most every PROVENANCE_TTL_MS, alongside a verdict request.

import { randomUUID } from "node:crypto";

import { ADMISSION_MODES, SEVERITIES, unreachableVerdict } from "./contract.js";

export const ENGINE_NAME = "defenseclaw";
export const ROUTES = Object.freeze(["claudecode-hook", "inspect"]);

const ROUTE_PATH = {
  "claudecode-hook": "/api/v1/claude-code/hook",
  inspect: "/api/v1/inspect/tool",
};

const PROVENANCE_TTL_MS = 30_000;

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
  #provenanceAt = -Infinity;
  #provenancePending = null;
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
    const provenance = this.#refreshProvenance(ctrl.signal);
    let res;
    let text;
    try {
      res = await this.#fetch(`${this.#url}${ROUTE_PATH[this.#route]}`, {
        method: "POST",
        headers,
        body: JSON.stringify(this.#requestBody(call)),
        signal: ctrl.signal,
      });
      text = await res.text();
      await provenance;
    } catch (e) {
      return unreachable(
        ctrl.signal.aborted
          ? `DefenseClaw did not answer within ${this.#timeoutMs} ms`
          : `DefenseClaw unreachable: ${e.message || e}`,
      );
    } finally {
      clearTimeout(timer);
    }
    if (!res.ok) return unreachable(`DefenseClaw ${this.#route} returned HTTP ${res.status}`);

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
      policyDigest: this.#provenance?.digest ?? null,
      engine: {
        name: ENGINE_NAME,
        version: this.#version ?? this.#provenance?.version ?? null,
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

  /** Keep the gateway's configuration hash and version current. Concurrent
   *  evaluations share one /health request, each waiting at most until its
   *  own signal aborts. Never throws: without it a verdict still stands, with
   *  policyDigest null. */
  #refreshProvenance(signal) {
    if (!this.#provenancePending && performance.now() - this.#provenanceAt >= PROVENANCE_TTL_MS) {
      this.#provenancePending = this.#readProvenance().finally(() => {
        this.#provenanceAt = performance.now();
        this.#provenancePending = null;
      });
    }
    const pending = this.#provenancePending;
    if (!pending || signal.aborted) return Promise.resolve();
    return new Promise((resolve) => {
      signal.addEventListener("abort", resolve, { once: true });
      pending.then(() => {
        signal.removeEventListener("abort", resolve);
        resolve();
      });
    });
  }

  async #readProvenance() {
    try {
      const res = await this.#fetch(`${this.#url}/health`, { signal: AbortSignal.timeout(this.#timeoutMs) });
      const p = res.ok ? (await res.json())?.provenance : null;
      const hash = typeof p?.content_hash === "string" && /^[0-9a-f]{64}$/.test(p.content_hash) ? p.content_hash : null;
      this.#provenance = hash
        ? { digest: `sha256:${hash}`, version: typeof p.binary_version === "string" ? p.binary_version : null }
        : null;
    } catch {
      this.#provenance = null;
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

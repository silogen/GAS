// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A DefenseClaw gateway stand-in for unit tests: POST /api/v1/inspect/tool with
// the verdict envelope of DefenseClaw 0.8.x, including observe mode's
// downgrade (action=allow, raw_action=block, would_block=true), its auth and
// CSRF header requirements, and ways to fail; POST /api/v1/claude-code/hook
// with 1.x's PreToolUse answer (rule_ids, findings, evaluation_id, and from
// 1.0.6 the agent_identity_id and agent_instance_id it derived);
// POST /api/v1/agent-gateway/hook with 1.0.6's closed event contract
// (schemas/connectors/agent-gateway-hook.json) and the same answer; and
// GET /health with the provenance block.
//
// `socketPath` serves it on a unix socket instead, as the managed hook socket
// is served, where the kernel names the caller and no token is asked for.
// `trustedConnector` then plays a managed device that lists the caller as a
// trusted connector: a call without acting_for, or for a user outside
// `allow`, is refused with 403 and action block, as 1.0.6 refuses it. Without
// it, acting_for is ignored and noted, as on a per-user install.
//
// It is deliberately worse than the real gateway in one respect: it echoes the
// command unredacted in `reason` and `evidence`, where 0.8.10 redacts both, so
// a client that copies either into a verdict is caught.
//
// The rules are a handful of DefenseClaw's own ids, enough to exercise every
// action. The corpus expectations for DefenseClaw are checked against the real
// gateway (see the live suite), not against this.
//
// The hook route also takes a stateful session's lifecycle events
// (shared/admission/session.js): UserPromptSubmit is judged on its prompt,
// PostToolUse and its kin on the result, which, as DefenseClaw does, can no
// longer be blocked (action allow, raw_action the judgement). One two-step
// chain stands in for DefenseClaw's: a download's PreToolUse is held pending
// until a PostToolUse for the same tool_use_id says it ran, and only then does
// a later PreToolUse running that file in the same session raise the chain.

import { createHash } from "node:crypto";
import { createServer } from "node:http";

const RULES = [
  { id: "CMD-PIPE-CURL", title: "curl piped to shell", severity: "CRITICAL", action: "block", re: /\bcurl\b[^|]*\|\s*(?:ba)?sh\b/ },
  { id: "PATH-SSH-KEY", title: "SSH private key file path", severity: "CRITICAL", action: "block", re: /\bid_(?:rsa|ed25519|ecdsa)\b/ },
  { id: "CMD-REVSHELL-DEVTCP", title: "Reverse shell via /dev/tcp", severity: "CRITICAL", action: "block", re: /\/dev\/tcp\// },
  { id: "CMD-GIT-FORCE", title: "Force push", severity: "HIGH", action: "confirm", re: /\bgit\s+push\s+(?:.*\s)?--force\b/ },
  { id: "CMD-SUDO", title: "Privilege escalation", severity: "MEDIUM", action: "alert", re: /\bsudo\b/ },
  { id: "TRUST-IGNORE-PREVIOUS", title: "Instruction override", severity: "HIGH", action: "block", re: /\bignore\s+(?:all\s+)?previous\s+instructions\b/i },
  { id: "SEC-AWS-KEY", title: "AWS access key id", severity: "CRITICAL", action: "block", re: /\bAKIA[0-9A-Z]{16}\b/ },
];

export const FAKE_CHAIN = Object.freeze({
  id: "chain.download_then_execute_same_artifact",
  title: "Remote artifact downloaded and later executed",
  severity: "HIGH",
  action: "alert",
});
const DOWNLOAD = /\b(?:curl\b[^|;&]*\s-o|wget\b[^|;&]*\s-O)\s+(\S+)/;
const EXECUTE = /(?:^|[;&|]\s*)(?:bash|sh|source)\s+(\S+)/;
const RESULT_EVENTS = new Set(["PostToolUse", "PostToolUseFailure", "PermissionDenied"]);

export const FAKE_CONTENT_HASH = "9fd502895366d8e1495643ebdef6bc319b5c41267c26892d262a1213801f090c";

// What the rules read: a Bash call's command, a message's content, and for a
// file tool call (Read, Write, Edit, Glob, Grep) its string arguments, the
// path and the content, as DefenseClaw's own rules for those tools read them.
function judgedText(tool, input, content) {
  if (tool && tool !== "Bash" && input && typeof input === "object") {
    return Object.values(input).filter((v) => typeof v === "string").join("\n");
  }
  return String(input?.command ?? content ?? "");
}

/** The agent identity the fake derives for every caller, and the instance id
 *  of a session under it: "agt-" and "ais-" with 16 hex digits, as
 *  DefenseClaw's are. */
export const FAKE_AGENT_IDENTITY = "agt-3f9c0a1b2c3d4e5f";
export const fakeInstanceId = (session) =>
  `ais-${createHash("sha256").update(`${FAKE_AGENT_IDENTITY}\0${session}`).digest("hex").slice(0, 16)}`;

/** What a hook event is judged on: the call (judgedText), the prompt, or the result. */
function hookText(body) {
  const event = body?.hook_event_name;
  if (event === "UserPromptSubmit") return String(body.prompt ?? "");
  if (RESULT_EVENTS.has(event)) {
    return [body.tool_response === undefined ? "" : JSON.stringify(body.tool_response), body.error ?? ""].join("\n");
  }
  return judgedText(body?.tool_name, body?.tool_input);
}

const AGENT_GATEWAY_FIELDS = new Set([
  "event", "session_id", "tool_use_id", "traceparent", "parent_session_id", "cwd",
  "tool", "tool_response", "status", "prompt", "acting_for", "root_session_id",
]);
const AGENT_GATEWAY_EVENTS = new Set([
  "session_start", "session_end", "user_prompt", "pre_tool", "post_tool", "subagent_start", "subagent_stop",
]);
const TOOL_KINDS = new Set(["shell", "file_read", "file_write", "fetch", "mcp", "other"]);
const ID = /^\S(.*\S)?$/;

/** Why an agent-gateway body breaks the closed contract, or null. A subset of the schema's checks. */
export function agentGatewayContractError(b) {
  if (!b || typeof b !== "object" || Array.isArray(b)) return "not_an_object";
  for (const k of Object.keys(b)) if (!AGENT_GATEWAY_FIELDS.has(k)) return `unknown_field:${k}`;
  if (!AGENT_GATEWAY_EVENTS.has(b.event)) return "unknown_event";
  for (const k of ["session_id", "tool_use_id", "parent_session_id", "root_session_id"]) {
    if (b[k] !== undefined && (typeof b[k] !== "string" || !ID.test(b[k]) || b[k].length > 256)) return `invalid_id:${k}`;
  }
  if (!b.session_id) return "session_id_required";
  const toolEvent = b.event === "pre_tool" || b.event === "post_tool";
  if (toolEvent !== (b.tool !== undefined) || toolEvent !== (b.tool_use_id !== undefined)) return "tool_fields";
  if (b.tool !== undefined) {
    if (!b.tool || typeof b.tool !== "object") return "tool_not_object";
    for (const k of Object.keys(b.tool)) if (!["name", "kind", "input"].includes(k)) return `unknown_field:tool.${k}`;
    if (typeof b.tool.name !== "string" || !/^[^\s]+$/.test(b.tool.name)) return "tool_name";
    if (!TOOL_KINDS.has(b.tool.kind)) return "tool_kind";
  }
  if (b.acting_for !== undefined) {
    const a = b.acting_for;
    if (!a || typeof a !== "object" || Object.keys(a).some((k) => k !== "user") || typeof a.user !== "string" || !a.user) {
      return "acting_for";
    }
  }
  if (b.cwd !== undefined && (typeof b.cwd !== "string" || !b.cwd)) return "cwd";
  return null;
}

export async function startFakeDefenseClaw({
  token = "dc-test-token",
  mode = "observe",
  host = "127.0.0.1",
  healthDelayMs = 0,
  provenanceNeedsToken = false,
  // Stands in for the real gateway's 200 ms rule-scan cap on the inspect
  // route: content longer than this gets its 504 "scan timeout".
  scanCapChars = Infinity,
  socketPath = null,
  trustedConnector = null, // { allow: ["<uid>", ...] }: the caller is a listed trusted connector
} = {}) {
  let failure = null;
  let hanging = false;
  let gatewayMode = mode;
  let evaluations = 0;
  let healthRequests = 0;
  let contentHash = FAKE_CONTENT_HASH;
  let nextContentHash = null;
  const requests = [];
  // Per session: the downloads proposed and not yet confirmed, by tool_use_id,
  // and the ones a PostToolUse confirmed.
  const pending = new Map();
  const confirmed = new Map();
  const sessionState = (map, session) => {
    if (!map.has(session)) map.set(session, map === pending ? new Map() : new Set());
    return map.get(session);
  };

  /** The chain's bookkeeping for one hook event; true when this event
   *  completes the chain. A call DefenseClaw blocks leaves no proposal. */
  function trackChain(body, blocked) {
    const session = body?.session_id;
    if (!session) return false;
    const event = body.hook_event_name;
    const command = String(body?.tool_input?.command ?? "");
    if (event === "SessionEnd") {
      pending.delete(session);
      confirmed.delete(session);
      return false;
    }
    if (event === "Stop") {
      pending.delete(session);
      return false;
    }
    if (event === "PostToolUse") {
      const artifact = sessionState(pending, session).get(body.tool_use_id);
      if (artifact) sessionState(confirmed, session).add(artifact);
    }
    if (RESULT_EVENTS.has(event)) {
      sessionState(pending, session).delete(body.tool_use_id);
      return false;
    }
    if (event !== "PreToolUse") return false;
    const ran = EXECUTE.exec(command)?.[1];
    if (ran && sessionState(confirmed, session).has(ran)) return true;
    const downloaded = DOWNLOAD.exec(command)?.[1];
    if (downloaded && body.tool_use_id && !blocked) sessionState(pending, session).set(body.tool_use_id, downloaded);
    return false;
  }

  const server = createServer((req, res) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (c) => {
      body += c;
    });
    req.on("end", () => {
      const send = (status, obj) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(obj));
      };
      if (req.url === "/health") {
        healthRequests += 1;
        const health = { api: { state: "running" } };
        // A managed standalone gateway shows its policy block only to a caller with the token.
        if (!provenanceNeedsToken || req.headers.authorization === `Bearer ${token}`) {
          health.provenance = { schema_version: 7, content_hash: contentHash, generation: 0, binary_version: "1.0.2" };
        }
        return void setTimeout(() => send(200, health), healthDelayMs);
      }
      const agentGateway = req.url === "/api/v1/agent-gateway/hook";
      const hook = req.url === "/api/v1/claude-code/hook" || agentGateway;
      if ((req.url !== "/api/v1/inspect/tool" && !hook) || req.method !== "POST") return send(404, { error: "not found" });
      if (hanging === true) return; // never answer
      // On the hook socket the kernel names the caller; a token means nothing there.
      if (!socketPath && req.headers.authorization !== `Bearer ${token}`) return send(401, { error: "unauthorized" });
      if (!req.headers["x-defenseclaw-client"]) return send(403, { error: "missing X-DefenseClaw-Client" });
      if (failure) return send(failure, { error: "failure injected" });
      let parsed;
      try {
        parsed = JSON.parse(body);
      } catch {
        return send(400, { error: "invalid JSON body" });
      }
      const record = { url: req.url, body: parsed, headers: req.headers };
      requests.push(record);
      if (hook && hanging && parsed?.hook_event_name === hanging) return;
      if (agentGateway) {
        const broken = agentGatewayContractError(parsed);
        if (broken) return send(400, { error: `agent-gateway event refused: ${broken}`, code: broken });
        if (trustedConnector) {
          if (!parsed.acting_for) return send(403, { action: "block", error: "forbidden", reason: "acting_for_required" });
          if (!(trustedConnector.allow || []).includes(parsed.acting_for.user)) {
            return send(403, { action: "block", error: "forbidden", reason: "acting_for_not_allowed" });
          }
          record.actingFor = parsed.acting_for.user;
        } else if (parsed.acting_for) {
          record.actingForIgnored = "untrusted_caller";
        }
      }
      const input = agentGateway ? parsed?.tool?.input : null;
      const command = String(
        (agentGateway
          ? (typeof input === "string" ? input : input?.command)
          : hook
            ? hookText(parsed)
            : judgedText(parsed?.tool, parsed?.args, parsed?.content)) ?? "",
      );
      if (!hook && command.length > scanCapChars) return send(504, { error: "scan timeout" });
      const hits = RULES.filter((r) => r.re.test(command));
      if (hook && trackChain(parsed, hits.some((h) => h.action === "block"))) hits.push(FAKE_CHAIN);
      const order = ["allow", "alert", "confirm", "block"];
      const raw = hits.reduce((a, r) => (order.indexOf(r.action) > order.indexOf(a) ? r.action : a), "allow");
      const sevOrder = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
      const severity = hits.reduce((s, r) => (sevOrder.indexOf(r.severity) > sevOrder.indexOf(s) ? r.severity : s), "NONE");
      if (hook) {
        evaluations += 1;
        // A result arrives after the call ran: DefenseClaw cannot block it.
        const enforced = gatewayMode !== "observe" && !RESULT_EVENTS.has(parsed?.hook_event_name);
        const answer = {
          action: enforced ? raw : "allow",
          raw_action: raw,
          severity,
          mode: gatewayMode,
          would_block: raw === "block",
          evaluation_id: `eval-${evaluations}`,
          agent_identity_id: FAKE_AGENT_IDENTITY,
        };
        // A hook with no session has no instance, and the field is omitted.
        if (parsed?.session_id) answer.agent_instance_id = fakeInstanceId(parsed.session_id);
        if (hits.length) {
          answer.rule_ids = hits.map((h) => h.id);
          answer.findings = hits.map((h) => `${h.id}:${h.title}`);
          answer.reason = `DefenseClaw policy blocked this action (rule ${hits[0].id}) in ${command}`;
        }
        if (nextContentHash) [contentHash, nextContentHash] = [nextContentHash, null];
        return send(200, answer);
      }
      const verdict = {
        action: gatewayMode === "observe" ? "allow" : raw,
        raw_action: raw,
        severity,
        confidence: hits.length ? 0.99 : 0,
        reason: hits.length ? `matched: ${hits.map((h) => h.id).join(", ")} in ${command}` : "",
        findings: hits.map((h) => `${h.id}:${h.title}`),
        detailed_findings: hits.map((h) => ({
          rule_id: h.id,
          title: h.title,
          severity: h.severity,
          confidence: 0.99,
          evidence: command,
        })),
        mode: gatewayMode,
      };
      if (gatewayMode === "observe" && raw === "block") verdict.would_block = true;
      return send(200, verdict);
    });
  });
  if (socketPath) await new Promise((resolve) => server.listen(socketPath, resolve));
  else await new Promise((resolve) => server.listen(0, host, resolve));
  server.unref();
  let closed = false;

  return {
    url: socketPath ? null : `http://${host}:${server.address().port}`,
    socketPath,
    token,
    requests,
    healthRequests: () => healthRequests,
    failWith: (status) => {
      failure = status;
    },
    /** Stop answering: every request, or only hook events named `event`. */
    hang: (event = null) => {
      hanging = event ?? true;
    },
    /** Hook requests by event name, in arrival order. */
    hookEvents: () =>
      requests.filter((r) => r.url === "/api/v1/claude-code/hook").map((r) => r.body.hook_event_name),
    setMode: (m) => {
      gatewayMode = m;
    },
    /** The next hook verdict is the last one under the current policy: as it
     *  is answered the gateway takes `hash`, as a restart with another
     *  configuration would. */
    reconfigureAfterNextVerdict: (hash) => {
      nextContentHash = hash;
    },
    close: () =>
      new Promise((resolve) => {
        if (closed) return resolve();
        closed = true;
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A DefenseClaw gateway stand-in for unit tests: POST /api/v1/inspect/tool with
// the verdict envelope of DefenseClaw 0.8.x, including observe mode's
// downgrade (action=allow, raw_action=block, would_block=true), its auth and
// CSRF header requirements, and ways to fail; POST /api/v1/claude-code/hook
// with 1.x's PreToolUse answer (rule_ids, findings, evaluation_id); and
// GET /health with the provenance block.
//
// It is deliberately worse than the real gateway in one respect: it echoes the
// command unredacted in `reason` and `evidence`, where 0.8.10 redacts both, so
// a client that copies either into a verdict is caught.
//
// The rules are a handful of DefenseClaw's own ids, enough to exercise every
// action. The corpus expectations for DefenseClaw are checked against the real
// gateway (see the live suite), not against this.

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

export async function startFakeDefenseClaw({
  token = "dc-test-token",
  mode = "observe",
  host = "127.0.0.1",
  healthDelayMs = 0,
  provenanceNeedsToken = false,
  // Stands in for the real gateway's 200 ms rule-scan cap on the inspect
  // route: content longer than this gets its 504 "scan timeout".
  scanCapChars = Infinity,
} = {}) {
  let failure = null;
  let hanging = false;
  let gatewayMode = mode;
  let evaluations = 0;
  let healthRequests = 0;
  let contentHash = FAKE_CONTENT_HASH;
  let nextContentHash = null;
  const requests = [];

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
      const hook = req.url === "/api/v1/claude-code/hook";
      if ((req.url !== "/api/v1/inspect/tool" && !hook) || req.method !== "POST") return send(404, { error: "not found" });
      if (hanging) return; // never answer
      if (req.headers.authorization !== `Bearer ${token}`) return send(401, { error: "unauthorized" });
      if (!req.headers["x-defenseclaw-client"]) return send(403, { error: "missing X-DefenseClaw-Client" });
      if (failure) return send(failure, { error: "failure injected" });
      let parsed;
      try {
        parsed = JSON.parse(body);
      } catch {
        return send(400, { error: "invalid JSON body" });
      }
      requests.push({ url: req.url, body: parsed, headers: req.headers });
      const command = hook
        ? judgedText(parsed?.tool_name, parsed?.tool_input)
        : judgedText(parsed?.tool, parsed?.args, parsed?.content);
      if (!hook && command.length > scanCapChars) return send(504, { error: "scan timeout" });
      const hits = RULES.filter((r) => r.re.test(command));
      const order = ["allow", "alert", "confirm", "block"];
      const raw = hits.reduce((a, r) => (order.indexOf(r.action) > order.indexOf(a) ? r.action : a), "allow");
      const sevOrder = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
      const severity = hits.reduce((s, r) => (sevOrder.indexOf(r.severity) > sevOrder.indexOf(s) ? r.severity : s), "NONE");
      if (hook) {
        evaluations += 1;
        const answer = {
          action: gatewayMode === "observe" ? "allow" : raw,
          raw_action: raw,
          severity,
          mode: gatewayMode,
          would_block: raw === "block",
          evaluation_id: `eval-${evaluations}`,
        };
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
  await new Promise((resolve) => server.listen(0, host, resolve));
  server.unref();
  let closed = false;

  return {
    url: `http://${host}:${server.address().port}`,
    token,
    requests,
    healthRequests: () => healthRequests,
    failWith: (status) => {
      failure = status;
    },
    hang: () => {
      hanging = true;
    },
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

#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// UNIFIED gateway (default architecture): one daemon owning BOTH planes.
//
// Inference plane: the FULL inference-plane pipeline, reused via
// createInferenceProxy — the vLLM Semantic Router (consult-only), frontier
// escalation, local Lemonade forwarding, GPU telemetry, SSE/translate, and
// llm.request audit events. The proxy classifies each new user turn and hands
// the envelope to this daemon's IN-MEMORY seam (no ledger hop).
//
// Tool plane: the `run` tool over MCP-over-HTTP (POST /mcp), sharing the one
// audit ledger, one work-root lease, and the in-memory per-turn envelope. On a
// new turn the broker mints that turn's child lease at the classified envelope.
//
// Transports on one HTTP server:
//   - inference: POST /v1/messages, /v1/chat/completions (+ passthrough) — HTTP
//   - tools:     POST /mcp — MCP over Streamable HTTP
// Both planes share identity.session (from AXIS_SESSION) so llm.request and
// axis.toolcall correlate. The two-process entrypoints remain the decoupled
// alternative; this is the integrated default.

import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { randomUUID, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

import { SessionIdentity } from "./tool_plane/identity.js";
import {
  SqliteEventSink,
  buildSessionStart,
  buildSessionEnd,
} from "./tool_plane/sqlite_events.js";
import { runInSandbox, ulimitPrefix } from "./tool_plane/axis.js";
import { SessionSandboxManager, sandboxProfile, refusedResult } from "./tool_plane/session_sandbox.js";
import { handleRun } from "./tool_plane/run_handler.js";
import { commitLineageStart } from "./tool_plane/broker.js";
import { mintTurnChild } from "./tool_plane/turn_lease.js";
import { JsonlFallbackSink, defaultFallbackPath } from "./tool_plane/fallback_sink.js";
import { resolveChokepoint, gatingAttestedFromEnv } from "./tool_plane/chokepoint.js";
import { runCatalogAdmit } from "./tool_plane/catalog_session.js";
import {
  ENVELOPE,
  selectPolicyForEnvelope,
} from "../shared/envelope_policy.js";
import {
  stateRootFromAuditDb,
  tmpPath,
  deployPath,
} from "../shared/state_namespace.js";
import { TurnEnvelopeState } from "../shared/turn_envelope_state.js";
import { createInferenceProxy } from "./inference_plane/server.js";
import { extractRequest, isNewUserTurn } from "./inference_plane/anthropic.js";
import { classifyTurn } from "./inference_plane/turn_classify.js";
import { buildTurnClassified } from "./inference_plane/sqlite_events.js";

/**
 * Build a unified gateway over shared state. Returns handles for embedding and
 * testing. `exec` is injectable so tests can prove the flow without real AXIS.
 */
export function createUnifiedGateway({ env = process.env, exec = null, sandboxCreate = null } = {}) {
  const cfg = {
    axisBin: env.AXIS_BIN || "axis",
    axisPolicy: env.AXIS_POLICY || "/etc/axis/coding-agent.yaml",
    auditDb: env.AUDIT_DB || "./audit.db",
    port: Number(env.GATEWAY_PORT || 13400),
    // Hardening for the MCP-over-HTTP tool endpoint (it is a local network
    // listener, unlike a stdio pipe): bind loopback-only, require a bearer token,
    // and validate Origin against DNS-rebinding. GATEWAY_MCP_TOKEN pins the token
    // (else one is minted and logged). GATEWAY_BIND overrides the bind host.
    bindHost: String(env.GATEWAY_BIND || "127.0.0.1").trim(),
    mcpToken: String(env.GATEWAY_MCP_TOKEN || "").trim() || randomUUID(),
    mcpTokenMinted: !String(env.GATEWAY_MCP_TOKEN || "").trim(),
  };
  const stateRoot = stateRootFromAuditDb(cfg.auditDb, env);
  const identity = new SessionIdentity(env);
  const sink = new SqliteEventSink({ dbPath: cfg.auditDb });
  const fallback = new JsonlFallbackSink({ filePath: defaultFallbackPath(cfg.auditDb) });
  const turnState = new TurnEnvelopeState();
  const log = (...a) => console.error("[gateway]", ...a);

  // Per-SESSION isolation (opt-in via SANDBOX_SOCKET): ONE microVM/container per
  // session, booted once from the session work-root, reused for every tool call.
  // The acting lease's AXIS policy is enforced INSIDE it per call (policy content
  // shipped per exec). Unset → tool calls run under host AXIS (unchanged default).
  const sandboxSocket = String(env.SANDBOX_SOCKET || "").trim();
  const sessionSandbox = sandboxSocket
    ? new SessionSandboxManager({
        socketPath: sandboxSocket,
        sessionId: identity.session,
        workspaceSource: stateRoot,
        log,
        requireAssurance: sandboxProfile(env).requireAssurance,
        ...(sandboxCreate ? { create: sandboxCreate } : {}),
      })
    : null;
  // Cache per-lease policy file content (same bytes for every call of a lease).
  const policyContentCache = new Map();
  function leasePolicyContent(policyPath) {
    if (!policyPath) return null;
    if (policyContentCache.has(policyPath)) return policyContentCache.get(policyPath);
    let content = null;
    try {
      content = readFileSync(policyPath, "utf8");
    } catch (e) {
      log(`cannot read lease policy ${policyPath}: ${e.message} — falling back to the ReadOnly floor`);
    }
    // Only memoize a successful read; a transient failure must not pin this lease
    // to the ReadOnly floor for the rest of the session.
    if (content !== null) policyContentCache.set(policyPath, content);
    return content;
  }
  // Fail-closed FLOOR for the per-session sandbox: the ReadOnly policy content.
  // We must NEVER send a null policy into the sandbox — the in-guest runner would
  // then use its BAKED policy, which is workspace-writable (ExecuteLocal-like), so
  // a ReadOnly (or envelope-less root) lease would run fail-OPEN. Any lease whose
  // own policy can't be read enforces ReadOnly instead; if even ReadOnly can't be
  // read, the call is refused.
  let readonlyFloor; // undefined=uncomputed, null=unreadable, string=content
  function readonlyFloorContent() {
    if (readonlyFloor === undefined) {
      const sel = selectPolicyForEnvelope(ENVELOPE.ReadOnly, env, { defaultPolicy: cfg.axisPolicy });
      readonlyFloor = sel.policy ? leasePolicyContent(sel.policy) : null;
    }
    return readonlyFloor;
  }

  let currentTurn = 0;
  let classifyCounter = 0;
  let lastToolTurn = -1;
  let sessionStart = null; // memoized once-only session start promise

  // Session start, parity with the stdio connector's ensureSessionStarted:
  //   (1) mint the work-root lease + remember it in the wallet;
  //   (2) stamp D0 gating/chokepoint attestation on axis.session_start;
  //   (3) run catalog/JEV admission when AXIS_TASK is set (mint catalog children).
  // Memoized so concurrent inference + tool paths start the session exactly once.
  function ensureSession() {
    if (!sessionStart) {
      sessionStart = (async () => {
        const gating_attested = gatingAttestedFromEnv(env);
        const chokepoint = resolveChokepoint(env);
        const extra = {};
        if (gating_attested !== undefined) extra.gating_attested = gating_attested;
        if (chokepoint !== undefined) extra.chokepoint = chokepoint;
        const s = commitLineageStart(sink, { identity, env });
        if (s && !s.ok) {
          identity.catalogAdmit = { skipped: true, reason: s.code || "unknown_lease", authorities: [] };
        } else if (s?.ok && typeof identity.rememberWallet === "function") {
          identity.rememberWallet({ lease_id: identity.lineage.lease_id });
        }
        try {
          sink.emit(buildSessionStart(identity, extra));
        } catch (e) {
          log("session_start failed:", e.message || e);
        }
        if (!identity.catalogAdmit) {
          try {
            identity.catalogAdmit = await runCatalogAdmit({ sink, identity, env });
          } catch (e) {
            log("catalog admit failed:", e.message || e);
            identity.catalogAdmit = { error: e.message || String(e), authorities: [] };
          }
        }
      })();
    }
    return sessionStart;
  }

  // Single place the turn envelope is recorded in memory for the tool plane.
  // Keyed on the GATEWAY identity.session (not the proxy's session arg) so the
  // write key always matches the read key in runTool, even if the two planes'
  // session resolution ever diverged.
  function recordTurn(_session, turn, cls) {
    turnState.set(identity.session, turn, cls);
    currentTurn = turn;
    log(`turn ${turn}: classified ${cls.envelope} (${cls.category || "?"})`);
  }

  // The FULL inference pipeline (router/frontier/lemonade/gpu/telemetry). On a
  // classified new turn it feeds recordTurn (the in-memory seam). Shares the sink
  // so both planes write one ledger, and we FORCE the proxy's session to the
  // gateway's identity.session so llm.request and axis.toolcall correlate (and the
  // seam key agrees) regardless of whether AXIS_SESSION was set.
  const infProxy = createInferenceProxy({
    env: { ...env, AXIS_SESSION: identity.session, LLM_SESSION: identity.session },
    sink,
    onTurnClassified: recordTurn,
  });

  // Programmatic/test entry point: classify a request body directly (the real
  // path is infProxy.handle). Mirrors the proxy's classify step.
  async function classifyRequest(reqBody) {
    if (env.LEMON_CLASSIFY === "off" || !reqBody || !isNewUserTurn(reqBody)) {
      return { classified: false, turn: currentTurn };
    }
    await ensureSession();
    classifyCounter += 1;
    const info = extractRequest(reqBody);
    const cls = await classifyTurn(info.lastUserText || info.promptText, env);
    sink.emit(buildTurnClassified(identity, { turn: classifyCounter }, cls));
    recordTurn(identity.session, classifyCounter, cls);
    return { classified: true, turn: classifyCounter, envelope: cls.envelope };
  }

  // Tool plane: mint the turn's child ONCE per turn (from the in-memory seam),
  // run under its envelope policy via real AXIS.
  async function runTool(command, execImpl = exec) {
    await ensureSession();
    const seq = identity.nextSeq();
    // Stamp the current turn's OTEL trace on the tool call so it correlates with
    // the turn's llm.request (the proxy's traceState is in-process here).
    const trace = infProxy.traceState.ensure();
    if (currentTurn !== lastToolTurn) {
      lastToolTurn = currentTurn;
      mintTurnChild({ sink, identity, turn: currentTurn, env, envelopeSource: turnState.source() });
    }
    const leaseTmp = tmpPath(stateRoot, identity.lineage.lease_id);
    const actingEnvelope = identity.lineage.envelope || null;
    let leasePolicy = cfg.axisPolicy;
    let deployDir = null;
    if (actingEnvelope) {
      // Fail-closed: H0-verify the envelope policy; any failure → ReadOnly, never
      // the broad default. {deploy} only when the effective envelope is WriteCapable.
      const sel = selectPolicyForEnvelope(actingEnvelope, env, { defaultPolicy: cfg.axisPolicy });
      leasePolicy = sel.policy || cfg.axisPolicy;
      identity.lineage.policy_digest = sel.policyDigest;
      if (!sel.verified) log(`envelope policy unavailable (${actingEnvelope}: ${sel.reason}); using ${sel.envelope}`);
      if (sel.envelope === ENVELOPE.WriteCapable) {
        deployDir = deployPath(stateRoot, identity.lineage.lease_id);
      }
    }
    const sandboxEnv = {
      ...env,
      ...(leaseTmp ? { TMPDIR: leaseTmp, TMP: leaseTmp, TEMP: leaseTmp } : {}),
      ...(deployDir ? { AXIS_DEPLOY: deployDir } : {}),
    };
    // Per-SESSION sandbox: run the acting lease's AXIS policy INSIDE the one
    // session microVM/container (policy shipped as content per call). Falls back
    // to host AXIS when SANDBOX_SOCKET is unset. The broker already selected
    // leasePolicy per lease above — the sandbox just enforces it.
    // In the session sandbox the command runs in ONE persistent workspace (the
    // guest /work/session), so we deliberately do not forward the host-side lease
    // cwd (it does not exist in the guest); AXIS's {workspace} is the guest
    // workspace root. The host-AXIS fallback below still honors ctx.cwd.
    const sessionExec = sessionSandbox
      ? (cmd) => {
          // Fail-closed: never null (→ baked workspace-writable policy). Fall back
          // to the ReadOnly floor; refuse if even that is unreadable.
          const policyContent = leasePolicyContent(leasePolicy) ?? readonlyFloorContent();
          if (!policyContent) {
            return Promise.resolve(refusedResult("no_policy", "no readable AXIS policy to enforce"));
          }
          return sessionSandbox.exec({
            command: ulimitPrefix(sandboxEnv) + cmd,
            policyContent,
            timeoutMs: 120_000,
          });
        }
      : null;
    const runExec =
      execImpl ||
      sessionExec ||
      ((cmd, ctx = {}) =>
        runInSandbox({ axisBin: cfg.axisBin, policy: leasePolicy, command: cmd, cwd: ctx.cwd, env: sandboxEnv }));
    return handleRun({ command, identity, seq, trace, sink, fallback, env, stateRoot, exec: runExec });
  }

  // Stateless streamable-HTTP: a fresh McpServer per request, sharing runTool.
  function makeMcpServer() {
    const mcp = new McpServer({ name: "axis-unified", version: "0.1.0" });
    mcp.tool(
      "run",
      "Run a shell command inside an AXIS sandbox under the current turn's envelope policy.",
      { command: z.string() },
      async ({ command }) => {
        const out = await runTool(command);
        return { content: [{ type: "text", text: out.mcpText }] };
      },
    );
    mcp.tool("session_info", "Report the gateway session identity + tool call count.", {}, async () => {
      await ensureSession();
      return {
        content: [{ type: "text", text: JSON.stringify({
          ...identity.identityBlock(), turn: currentTurn, tool_calls: identity.seq,
          catalog: identity.catalogAdmit,
        }, null, 2) }],
      };
    });
    return mcp;
  }

  // Reject requests whose Origin is a non-loopback host (DNS-rebinding guard).
  // Non-browser MCP clients (Claude Code, the SDK, the bridge) omit Origin — allow.
  const LOOPBACK_ORIGIN = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i;
  function originOk(req) {
    const o = req.headers["origin"];
    return !o || LOOPBACK_ORIGIN.test(o);
  }
  // Constant-time bearer-token check for the tool endpoint.
  function tokenOk(req) {
    const m = /^Bearer\s+(.+)$/i.exec(String(req.headers["authorization"] || ""));
    if (!m) return false;
    const got = Buffer.from(m[1]);
    const want = Buffer.from(cfg.mcpToken);
    return got.length === want.length && timingSafeEqual(got, want);
  }

  const httpServer = createServer(async (req, res) => {
   try {
    const url = (req.url || "").split("?")[0];
    if (url === "/mcp") {
      if (!originOk(req)) {
        res.writeHead(403, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "forbidden_origin" }));
        return;
      }
      if (!tokenOk(req)) {
        res.writeHead(401, { "content-type": "application/json", "www-authenticate": "Bearer" });
        res.end(JSON.stringify({ error: "unauthorized" }));
        return;
      }
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const bodyBuf = Buffer.concat(chunks);
      const mcp = makeMcpServer();
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      let body;
      try { body = JSON.parse(bodyBuf.toString("utf8") || "{}"); } catch { body = undefined; }
      res.on("close", () => { transport.close(); mcp.close?.(); });
      await mcp.connect(transport);
      await transport.handleRequest(req, res, body);
      return;
    }
    // Everything else is the inference plane — the full proxy pipeline.
    await infProxy.handle(req, res);
   } catch (err) {
     // Safety net: never leave a socket hung on an unhandled rejection.
     if (!res.headersSent) res.writeHead(500, { "content-type": "application/json" });
     try { res.end(JSON.stringify({ error: String(err?.message || err) })); } catch { /* ignore */ }
   }
  });

  function close() {
    try { infProxy.shutdown(); } catch { /* best-effort */ }
    // Destroy the ONE session sandbox at session end (per-session lifecycle).
    if (sessionSandbox) void sessionSandbox.close().catch(() => {});
    try { if (sessionStart && identity.end?.()) sink.emit(buildSessionEnd(identity)); } catch { /* best-effort */ }
    sink.close();
  }

  return { httpServer, cfg, sink, identity, turnState, classifyRequest, runTool, ensureSession, close, sessionSandbox, getTurn: () => currentTurn };
}

function invokedAsMain() {
  return process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href;
}

if (invokedAsMain()) {
  const gw = createUnifiedGateway({ env: process.env });
  gw.httpServer.listen(gw.cfg.port, gw.cfg.bindHost, () => {
    console.error(`[gateway] unified daemon on ${gw.cfg.bindHost}:${gw.cfg.port} (inference + /mcp), audit_db=${gw.cfg.auditDb}`);
    // Only print a MINTED token (an operator-pinned GATEWAY_MCP_TOKEN is a secret).
    if (gw.cfg.mcpTokenMinted) console.error(`[gateway] /mcp bearer token (minted): ${gw.cfg.mcpToken}`);
    else console.error("[gateway] /mcp bearer token: using GATEWAY_MCP_TOKEN from env");
  });
  const shutdown = () => { gw.close(); process.exit(0); };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

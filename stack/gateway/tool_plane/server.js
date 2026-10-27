#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Client-side MCP stdio server for Claude Code (AMD-only deployment).
//
// Two-plane model: Claude Code gets *inference* from a local Lemonade server,
// and routes every side-effecting *tool call* through this connector. The
// harness is launched with Bash/Read/Write/Edit disallowed so the only way for
// the agent to act on the machine is the `run` tool here — which gives complete
// audit coverage.
//
// Per `run` call the pipeline is:
//   1. identity   — session_start once; catalog admit if AXIS_TASK; seq.
//   2. broker     — commit STATE + authority chain + EVENTS intent; receipt.
//   3. axis       — only after receipt, in the lease workspace (M1).
//   4. sqlite     — axis.toolcall outcome (same command_id) -> EVENTS chain.
//   5. return the command output (or a [blocked] notice) to Claude Code.
// On shutdown (stdin close / SIGTERM) emit axis.session_end.

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

import { SessionIdentity } from "./identity.js";
import { TraceReader } from "./trace.js";
import { axisPolicyArg, runInSandbox, sandboxEnvAllowlist } from "./axis.js";
import { admissionCwd, connectorAdmission } from "./admission.js";
import {
  SqliteEventSink,
  buildSessionStart,
  buildSessionEnd,
  buildSandboxRelease,
  buildSandboxSyncFailed,
  buildWorkspaceSeed,
  buildHarnessConversation,
} from "./sqlite_events.js";
import { RELEASE_ON, routeExec, sessionSandboxFromEnv } from "./session_sandbox.js";
import { createWorkspaceSeeder } from "./workspace_seed.js";
import { bindHarnessConversation } from "../../shared/work_conversation.js";
import { resolveChokepoint, gatingAttestedFromEnv } from "./chokepoint.js";
import { handleRun } from "./run_handler.js";
import { stripStandingIntentFlags } from "./disposition.js";
import { startExpiryWatcher } from "../../shared/in_flight.js";
import { runCatalogAdmit } from "./catalog_session.js";
import { withCatalogBind } from "./run_authority_bind.js";
import { catalogSessionView } from "../../shared/run_authority.js";
import { defaultCatalogPath, loadCatalogFile, catalogRoleHelp } from "../../shared/catalog.js";
import { commitLineageStart } from "./broker.js";
import { mintTurnChild } from "./turn_lease.js";
import {
  JsonlFallbackSink,
  defaultFallbackPath,
  emitDurable,
} from "./fallback_sink.js";
import {
  stateRootFromAuditDb,
  tmpPath,
  deployPath,
} from "../../shared/state_namespace.js";
import {
  ENVELOPE,
  selectPolicyForEnvelope,
} from "../../shared/envelope_policy.js";

const standingIntent = stripStandingIntentFlags(process.env);

const cfg = {
  axisBin: process.env.AXIS_BIN || "axis",
  axisPolicy: axisPolicyArg(process.env.AXIS_POLICY || "/etc/axis/coding-agent.yaml"),
  auditDb: process.env.AUDIT_DB || "./audit.db",
};
const stateRoot = stateRootFromAuditDb(cfg.auditDb);

const identity = new SessionIdentity(process.env);
// Reads the per-turn trace the inference proxy writes to the shared statefile so
// tool calls carry the same trace_id as the turn's LLM calls.
const traceReader = new TraceReader(identity.session, process.env);
const sink = new SqliteEventSink({ dbPath: cfg.auditDb });
const fallback = new JsonlFallbackSink({
  filePath: defaultFallbackPath(cfg.auditDb),
});
startExpiryWatcher(() => sink.leases());

const log = (...a) => console.error("[axis-mcp]", ...a);
if (standingIntent.length) {
  log(
    "ignored standing intent flags (unsupported in connector config):",
    standingIntent.join(","),
  );
}

function tryLoadCatalog(env) {
  try {
    return loadCatalogFile(String(env.AXIS_CATALOG || "").trim() || defaultCatalogPath());
  } catch (e) {
    log("catalog load failed:", e.message || e);
    return null;
  }
}
const gatewayCatalog = tryLoadCatalog(process.env);
const roleHelp = catalogRoleHelp(gatewayCatalog);

// SANDBOX_SOCKET: run admitted commands in this session's sandbox behind the
// session-sandbox helper instead of host AXIS, each lease in its own
// directory under its own policy.
const sandboxing = sessionSandboxFromEnv(process.env, {
  sessionId: identity.session,
  stateRoot,
  log,
  onRelease: (released) =>
    emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildSandboxRelease(identity, released) }),
  onSyncFailed: (failed) =>
    emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildSandboxSyncFailed(identity, failed) }),
});
// Each turn's lease starts with its work's files (workspace_seed.js).
const seeder = createWorkspaceSeeder({
  sink,
  stateRoot,
  executor: sandboxing.executor,
  record: (who, seed) => emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildWorkspaceSeed(who, seed) }),
  log,
});

// The harness conversation the launcher named (GAS_HARNESS_CONVERSATION_ID)
// belongs to the work-root the broker bound for this session, once.
let conversationBound = false;
function bindConversation() {
  if (conversationBound || !identity.lineageBound) return;
  conversationBound = true;
  try {
    const bound = bindHarnessConversation({
      env: process.env,
      auditDb: cfg.auditDb,
      rootLeaseId: identity.lineage.campaign_id || identity.lineage.lease_id,
    });
    if (bound) emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildHarnessConversation(identity, bound) });
  } catch (e) {
    log("harness conversation binding failed:", e.message || e);
  }
}

let admission;
try {
  admission = connectorAdmission(process.env);
} catch (e) {
  log(e.message || e);
  process.exit(2);
}

async function ensureSessionStarted() {
  if (identity.start()) {
    try {
      const gating_attested = gatingAttestedFromEnv();
      const chokepoint = resolveChokepoint();
      const extra = {};
      if (gating_attested !== undefined) extra.gating_attested = gating_attested;
      if (chokepoint !== undefined) extra.chokepoint = chokepoint;
      // Bind first, then emit: session_start is the campaign bookend.
      const started = commitLineageStart(sink, {
        identity,
        env: process.env,
      });
      if (started && !started.ok) {
        log("lineage start failed:", started.code);
        identity.catalogAdmit = {
          skipped: true,
          reason: started.code || "unknown_lease",
          authorities: [],
        };
      } else if (started?.ok && typeof identity.rememberWallet === "function") {
        identity.rememberWallet({ lease_id: identity.lineage.lease_id });
      }
      if (started?.ok) bindConversation();
      sink.emit(buildSessionStart(identity, extra));
      if (sandboxing.executor && process.env.SANDBOX_PREWARM === "1" && started?.ok) {
        // Boot while the model thinks about its first tool call.
        void sandboxing.executor.warm();
      }
      if (!identity.catalogAdmit) {
        identity.catalogAdmit = await runCatalogAdmit({
          sink,
          identity,
          env: process.env,
        });
      }
      if (identity.catalogAdmit?.error) {
        log("catalog admit failed:", identity.catalogAdmit.error);
      } else if (!identity.catalogAdmit?.skipped) {
        log(
          "catalog admit",
          identity.catalogAdmit?.jev_source || "unknown",
          (identity.catalogAdmit?.authorities || [])
            .map((a) => `${a.label}:${a.action}:${a.lease_id || "none"}`)
            .join(",") || "none",
        );
      }
    } catch (e) {
      log("session_start emit failed:", e.message || e);
    }
  }
}

// Per-turn child leases. The inference proxy proposes an envelope per user turn
// (an `llm.turn_classified` ledger row); on a new turn the broker mints a child
// lease under the durable work-root carrying that envelope, and the acting lease
// switches to it so the turn's tool calls run under the envelope's policy.
// Inert when no proxy writes classifications (latestTurnEnvelope → null): the
// session keeps acting under the root, preserving legacy behaviour.
let lastTurn = -1;
let turnLeaseId = null;

function maybeMintTurnChild(trace) {
  const turn = trace?.turn ?? 0;
  if (turn === lastTurn) return; // same turn → keep the current acting lease
  lastTurn = turn;
  const r = mintTurnChild({
    sink,
    identity,
    turn,
    env: process.env,
    approver: process.env.GATEWAY_APPROVER || null,
  });
  if (r.minted) {
    turnLeaseId = r.lease.lease_id;
    log(
      `turn ${turn}: minted child ${r.lease.lease_id} ` +
        `envelope=${r.envelope} category=${r.category || "?"}`,
    );
  } else if (r.held) {
    log(
      `turn ${turn}: ${r.envelope} held (${r.reason}) — acting ReadOnly until re-admission`,
    );
  }
}

const server = new McpServer({ name: "axis", version: "0.1.0" });

server.tool(
  "run",
  "Run a shell command on the local machine inside an AXIS sandbox " +
    "(Landlock + seccomp + netns). Returns the command's stdout/stderr and " +
    "exit code. Every call is recorded as an audit event in the local SQLite " +
    "database. Pass authority as a catalog role_id " +
    `integer (${roleHelp || "see catalog"}).`,
  {
    command: z.string().describe("The shell command to execute."),
    authority: z
      .union([z.number(), z.string()])
      .optional()
      .describe(
        `Catalog role_id ordinal (${roleHelp || "authored catalog"}). Not a label and not a lease id.`,
      ),
  },
  async ({ command, authority }, extra) => {
    await ensureSessionStarted();
    const seq = identity.nextSeq();
    const trace = traceReader.current();
    // A start that did not bind is retried on the session, not only the call:
    // a call binds only itself, and the next call would see its root as a
    // resume candidate.
    if (!identity.lineageBound) {
      const s = commitLineageStart(sink, { identity, env: process.env });
      if (s?.ok && typeof identity.rememberWallet === "function") {
        identity.rememberWallet({ lease_id: identity.lineage.lease_id });
      }
      if (s?.ok) bindConversation();
    }
    // New user turn → mint a child under the work-root at the turn's envelope and
    // switch the acting lease to it, before any lease-scoped work is computed.
    maybeMintTurnChild(trace);
    const turnLease = turnLeaseId;
    const call = identity.forCall();
    return withCatalogBind(
      {
        identity: call,
        sink,
        catalog: gatewayCatalog,
        catalogAdmit: call.catalogAdmit,
        claimedRaw: authority,
        seq,
      },
      async ({ resolved, bound }) => {
    if (turnLease && call.lineage.lease_id === turnLease) await seeder.ensure(call);
    const leaseTmp = tmpPath(stateRoot, call.lineage.lease_id);
    // Select the AXIS policy for the acting lease's envelope. Root / legacy
    // leases carry no envelope → keep the process-default policy (backward
    // compatible). A classified child runs under its envelope policy, verified
    // against its committed pin (H0 per policy); a mismatch/miss falls back to
    // the narrowest default rather than widening.
    const actingEnvelope = call.lineage.envelope || null;
    let leasePolicy = cfg.axisPolicy;
    let deployDir = null;
    if (actingEnvelope) {
      // Fail-closed selection: H0-verify the envelope's policy (missing pin is NOT
      // a silent pass); on any failure fall back to the ReadOnly policy, never to
      // the broad default. policy_digest reflects the policy actually selected.
      const sel = selectPolicyForEnvelope(actingEnvelope, process.env, {
        defaultPolicy: cfg.axisPolicy,
        networkMode: call.lineage.network_mode,
      });
      leasePolicy = sel.policy || cfg.axisPolicy;
      call.lineage.policy_digest = sel.policyDigest;
      if (!sel.verified) {
        log(`envelope policy unavailable (${actingEnvelope}: ${sel.reason}); using ${sel.envelope}`);
      }
      // {deploy} only when the EFFECTIVE (verified) envelope is WriteCapable.
      if (sel.envelope === ENVELOPE.WriteCapable) {
        deployDir = deployPath(stateRoot, call.lineage.lease_id);
      }
    }
    const sandboxEnv = sandboxEnvAllowlist(process.env, {
      ...(leaseTmp ? { TMPDIR: leaseTmp, TMP: leaseTmp, TEMP: leaseTmp } : {}),
      ...(deployDir ? { AXIS_DEPLOY: deployDir } : {}),
    });
    // Claude Code stamps each call with the id its PreToolUse hook also sees.
    const toolUseId = extra?._meta?.["claudecode/toolUseId"] ?? null;
    const out = await handleRun({
      command,
      identity: call,
      seq,
      trace,
      sink,
      fallback,
      env: process.env,
      stateRoot,
      ...(await admission.judge({ command, identity: call, trace, cwd: admissionCwd(stateRoot, call), toolUseId })),
      harness: { client: server.server.getClientVersion?.() ?? null, toolUseId },
      approver: process.env.GATEWAY_APPROVER || null,
      syncLease: sandboxing.executor
        ? (leaseId) => sandboxing.executor.syncLease(leaseId)
        : null,
      resultBodies: !(bound && resolved.reason === "catalog_allow"),
      exec: (cmd, ctx = {}) =>
        routeExec(sandboxing, {
          command: cmd,
          cwd: ctx.cwd,
          lease: call.lineage,
          policyPath: leasePolicy,
          signal: ctx.signal,
          host: () =>
            runInSandbox({
              axisBin: cfg.axisBin,
              policy: leasePolicy,
              command: cmd,
              cwd: ctx.cwd,
              env: sandboxEnv,
              signal: ctx.signal,
            }),
        }),
    });
    if (sandboxing.executor && RELEASE_ON.has(out.event.block_reason)) {
      await sandboxing.executor.release(out.event.lease_id, {
        reason: out.event.block_reason,
      });
    }
    log(
      `run seq=${seq} session=${identity.session} trace=${trace.trace_id} ` +
        `lease=${out.event.lease_id} envelope=${actingEnvelope || "default"}: ${command} -> ` +
        `decision=${out.event.decision} outcome=${out.event.outcome} ` +
        `admission=${out.event.admission.decision}`,
    );
    return { content: [{ type: "text", text: out.mcpText }] };
      },
    );
  },
);

server.tool(
  "session_info",
  "Report this agent session's identity, catalog admit (if AXIS_TASK), and " +
    "the number of tool calls recorded so far.",
  {},
  async () => {
    await ensureSessionStarted();
    const body = {
      ...identity.identityBlock(),
      policy: { id: identity.policyId, source: identity.policySource },
      tool_calls: identity.seq,
      audit_db: cfg.auditDb,
      catalog: catalogSessionView(
        identity.catalogAdmit,
        (id) => sink.leases?.()?.get?.(id) ?? null,
        gatewayCatalog,
      ),
    };
    return { content: [{ type: "text", text: JSON.stringify(body, null, 2) }] };
  },
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  log(
    `connected; session=${identity.session} axis=${cfg.axisBin} policy=${cfg.axisPolicy} ` +
      `audit_db=${cfg.auditDb} admission=${admission.label}`,
  );

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    if (sandboxing.executor) {
      await sandboxing.executor.close().catch((e) => log("sandbox shutdown:", e.message || e));
    }
    if (identity.end()) {
      try {
        sink.emit(buildSessionEnd(identity));
      } catch (e) {
        log("session_end emit failed:", e.message || e);
      }
    }
    sink.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
  process.stdin.on("close", shutdown);
}

main().catch((e) => {
  log("fatal:", e);
  process.exit(1);
});

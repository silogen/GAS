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
//   1. identity   — session_start once; seq.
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
import { HostLeaseCalls, redactCommand, runInSandbox, sandboxEnvAllowlist, withheldNote } from "./axis.js";
import { createDebugLog, debugLogPath } from "./debug_log.js";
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
import { LEASE_ENDED_ON, RELEASE_ON, routeExec, sessionSandboxFromEnv } from "./session_sandbox.js";
import { createWorkspaceSeeder, unseededReason } from "./workspace_seed.js";
import { bindHarnessConversation, safeConversationId } from "../../shared/work_conversation.js";
import { developerSkillsTaint, harnessLaunchFromEnv, projectMemoryTaint } from "../../shared/harness_launch.js";
import { workTaint } from "../../shared/work_taint.js";
import { sessionHarness } from "../../shared/agent_id.js";
import {
  hostLeaseSettler,
  leaseCgroupsForProcess,
  leaseLimitsDigest,
  leaseLimitsFor,
  runHostLeaseCall,
} from "./lease_cgroups.js";
import { resolveChokepoint, gatingAttestedFromEnv } from "./chokepoint.js";
import { handleRun } from "./run_handler.js";
import { stripStandingIntentFlags } from "./disposition.js";
import { startExpiryWatcher } from "../../shared/in_flight.js";
import { withCatalogBind } from "./run_authority_bind.js";
import { brokerLedgerFromEnv } from "../../broker/client.js";
import { assertNoRemovedSettings, assertPlatformReady, gasProfile, loadPinnedCatalog } from "../../shared/gas_profile.js";
import { catalogSessionView, claimedRow } from "../../shared/run_authority.js";
import { outputFlow } from "../../shared/output_flow.js";
import { catalogRoleHelp } from "../../shared/catalog.js";
import { leaseRows } from "../../shared/authority_epoch.js";
import { sessionEnabled } from "../../shared/admit_consult.js";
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
} from "../../shared/state_namespace.js";
import { assertCatalogCapabilitiesFromEnv, policyDir, selectPolicyForLease } from "../../shared/envelope_policy.js";
import { enforceLayout } from "../../shared/gas_layout.js";

let profile;
try {
  profile = gasProfile(process.env);
} catch (e) {
  console.error(`[axis-mcp] ${e.message}`);
  process.exit(2);
}

try {
  enforceLayout({ env: process.env, component: "axis-mcp", userOnly: true });
} catch (e) {
  console.error(e.message || e);
  process.exit(2);
}

const standingIntent = stripStandingIntentFlags(process.env);

const cfg = {
  axisBin: process.env.AXIS_BIN || "axis",
  auditDb: process.env.AUDIT_DB || "./audit.db",
};
const stateRoot = stateRootFromAuditDb(cfg.auditDb);

const identity = new SessionIdentity(process.env);
// The agent and conversation every row of this session names (shared/agent_id.js).
const sessionIds = sessionHarness({ env: process.env, auditDb: process.env.AUDIT_DB, user: identity.user });
// Reads the per-turn trace the inference proxy writes to the shared statefile so
// tool calls carry the same trace_id as the turn's LLM calls.
const traceReader = new TraceReader(identity.session, process.env);
const sink =
  brokerLedgerFromEnv(process.env, { production: profile === "production" }) ??
  new SqliteEventSink({ dbPath: cfg.auditDb });
const fallback = new JsonlFallbackSink({
  filePath: defaultFallbackPath(cfg.auditDb),
});
startExpiryWatcher(() => sink.leases());

const log = createDebugLog({ path: debugLogPath(cfg.auditDb, process.env), prefix: "[axis-mcp]", session: identity.session });
if (standingIntent.length) {
  log(
    "ignored standing intent flags (unsupported in connector config):",
    standingIntent.join(","),
  );
}

let gatewayCatalog;
try {
  gatewayCatalog = loadPinnedCatalog(process.env, { log });
} catch (e) {
  log(e.message || e);
  process.exit(2);
}
// A lease from a row naming a capability this platform does not define runs under ReadOnly.
try {
  if (gatewayCatalog) assertCatalogCapabilitiesFromEnv(gatewayCatalog, process.env);
} catch (e) {
  log("catalog AXIS capabilities:", e.message || e);
}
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
const experiment = Object.hasOwn(process.env, "GAS_EXPERIMENTAL_AXIS_MODE");
if (!sandboxing.executor && sandboxing.profile.hostFallback) identity.effectiveAxisMode = "per_call";
// Each turn's lease starts with its work's files (workspace_seed.js).
const seeder = createWorkspaceSeeder({
  sink,
  stateRoot,
  executor: sandboxing.executor ?? hostLeaseSettler(() => leaseCgroups, () => hostCalls),
  record: (who, seed) => emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildWorkspaceSeed(who, seed) }),
  log,
  headKey: identity.presentedLeaseId,
});
// A call on its turn's lease runs on the work's files.
function seedCall(call, turnLease) {
  return turnLease && call.lineage.lease_id === turnLease ? seeder.ensure(call) : null;
}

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

// This connector has no taint cap, so it does not run on a work that another
// session left tainted (shared/work_taint.js), or whose taint the ledger
// cannot give, unless GAS_WORK_TAINT=off.
function refuseTaintedWork() {
  if (String(process.env.GAS_WORK_TAINT ?? "").trim() === "off" || !identity.lineageBound) return;
  const root = identity.lineage.campaign_id || identity.lineage.lease_id;
  const rows = typeof sink.taintHistory === "function" ? sink.taintHistory(root) : null;
  const conversation = safeConversationId(process.env.GAS_HARNESS_CONVERSATION_ID);
  const work = Array.isArray(rows) ? workTaint(rows, { conversation }) : null;
  if (work && !work.tainted) return;
  log(
    work
      ? `refusing to run: work ${root} is tainted by session ${work.sources.map((s) => s.session).join(", ")}, ` +
          "and this connector has no taint cap (run it through the unified gateway, where an approver can clear the taint)"
      : `refusing to run: the taint of work ${root} could not be read from the ledger, and this connector has no taint cap`,
  );
  process.exit(2);
}

// This connector has no taint cap (the unified gateway has one): a launch
// whose record says it passed project memory nobody named by
// GAS_PROJECT_MEMORY_REF would need one, so it does not start.
if (projectMemoryTaint(harnessLaunchFromEnv(process.env))) {
  log(
    "refusing to start: the launch passed project memory nobody named by GAS_PROJECT_MEMORY_REF, " +
      "and this connector has no taint cap (launch through the unified gateway, or name the commit)",
  );
  process.exit(2);
}
if (developerSkillsTaint(harnessLaunchFromEnv(process.env))) {
  log(
    "refusing to start: the launch passed project skills from a commit nobody named by GAS_PROJECT_MEMORY_REF, " +
      "and this connector has no taint cap (launch through the unified gateway, or name the commit)",
  );
  process.exit(2);
}
// Planning is the unified gateway's: this connector has no approver and
// serves no planning tools, so it cannot hold a turn to an approved plan.
const planningAsked = ["GAS_PLANNING", "GAS_PLAN_FIRST"].filter((k) => String(process.env[k] || "").trim() === "on");
if (planningAsked.length) {
  log(
    `refusing to start: ${planningAsked.join(" and ")} ${planningAsked.length > 1 ? "need" : "needs"} the unified gateway, ` +
      "which has GAS's approver; this connector has none",
  );
  process.exit(2);
}

let admission;
try {
  if (sessionEnabled(process.env)) {
    throw new Error("DEFENSECLAW_SESSION=on needs the unified gateway (gateway/unified_server.js): the session's events come from both planes");
  }
  assertNoRemovedSettings(process.env);
  assertPlatformReady(process.env);
  admission = connectorAdmission(process.env);
} catch (e) {
  log(e.message || e);
  process.exit(2);
}

// Each lease's host AXIS calls run in its own cgroup under its envelope's
// limits; where the platform sets limits and they cannot be applied, no start.
const limits = leaseCgroupsForProcess(process.env);
if (limits.required && !limits.cgroups) {
  log(
    `refusing to start: ${limits.reason}. Each lease's limits need this process in a delegated cgroup v2 ` +
      "(a Delegate=yes unit, or a login with a systemd user manager; GAS_LEASE_LIMITS=off skips them, outside production).",
  );
  process.exit(2);
}
const leaseCgroups = limits.cgroups;
const hostCalls = new HostLeaseCalls();

let sessionStarted = null;
let sessionStart;
function ensureSessionStarted() {
  // Concurrent calls must wait for the same verified binding, including
  // when a failed start has already marked the identity as started.
  return sessionStart ??= startSession();
}

async function startSession() {
  if (identity.start()) {
    const startedAt = Date.now();
    try {
      const gating_attested = gatingAttestedFromEnv();
      const chokepoint = resolveChokepoint();
      const extra = {};
      if (gating_attested !== undefined) extra.gating_attested = gating_attested;
      if (chokepoint !== undefined) extra.chokepoint = chokepoint;
      const limitsDigest = leaseLimitsDigest(process.env);
      if (limitsDigest) extra.lease_limits_digest = limitsDigest;
      const launch = harnessLaunchFromEnv(process.env);
      if (launch) extra.harness_launch = launch;
      extra.profile = profile;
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
      if (started?.ok) refuseTaintedWork();
      if (experiment && started?.ok && sandboxing.executor) {
        extra.binding = await sandboxing.executor.warm();
        if (!extra.binding) throw new Error("GAS_EXPERIMENTAL_AXIS_MODE requires a verified session sandbox");
        identity.effectiveAxisMode = extra.binding.axis_mode;
      }
      extra.wallMs = Date.now() - startedAt;
      sessionStarted = buildSessionStart(identity, extra);
      sink.emit(sessionStarted);
      if (!experiment && sandboxing.executor && process.env.SANDBOX_PREWARM === "1" && started?.ok) {
        // Boot while the model thinks about its first tool call.
        await sandboxing.executor.warm();
      }
      if (!identity.catalogAdmit) {
        identity.catalogAdmit = { skipped: true, reason: "classify_owns_admit", authorities: [] };
      }
    } catch (e) {
      log("session_start emit failed:", e.message || e);
      if (experiment) throw e;
    }
  }
}

// Per-turn child leases. The inference proxy proposes an envelope per user turn
// (an `llm.turn_classified` ledger row); on a new turn the broker mints a child
// lease carrying that envelope under the lease the session presented (a
// subagent's own) or else the durable work-root, and the acting lease switches
// to it so the turn's tool calls run under the envelope's policy.
// Inert when no proxy writes classifications (latestTurnEnvelope → null): the
// session keeps acting under the lease it started on, preserving legacy behaviour.
let lastTurn = -1;
let turnLeaseId = null;
// The catalog row the turn's lease was minted for, when it was.
let turnRowLabel = null;

function maybeMintTurnChild(trace) {
  const turn = trace?.turn ?? 0;
  if (turn === lastTurn) return; // same turn → keep the current acting lease
  lastTurn = turn;
  turnRowLabel = null;
  const r = mintTurnChild({
    sink,
    identity,
    turn,
    env: process.env,
    approver: process.env.GATEWAY_APPROVER || null,
    catalog: gatewayCatalog,
  });
  if (r.minted) {
    turnLeaseId = r.lease.lease_id;
    turnRowLabel = r.category || null;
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
    "database. Each call runs in this work's workspace, its current directory, which is not the harness's own " +
    "working directory and moves with each turn: give paths relative to the current directory. " +
    "`export <path> ...` is GAS's own command, not the shell's: it hands those files to " +
    "a later `git push` of this work, which changes only those paths on the branch, and runs in a " +
    "turn that can write, not in the turn that pushes. " +
    "A push is a command on its own, `git push`, `git push <remote>` or `git push <remote> <ref>`, " +
    "with no options and nothing before or after it: GAS carries it out to this work's publish " +
    "destination, and a remote or ref it names must be that destination's. " +
    "authority is optional: leave it out to act with this turn's own authority; it is a catalog role_id " +
    `integer (${roleHelp || "see catalog"}).`,
  {
    command: z.string().describe("The shell command to execute."),
    authority: z
      .union([z.number(), z.string()])
      .optional()
      .describe(
        `Leave it out to act with this turn's own authority. Give a catalog row's role_id ordinal or its exact label (${roleHelp || "authored catalog"}) ` +
          "only to act as that row: a row this turn holds runs under that row's lease, on its own copy of the files; " +
          "a row it does not hold runs under this turn's narrowest lease instead. Not a lease id.",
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
      if (s?.ok) refuseTaintedWork();
    }
    // New user turn → mint the turn's child lease (under the work-root, or a
    // subagent's own lease) and switch the acting lease to it, before any
    // lease-scoped work is computed.
    maybeMintTurnChild(trace);
    const turnLease = turnLeaseId;
    const call = identity.forCall();
    const turnRow = turnRowLabel;
    const turnEnvelope = call.lineage.envelope ?? null;
    const turnLineage = { envelope: turnEnvelope, axis: [...(call.lineage.axis ?? [])] };
    const catalogRow = (named) => (named == null || named === "" ? null : (claimedRow(gatewayCatalog, named).row ?? null));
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
    // Another row's lease: its output comes back only when it carries
    // nothing the turn's own lease could not read (shared/output_flow.js).
    if (bound && resolved.reason === "catalog_allow") {
      call.output = outputFlow(
        {
          turnLineage,
          rowLineage: call.lineage,
          turnProject: catalogRow(turnRow)?.project ?? null,
          rowProject: catalogRow(authority)?.project ?? null,
        },
        process.env,
      );
    }
    const unseeded = unseededReason(await seedCall(call, turnLease));
    const leaseTmp = tmpPath(stateRoot, call.lineage.lease_id);
    // Every lease runs under its own envelope policy, verified against its
    // committed pin (H0 per policy; a missing pin is NOT a silent pass). A lease
    // without an envelope (root / legacy) and any failure get ReadOnly, never a
    // process-wide default; with no verifiable policy at all the call is refused.
    // policy_digest reflects the policy actually selected.
    const sel = selectPolicyForLease(call.lineage, process.env);
    const leasePolicy = sel.policy;
    call.lineage.policy_digest = sel.policyDigest;
    // Why it fell back now, else why its lease was minted narrower (turn_lease.js).
    call.lineage.policy_digest_reason = sel.verified ? (call.lineage.policy_digest_reason ?? null) : sel.reason;
    if (!sel.verified) {
      log(
        `lease policy unavailable (${call.lineage.envelope ?? "no envelope"}: ${sel.reason}); ` +
          (leasePolicy ? `using ${sel.envelope}` : "refusing"),
      );
    }
    const sandboxEnv = sandboxEnvAllowlist(
      process.env,
      leaseTmp ? { TMPDIR: leaseTmp, TMP: leaseTmp, TEMP: leaseTmp } : {},
    );
    // The limits follow the policy actually selected: a ReadOnly fallback gets ReadOnly's,
    // lowered by any the rows of the lease and those above it set.
    const catalogNow = sink.authorityCatalog?.current?.().catalog ?? gatewayCatalog;
    const limits = leaseLimitsFor(process.env, sel.envelope, { rows: leaseRows(sink.leases?.(), catalogNow, call.lineage.lease_id) });
    call.lineage.limits = limits.values;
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
      harness: { client: server.server.getClientVersion?.() ?? null, toolUseId, ...sessionIds },
      approver: process.env.GATEWAY_APPROVER || null,
      syncLease: sandboxing.executor
        ? (leaseId) => sandboxing.executor.syncLease(leaseId)
        : null,
      resultBodies: call.output?.to_model !== "hidden",
      resultNote:
        call.output?.to_model === "hidden"
          ? withheldNote({ row: catalogRow(authority)?.label ?? null, turnRow, turnEnvelope })
          : null,
      workspaceNotSeeded: unseeded,
      exec: (cmd, ctx = {}) =>
        routeExec(sandboxing, {
          command: cmd,
          cwd: ctx.cwd,
          receipt: ctx.receipt,
          lease: call.lineage,
          policyPath: leasePolicy,
          signal: ctx.signal,
          limits,
          host: () =>
            runHostLeaseCall({
              calls: hostCalls,
              stateRoot,
              leaseCgroups,
              leaseId: call.lineage.lease_id,
              values: limits.values,
              tmpdir: leaseTmp,
              run: (cgroupProcs) =>
                runInSandbox({
                  axisBin: cfg.axisBin,
                  requestedMode: sandboxing.axisMode,
                  policy: leasePolicy,
                  command: cmd,
                  cwd: ctx.cwd,
                  env: sandboxEnv,
                  cgroupProcs,
                  signal: ctx.signal,
                }),
            }),
        }),
    });
    if (RELEASE_ON.has(out.event.block_reason)) {
      if (sandboxing.executor) {
        await sandboxing.executor.release(out.event.lease_id, {
          reason: out.event.block_reason,
        });
      }
      if (LEASE_ENDED_ON.has(out.event.block_reason)) hostCalls.end(out.event.lease_id);
      await leaseCgroups?.release(out.event.lease_id);
    }
    log(
      `run seq=${seq} session=${identity.session} trace=${trace.trace_id} ` +
        `lease=${out.event.lease_id} envelope=${call.lineage.envelope || "none"} policy=${sel.envelope}: ${redactCommand(command)} -> ` +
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
  "Report this agent session's identity, its catalog leases, and " +
    "the number of tool calls recorded so far.",
  {},
  async () => {
    await ensureSessionStarted();
    const body = {
      ...identity.identityBlock(),
      profile,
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
    `connected; session=${identity.session} axis=${cfg.axisBin} policies=${policyDir(process.env)} ` +
      `audit_db=${cfg.auditDb} admission=${admission.label} profile=${profile} ` +
      `lease_limits=${leaseCgroups ? leaseCgroups.root : "off"}`,
  );

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    if (sandboxing.executor) {
      await sandboxing.executor.close().catch((e) => log("sandbox shutdown:", e.message || e));
    }
    await leaseCgroups?.close();
    if (identity.end()) {
      try {
        sink.emit(buildSessionEnd(identity, null, sessionStarted));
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

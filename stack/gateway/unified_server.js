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
// the envelope to this daemon's IN-MEMORY seam (no ledger hop). The broker
// mints that turn's child at classify — before route/upstream — so llm.request,
// device samples, and axis.toolcall share one attributable lease. runTool mints
// only if this turn has no child yet (classification did not run).
//
// Transports on one HTTP server:
//   - inference: POST /v1/messages, /v1/chat/completions, and /v1/responses
//                where GAS_RESPONSES_UPSTREAM is set (+ reads and
//                count_tokens passed through) — HTTP
//   - tools:     POST /mcp — MCP over Streamable HTTP: run and, unless
//                GAS_FILE_TOOLS=off, the file tools, each down run's path
// Both planes share identity.session (from AXIS_SESSION) so llm.request and
// axis.toolcall correlate. The two-process entrypoints remain the decoupled
// alternative; this is the integrated default.

import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { accessSync, chmodSync, chownSync, constants as fsConstants, existsSync, lstatSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

import { SessionIdentity } from "./tool_plane/identity.js";
import { linksTo, parseTraceparent, traceparent } from "./inference_plane/trace.js";
import {
  SqliteEventSink,
  buildSessionStart,
  buildSessionEnd,
  buildSandboxRelease,
  buildSandboxSyncFailed,
  buildWorkspaceSeed,
  buildHarnessConversation,
  buildApprovalEvent,
  buildPlanEvent,
  buildTaintEvent,
  buildOutsideToolsEvent,
  buildOutsideCallEvent,
  buildOutsideStopEvent,
  buildOutsideEgressEvent,
  buildDeskMcpEvent,
  buildFetchEvent,
  buildPullRequestEvent,
  buildSessionDoorRefused,
  buildSearchEvent,
  buildSubagentEvent,
  buildTurnEnd,
  buildTurnLeaseKept,
  buildModelAuthDenied,
  projectRecorder,
  buildStagingEvent,
} from "./tool_plane/sqlite_events.js";
import { STAGING_INSTRUCTIONS, createStagingPlane } from "./staging_plane.js";
import { stagingOn } from "../shared/turn_staging.js";
import { createSessionDoor, sessionDoorFromEnv } from "./session_door.js";
import { createLandingNotes } from "./landing_notes.js";
import { createProjectDoor } from "./project_door.js";
import { changesPages, listedFiles, screenChanges } from "./work_changes.js";
import { AUTO_CHECK, checkExit } from "./exit_check.js";
import { createDoorTerminal } from "./door_terminal.js";
import {
  PLAN_NEEDS,
  answerPermission,
  digestOf as textDigest,
  planArgs,
  planMessage,
  plansDir,
  questionArgs,
  questionMessage,
  storePlan,
} from "./planning.js";
import {
  createRefusalLog,
  credentialDigest,
  credentialOk,
  isReachabilityProbe,
  modelAuthMode,
  presentedCredentials,
  stripCredentials,
} from "./model_auth.js";
import {
  SUBAGENT_LEASE_GRACE_SEC,
  delegationConfig,
  describeChanges,
  harnessEnv,
  runHarness,
  subagentGatewayEnv,
  subagentTimeout,
} from "./subagent.js";
import { checkDeskServer, createDeskStore, deskRequest, dnsLookupAll, parseOrigins, pinnedFetch } from "./desk_mcp.js";
import { createOutsideMcp, outsideServersFromEnv } from "./outside_mcp.js";
import { INSTALL_PACKAGES_DESCRIPTION, createRegistryTool, registryHopOn } from "./registry_tool.js";
import { CLOSE_SERVICE_DESCRIPTION, OPEN_SERVICE_DESCRIPTION, createServiceTool, servicePortsOn } from "./service_tool.js";
import { createWebFetch } from "./web_fetch.js";
import { OPEN_PULL_REQUEST_TOOL, createPullRequestTool } from "./pull_request.js";
import { grantsPullRequests, pullRequestBranchRefusal, pullRequestDest } from "../shared/pull_request.js";
import { FETCH_LIMITS, WEB_AUDIENCE, WEB_FETCH_TOOL, fetchLimits, fetchUrl, isTrustedPage, isWebFetchTool, urlClass, urlRefusal } from "../shared/web_fetch.js";
import { credentialTicketSock, deskHeadersHttp, openPullRequestHttp, personTokenHttp } from "../shared/credential_proxy.js";
import { signinCommandFor } from "../shared/person_auth.js";
import { createWebSearch } from "./web_search.js";
import { SEARCH_AUDIENCE, SEARCH_LIMITS, WEB_SEARCH_TOOL, queryRefusal, searchLimits } from "../shared/web_search.js";
import { zodShape } from "./mcp_schema.js";
import { approvalClientFromEnv } from "./approval_client.js";
import { APPROVAL_LABELS, ASKED_CHARS, labelsWhole, outsideCallDigest } from "../approver/protocol.js";
import { HostLeaseCalls, redactCommand, runInSandbox, sandboxEnvAllowlist, withheldNote } from "./tool_plane/axis.js";
import { describeClassification, describeHold, describeOutsideCeiling, handleRun, shortOfEnvelope } from "./tool_plane/run_handler.js";
import { PYTHON, alsoNamed, compileFileCall, fileToolDefinitions, fileToolsOn, fileToolsRunnable, nativeAdmission } from "./tool_plane/file_tools.js";
import { admissionCwd, connectorAdmission } from "./tool_plane/admission.js";
import { judgeNativeCall, judgeRewind } from "./tool_plane/native_files.js";
import { createNativeSession } from "./tool_plane/native_session.js";
import { loadNativeBaseline, nativeBaselinePath } from "../shared/native_baseline.js";
import { createNativeView, notReadyText } from "./tool_plane/native_view.js";
import {
  BASH_NOT_READY_TEXT,
  BASH_SPLIT_TEXT,
  checkBashInput,
  commandDigest,
  createNativeBashResults,
  displayInput,
} from "./tool_plane/native_bash.js";
import {
  authorityStatus,
  carryChildren,
  commitHarnessStart,
  ceilingRefused,
  commitLineageStart,
  commitTurnChild,
  currentAuthority,
  listResumableWork,
  outsideAuthority,
  recordLeaseDependencies,
  retireLeaseCone,
  retireTurnCone,
  siblingFits,
  stagingAuthority,
  sweepAuthority,
  webAuthority,
} from "./tool_plane/broker.js";
import { approvalRecordFromWire, takeOutsideTool } from "../broker/approvals.js";
import { liveLease } from "../broker/checks.js";
import { LEASE_CODE, LEASE_END } from "../shared/lease_authority.js";
import { stripStandingIntentFlags } from "./tool_plane/disposition.js";
import { killInFlight, startExpiryWatcher } from "../shared/in_flight.js";
import { mintTurnChild } from "./tool_plane/turn_lease.js";
import { JsonlFallbackSink, defaultFallbackPath, emitDurable } from "./tool_plane/fallback_sink.js";
import {
  LEASE_ENDED_ON,
  RELEASE_ON,
  channelGidFromEnv,
  harnessLaunchFromEnv as guestHarnessLaunch,
  harnessStartReasons,
  nativeFileToolsStartReasons,
  routeExec,
  sandboxArgvDigest,
  sessionSandboxFromEnv,
} from "./tool_plane/session_sandbox.js";
import { createWorkspaceSeeder, readHead, unseededReason, writeHead } from "./tool_plane/workspace_seed.js";
import { changedSince, changesBetween, deliverChanges, hasChanges, treeManifest } from "./tool_plane/workspace_changes.js";
import { bindHarnessConversation, safeConversationId } from "../shared/work_conversation.js";
import { developerSkillsTaint, harnessLaunchFromEnv, projectMemoryTaint } from "../shared/harness_launch.js";
import { unrecordedDeveloperSkills } from "../shared/developer_skills.js";
import { unrecordedMemory } from "../shared/project_memory.js";
import { unrecordedSkills } from "../shared/skills.js";
import { toolNaming, userText } from "../shared/harness_profile.js";
import { sessionHarness } from "../shared/agent_id.js";
import {
  hostLeaseSettler,
  leaseCgroupsForProcess,
  leaseLimitsDigest,
  leaseLimitsFor,
  runHostLeaseCall,
} from "./tool_plane/lease_cgroups.js";
import { createDebugLog, debugLogPath } from "./tool_plane/debug_log.js";
import { resolveChokepoint, gatingAttestedFromEnv } from "./tool_plane/chokepoint.js";
import { commitTurnCatalogAdmit } from "./tool_plane/catalog_session.js";
import {
  assertNoRemovedSettings,
  assertPlatformReady,
  assertProductionReady,
  catalogPathFromEnv,
  executionMode,
  gasProfile,
  isProduction,
  loadPinnedCatalog,
} from "../shared/gas_profile.js";
import { enforceLayout } from "../shared/gas_layout.js";
import { startLedgerChecks } from "../shared/ledger_checkpoint.js";
import { withCatalogBind } from "./tool_plane/run_authority_bind.js";
import { AUTHORITY_MISMATCH_REASON, catalogSessionView, claimedRow } from "../shared/run_authority.js";
import { leastPrivileged } from "../shared/route.js";
import { approverRuleFor, catalogRoleHelp, catalogScopesTools, rowApprover, rowEnvelopeFor, stagingCatalogRefusal, taintedExit } from "../shared/catalog.js";
import { parseCeiling } from "../shared/session_ceiling.js";
import { destinationCheck, destinationKey, embeddedDestinationsOn, ownRecordValues } from "../shared/destinations.js";
import { capMintForPlan, capMintForTaint, ENVELOPE_RANK } from "../shared/catalog_admit.js";
import { workTaint } from "../shared/work_taint.js";
import { parseWorkspaceExport } from "../shared/publish.js";
import {
  SOURCE_CLASS,
  consultMatched,
  consultTimedOut,
  contentConsult,
  exceedsTaintCap,
  ingressConfig,
  ingressDigest,
  narrowForTaint,
  taintReasons,
  withheldNotice,
  withholds,
} from "../shared/ingress.js";
import { applySessionDefault, consultConfig, consultFromVerdict, consultSummary, createPromptConsult } from "../shared/admit_consult.js";
import { chainRuleIds, createDefenseClawSession } from "../shared/admission/session.js";
import { createRouterChecks, routerChecksConfig } from "../shared/router_checks.js";
import { ENVELOPE, assertCatalogCapabilitiesFromEnv, normalizeEnvelope, selectPolicyForLease } from "../shared/envelope_policy.js";
import { outputFlow } from "../shared/output_flow.js";
import { authorityCatalog, leaseRows, parseStamp, toolId } from "../shared/authority_epoch.js";
import { policyTracker, rulesDigest, rulesPathFromEnv } from "../shared/policy_versions.js";
import { LEASE_STATE } from "../shared/lease_authority.js";
import {
  ensureLeaseWorkspace,
  safeLeaseId,
  stateRootFromAuditDb,
  tmpPath,
  workspacePath,
} from "../shared/state_namespace.js";
import { TurnEnvelopeState } from "../shared/turn_envelope_state.js";
import { brokerLedgerFromEnv } from "../broker/client.js";
import { assertIngressReadable } from "./inference_plane/ingress_screen.js";
import { createInferenceProxy } from "./inference_plane/server.js";
import { extractRequest, isNewUserTurn, messageUserWords } from "./inference_plane/anthropic.js";
import { classifierUnset, classifyTurn, readOnlyWhy } from "./inference_plane/turn_classify.js";
import { buildLlmIngress, buildLlmNativeCommit, buildTurnClassified } from "./inference_plane/sqlite_events.js";
import { startDeviceSampler } from "./inference_plane/device_sampler.js";
import { createRuntimeHealth } from "./inference_plane/runtime_health.js";

// Held catalog labels an approver can release. unknown_catalog_row is not one.
const APPROVABLE = new Set(["catalog_require_approval", "consult_confirm", "cross_check_unconfirmed"]);
const HELD_BY = Object.freeze({ catalog_require_approval: "row", consult_confirm: "confirm" });
// How a plan can end other than approved (gateway/planning.js planMessage).
const PLAN_DECISIONS = new Set(["denied", "expired", "unavailable"]);

/** GATEWAY_MCP_TOKEN, else GATEWAY_MCP_TOKEN_FILE, else the service's
 *  credential (systemd LoadCredential=mcp-token). Empty means mint one. */
function pinnedMcpToken(env) {
  const direct = String(env.GATEWAY_MCP_TOKEN || "").trim();
  if (direct) return direct;
  const named = String(env.GATEWAY_MCP_TOKEN_FILE || "").trim();
  const credential = env.CREDENTIALS_DIRECTORY ? join(env.CREDENTIALS_DIRECTORY, "mcp-token") : "";
  const file = named || (credential && existsSync(credential) ? credential : "");
  if (!file) return "";
  const token = readFileSync(file, "utf8").trim();
  if (!token) throw new Error(`/mcp bearer token file ${file} is empty`);
  return token;
}

/** Why a turn is held, when its cross-check did not confirm its pick:
 *  describeHold says it. */
function heldByCrossCheck(cls) {
  if (!(cls?.decisions ?? []).some((d) => d.reason === "cross_check_unconfirmed")) return {};
  return { why: "cross_check", other: cls.cross_check?.laya_top ?? null, failed: Boolean(cls.cross_check?.error) };
}

/** The held decisions approval `approval_id` releases: only those whose label
 *  it named (`labels`, what the approver was shown); any other stays held. */
function approvedDecisions(decisions, approval_id, labels) {
  return decisions.map((d) =>
    APPROVABLE.has(d.reason) && labels.includes(d.label) ? { ...d, action: "mint", mint: true, reason: "approved", approval_id } : d,
  );
}

const HOLD_PROGRESS_MS = 5000;

/** What a call waiting on a held turn tells the person watching the harness:
 *  what is held, and how it is decided. */
export function holdWaitingText(held, approval_id) {
  const asked = held ? `turn ${held.turn} asked for ${held.envelope}${held.category ? ` (${held.category})` : ""}` : "this turn";
  return `${asked} and is held for approval ${approval_id}. ` +
    `Decide it with \`gas ask approve ${approval_id}\` (or \`gas ask deny\`) when it is yours to decide, ` +
    `else an approver does with \`gas approve\`. The call goes on once it is decided.`;
}

/** The MCP progress a tool call asked for (its `_meta.progressToken`), as
 *  tell(progress, total, message); null when it asked for none. */
export function holdProgress(extra) {
  const token = extra?._meta?.progressToken;
  if (token == null || typeof extra?.sendNotification !== "function") return null;
  return (progress, total, message) => {
    Promise.resolve()
      .then(() => extra.sendNotification({ method: "notifications/progress", params: { progressToken: token, progress, total, message } }))
      .catch(() => {});
  };
}

/**
 * Build a unified gateway over shared state. Returns handles for embedding and
 * testing. `exec` is injectable so tests can prove the flow without real AXIS;
 * `createSandbox` replaces the session-sandbox helper client the same way, and
 * `sessionDoor` the session door's kernel and user database (readPeer,
 * lookupAccount, ownUid; session_door.js). `inheritedTaint` (a taint summary
 * and the delegating session) starts a subagent's gateway tainted, as the
 * session that delegated to it is. `kernelUser` ({ uid, user, session }: the
 * user the kernel named for the delegating session, and that session) starts
 * a subagent's gateway as that user, so it acts as the uid its lease names;
 * it is never read from env. `settleParent` (a subagent's gateway: settles
 * the delegating turn's lease, AXIS_PARENT_LEASE_ID, where the delegating
 * session runs it: in its sandbox, which alone knows what that lease left
 * there, or on host AXIS, whose calls of that lease only it knows).
 * `outsideConnect` and `outsideConsult` replace the outside MCP client's
 * connect and DefenseClaw consult, and `deskLookup` the lookup a desk server's
 * host is checked with, (host) => [{ address, family }] (gateway/desk_mcp.js).
 * `startGate: false` skips GAS_NATIVE_FILE_TOOLS=staged's start checks
 * (nativeFileToolsStartReasons), for a test whose helper is faked.
 */
export function createUnifiedGateway({
  env = process.env,
  exec = null,
  createSandbox = null,
  approvals = undefined,
  leaseCgroups = null,
  registryFetch = undefined,
  sessionDoor = {},
  inheritedTaint = null,
  kernelUser = null,
  outsideConnect = null,
  outsideConsult = undefined,
  deskLookup = null,
  settleParent = null,
  startGate = true,
  onHarnessEnded = null,
} = {}) {
  const requestedAxisMode = executionMode(env);
  const experiment = Object.hasOwn(env, "GAS_EXPERIMENTAL_AXIS_MODE");
  if (requestedAxisMode !== "per_call" && (exec || createSandbox)) {
    throw new Error("GAS_EXPERIMENTAL_AXIS_MODE requires the Firecracker executor, not a provider override");
  }
  if (startGate) {
    const nativeReasons = nativeFileToolsStartReasons(env);
    if (nativeReasons.length) throw new Error(`${nativeReasons.join("; ")} (GAS_NATIVE_FILE_TOOLS=off keeps GAS's own file tools)`);
  }
  const standingIntent = stripStandingIntentFlags(env);
  // DefenseClaw consulted and DEFENSECLAW_SESSION unset: report the session.
  applySessionDefault(env);
  assertNoRemovedSettings(env);
  assertProductionReady(env);
  assertIngressReadable(env);
  const pinnedToken = pinnedMcpToken(env);
  const cfg = {
    axisBin: env.AXIS_BIN || "axis",
    axisMode: requestedAxisMode,
    auditDb: env.AUDIT_DB || "./audit.db",
    port: Number(env.GATEWAY_PORT || 13400),
    // Hardening for the MCP-over-HTTP tool endpoint (it is a local network
    // listener, unlike a stdio pipe): bind loopback-only, require a bearer token,
    // and validate Origin against DNS-rebinding. GATEWAY_MCP_TOKEN or its file
    // pins the token (else one is minted and logged). GATEWAY_BIND overrides the
    // bind host.
    bindHost: String(env.GATEWAY_BIND || "127.0.0.1").trim(),
    mcpToken: pinnedToken || randomUUID(),
    mcpTokenMinted: !pinnedToken,
    // The same token is the right to drive this session's model calls (model_auth.js).
    modelAuth: modelAuthMode(env, { production: isProduction(env) }),
  };
  const admission = connectorAdmission(env);
  cfg.admission = admission.label;
  cfg.fileTools = fileToolsOn(env);
  const hostCalls = new HostLeaseCalls();
  const stateRoot = stateRootFromAuditDb(cfg.auditDb, env);
  const identity = new SessionIdentity(env);
  if (kernelUser) identity.bindKernelUser(kernelUser);
  // The agent and conversation every row of this session names (shared/agent_id.js).
  const sessionIds = sessionHarness({ env, auditDb: env.AUDIT_DB, user: identity.user });
  if (inheritedTaint) {
    identity.taint = {
      taint_id: inheritedTaint.taint_id ?? randomUUID(),
      since_turn: 0,
      reasons: new Set(["inherited"]),
      tools: new Set(inheritedTaint.tools ?? []),
      rule_ids: new Set(inheritedTaint.rule_ids ?? []),
      digests: [...(inheritedTaint.digests ?? [])],
      evidence: [],
      cleared: null,
      generation: 0,
      inherited_from: inheritedTaint.session ?? null,
    };
  }
  // GAS_WORK_TAINT=off: a session no longer reads the work's taint when it binds.
  const workTaintMode = String(env.GAS_WORK_TAINT ?? "").trim() || "on";
  if (workTaintMode !== "on" && workTaintMode !== "off") {
    throw new Error(`GAS_WORK_TAINT must be on or off, not ${JSON.stringify(workTaintMode)}`);
  }
  // A taint the session started with, recorded once its work is bound.
  let inheritedPending = Boolean(inheritedTaint);
  // The harness conversation this session continues, as the launcher named it;
  // null when it did not, so no taint is taken as out of its reach.
  const harnessConversation = safeConversationId(env.GAS_HARNESS_CONVERSATION_ID);
  // GAS_BROKER_SOCKET: the broker process owns the ledger and this daemon never
  // opens it; AUDIT_DB then only places the state root, wallet and fallback.
  const sink =
    brokerLedgerFromEnv(env, { production: isProduction(env) }) ?? new SqliteEventSink({ dbPath: cfg.auditDb });
  if (sink.moved?.()) {
    sink.close();
    throw new Error(sink.health().lastError);
  }
  const fallback = new JsonlFallbackSink({ filePath: defaultFallbackPath(cfg.auditDb) });
  const stopExpiryWatcher = startExpiryWatcher(() => sink.leases());
  const turnState = new TurnEnvelopeState();
  const log = createDebugLog({ path: debugLogPath(cfg.auditDb, env), prefix: "[gateway]", session: identity.session });
  if (cfg.fileTools && !exec && !fileToolsRunnable(env)) {
    cfg.fileTools = false;
    log(`file tools not offered: calls run on host AXIS here, and it has no ${PYTHON} (GAS_FILE_TOOLS=off silences this)`);
  }
  if (classifierUnset(env)) {
    log("no turn classifier is set (GAS_SELECTOR, AXIS_JEV_REPLAY or JEV_LIVE): every turn is ReadOnly");
  }
  /** The work's lineage once the broker has bound it, else null.
   *  parent_session is the session that started this one when it is a
   *  subagent's (identity.parentSessionId()), null on a top-level session. */
  function boundLineage() {
    return identity.lineageBound
      ? {
          campaign_id: identity.lineage.campaign_id,
          lease_id: identity.lineage.lease_id,
          parent_session: identity.parentSessionId(),
        }
      : null;
  }
  // DEFENSECLAW_SESSION=on: DefenseClaw is told how this session unfolds, not
  // only asked about each command and text (shared/admission/session.js).
  const dcSession = createDefenseClawSession(env, {
    sessionId: identity.session,
    pairing: admission.name.split(",").includes("defenseclaw"),
    rootOf: () => boundLineage()?.campaign_id ?? null,
    parentOf: () => boundLineage()?.parent_session ?? null,
    sessionTraceOf: () => identity.sessionTrace ?? null,
  });
  if (dcSession) cfg.defenseclaw_session = "on";
  const consultCfg = consultConfig(env);
  // The consults this process runs name the session from AXIS_SESSION, which
  // the gateway may have minted. Off, they get env unchanged.
  const sessionEnv = dcSession ? { ...env, AXIS_SESSION: identity.session } : env;
  const delegation = delegationConfig(env);
  if (delegation.enabled) {
    try {
      // A JavaScript harness runs under this Node (gateway/subagent.js).
      accessSync(delegation.harness, /\.m?js$/.test(delegation.harness) ? fsConstants.R_OK : fsConstants.X_OK);
    } catch (e) {
      if (isProduction(env)) throw new Error(`GAS_DELEGATE=on: the subagent harness ${delegation.harness} cannot be run (${e.code || e.message})`);
      log(`GAS_DELEGATE=on: the subagent harness ${delegation.harness} cannot be run (${e.code || e.message}); delegate will fail`);
    }
  }
  if (standingIntent.length) {
    log(
      "ignored standing intent flags (unsupported in connector config):",
      standingIntent.join(","),
    );
  }
  if (cfg.modelAuth === "token" && String(env.GATEWAY_MODEL_AUTH || "").trim() === "off") {
    log("GATEWAY_MODEL_AUTH=off ignored: under production, in a subagent's session and behind a session door, model calls always need the session's token");
  }
  // Every turn, session admit, and run in this process uses this one copy.
  const gatewayCatalog = loadPinnedCatalog(env, { log });
  const catalogPath = catalogPathFromEnv(env);
  // The rows a job's launcher asks its work to have when the session door's
  // start names none (shared/session_ceiling.js); the writer decides.
  const workStart = { work_ceiling: parseCeiling(env.GAS_WORK_CEILING), catalog: gatewayCatalog };
  // The catalog's tainted_exits, by exit (gateway/exit_check.js).
  const autoExit = (exit) => taintedExit(gatewayCatalog, exit) === AUTO_CHECK;
  // Without a broker this process is the ledger's writer: it grants under the
  // catalog it verified, narrowed by any later edit of the file, and checks
  // the leases it finds against it first (shared/authority_epoch.js).
  if (!sink.brokerRemote) {
    if (gatewayCatalog) sink.authorityCatalog = authorityCatalog(gatewayCatalog, { path: catalogPath });
    sink.policyVersions = policyTracker(env, { since: sink.latestEvent?.("axis.policy.changed")?.versions ?? {} });
    sweepAuthority(sink, env);
  }
  // The admission rules this process judges calls by, as loaded now; a broker
  // refuses or records a gateway whose rules are not its own.
  const gatewayRulesDigest = admission.name.split(",").includes("amd") ? rulesDigest(rulesPathFromEnv(env)) : null;
  // A brokered gateway never opens the ledger; the broker, its only writer,
  // runs these checks and its checkpoints.
  let ledger = { checkpointer: null, ready: Promise.resolve(null) };
  if (!sink.brokerRemote) {
    ledger = startLedgerChecks({
      sink,
      env,
      log: (m) => log(`ledger: ${m}`),
      emit: (event, fields) =>
        sink.emit({ event, time: Date.now() / 1000, identity: identity.identityBlock?.() ?? null, ...fields }),
      production: isProduction(env),
    });
  } else if (String(env.LEDGER_SIGNER || "").trim()) {
    log("ledger: LEDGER_SIGNER is set but the broker checkpoints this ledger; ignored here");
  }
  // A row naming a capability this platform does not define: production refuses
  // to start; otherwise such a lease runs under ReadOnly, call by call.
  try {
    if (gatewayCatalog) assertCatalogCapabilitiesFromEnv(gatewayCatalog, env);
  } catch (e) {
    if (isProduction(env)) throw e;
    log("catalog AXIS capabilities:", e.message || e);
  }
  // GAS_NATIVE_FILE_TOOLS=staged: what Claude Code writes for itself in the
  // project, kept beside the catalog by its owner (shared/native_baseline.js).
  // Without it the setting does not start.
  const nativeFiles = String(env.GAS_NATIVE_FILE_TOOLS ?? "").trim() === "staged";
  let nativeBaseline = null;
  if (nativeFiles) {
    if (!gatewayCatalog) throw new Error("GAS_NATIVE_FILE_TOOLS=staged needs the catalog: its native baseline is the catalog owner's");
    nativeBaseline = loadNativeBaseline(nativeBaselinePath(catalogPath), { catalogSource: gatewayCatalog.source, required: isProduction(env) });
  }
  const roleHelp = catalogRoleHelp(gatewayCatalog);
  // web_fetch, web_search and open_pull_request: the row a call acts under.
  const routeArg = () =>
    z
      .union([z.number(), z.string()])
      .optional()
      .describe(
        `Leave it out: GAS uses the least privileged of this turn's rows that allows the call. Give a row's role_id ordinal, as a number, or its exact label (${roleHelp || "authored catalog"}) ` +
          "to use that row, when GAS asks you to name one. Not a lease id.",
      );
  // What did not reach the developer's checkout: the model's next tool result
  // and the session door say it.
  const landing = createLandingNotes();
  // SANDBOX_SOCKET: run admitted commands in this session's sandbox, each
  // lease in its own directory under its own policy.
  const sandboxing = sessionSandboxFromEnv(env, {
    sessionId: identity.session,
    stateRoot,
    log,
    onRelease: (released) => {
      sessionRegistryTool?.released(released.leaseId);
      serviceTool?.released(released.leaseId, released.reason);
      emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildSandboxRelease(identity, released) });
    },
    onSyncFailed: (failed) =>
      emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildSandboxSyncFailed(identity, failed) }),
    onViewCopyBack: (copied) => nativeView?.copied(copied),
    onSynced: ({ dir, skipped }) => landing.skipped(skipped, dir),
    authorizeHarness: (harness_sha256) => commitHarnessStart(sink, { identity, harness_sha256 }),
    harnessToken: cfg.mcpToken,
    modelAuth: cfg.modelAuth,
  });
  if (sandboxing.executor && createSandbox) sandboxing.executor.create = createSandbox;
  if (!sandboxing.executor && sandboxing.profile.hostFallback) identity.effectiveAxisMode = "per_call";
  // Each turn's lease starts with its work's files (tool_plane/workspace_seed.js).
  const ownSettler = sandboxing.executor ?? hostLeaseSettler(() => leaseCgroups, () => hostCalls);
  const parentLeaseId = String(env.AXIS_PARENT_LEASE_ID || "").trim() || null;
  const seeder = createWorkspaceSeeder({
    sink,
    stateRoot,
    executor:
      settleParent && parentLeaseId
        ? { settle: (id, opts) => (id === parentLeaseId ? settleParent(id) : ownSettler.settle(id, opts)) }
        : ownSettler,
    record: (who, seed) =>
      emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildWorkspaceSeed(who, seed) }),
    log,
    headKey: identity.presentedLeaseId,
    startOver: (work) => staging?.startOver(work) ?? null,
  });
  // The turn owns the checkout head. Catalog children get private copies
  // without moving the head or releasing the source's sandbox workspace.
  function seedCall(call, turnLease) {
    const lease = call.lineage.lease_id;
    if (turnLease && lease === turnLease) return seeder.ensure(call, aside ? { takeHead: false } : undefined);
    const child = turnLease && call.catalogAdmit?.authorities?.some((a) => a.mint && a.lease_id === lease);
    if (child || seeder.tracks(lease)) return seeder.ensure(call, { takeHead: false, keepSource: true });
    return null;
  }
  // GAS_TURN_STAGING=on: the turn's leases share a staging, and a release
  // moves the work's head (gateway/staging_plane.js). The apply program
  // runs as a call of the lease it brings up, on that lease's channel.
  // Not under a catalog whose readers may ignore a row's project, in dev too.
  if (stateRoot && stagingOn(env)) {
    const refused = stagingCatalogRefusal(gatewayCatalog);
    if (refused) throw new Error(refused);
  }
  const staging =
    stateRoot && stagingOn(env)
      ? createStagingPlane({
          stateRoot,
          session: identity.session,
          workRoot: () => (identity.lineageBound ? safeLeaseId(identity.lineage?.campaign_id || identity.lineage?.lease_id) : null),
          currentTurn: () => currentTurn,
          executor: sandboxing.executor,
          leaseInfo: stagingLeaseInfo,
          taint: () => (isTainted() ? taintSummary(identity.taint) : null),
          publishRows: () => publishWriters().map((c) => c.label).filter(Boolean),
          runApply: (leaseId, spec) => runGovernedOnce(spec, exec, null, undefined, leaseId === identity.turnLeaseId ? undefined : leaseId),
          authority: (args) => stagingAuthority(sink, args),
          depend: (args) => recordLeaseDependencies(sink, args),
          startedFrom: (leaseId) => seeder.startedFrom(leaseId),
          askRelease: (ask, apply) => requestReleaseApproval(ask, apply),
          // Under dev the session's developer is its release's approver too,
          // at the session door, with an approver service or without one.
          developerDecides: !isProduction(env),
          autoCheck: (ask) => (autoExit("release") ? checkExit(ask.changes.added, { consult: changesConsult, env }) : null),
          // Under dev, a release approved by its changes' digest is the
          // review --clear-taint stands for, so the developer can pull it.
          onApproved: (e) =>
            isProduction(env)
              ? null
              : clearTaint(
                  { turn: currentTurn, approval_id: e.approval_id },
                  {
                    approver: e.decided_by,
                    clear_taint: { reason: `GAS_PROFILE=dev: release ${e.approval_id} approved by its changes' digest ${e.digest}` },
                  },
                ),
          record: (kind, fields) =>
            emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildStagingEvent(identity, kind, fields) }),
          log,
        })
      : null;
  // The work's staged head generation, null before the head is taken.
  function stagedHeadGeneration() {
    const work = identity.lineageBound ? safeLeaseId(identity.lineage?.campaign_id || identity.lineage?.lease_id) : null;
    const g = work ? staging?.head(work)?.generation : null;
    return Number.isSafeInteger(g) ? g : null;
  }
  // A lease of this turn, as staging needs it: its row's project, envelope and label.
  function stagingLeaseInfo(leaseId) {
    const c = identity.turnLeaseId ? routeCandidates().find((x) => x.lease_id === leaseId) : null;
    return c ? { project: c.grant.project, envelope: c.lease.envelope ?? null, label: c.label } : null;
  }
  const approver =
    approvals === undefined ? approvalClientFromEnv(env, { production: isProduction(env), log }) : approvals;
  const approvalsInFlight = new Set();
  // A turn's held lease an approval replaced → the lease it minted instead.
  const superseded = new Map();
  // The current held turn's approval: its id, held lease and decision (waitOnHold).
  let holdDecision = null;
  // The current turn's hold once approved, for its user at the session door
  // (holdView): what was approved, by whom and when.
  let approvedHold = null;
  let holdWaiting = 0;
  const holdWaitMs = Math.max(0, Number(env.GAS_HOLD_WAIT_S ?? 120) || 0) * 1000;
  // The last approved turn's grant (carryTo): its approval, turn, envelope,
  // category, egress, the lease it minted, and when.
  let grant = null;
  // The catalog's session block caps it; GAS_APPROVAL_CARRY_S can only lower that.
  const carryS = Math.max(0, Number(env.GAS_APPROVAL_CARRY_S ?? 900) || 0);
  const carryMs = Math.min(carryS, gatewayCatalog?.session?.approval_carry_s ?? carryS) * 1000;
  // GAS_TURN_LEASE: `authority` (the default) keeps the turn's lease while
  // the next turn asks for the same authority (keepTo); `turn` mints one per
  // turn, as before.
  const leasePerAuthority = String(env.GAS_TURN_LEASE ?? "").trim().toLowerCase() !== "turn";
  // The turn lease mintTurnIfNeeded minted without a hold or an approval, the
  // turn it was minted for, and what that turn asked for (authorityKey).
  let turnAuthority = null;
  // The grant's lease while a turn that asks for less acts on its own
  // (setAside): its lineage, catalog children and trace, to act on again.
  // No call reaches it until a turn carries it; it ends with the carry window.
  let aside = null;
  // Siblings of earlier turns that no turn uses now, by row label
  // (setAsideRows): { entry, turn, timer }. No call reaches them.
  const asideRows = new Map();
  // The leases of earlier turns that no turn uses now, by the turn's own row
  // (setAsideTurn): its turnAuthority, lineage and timer. No call reaches them.
  const asideTurns = new Map();
  const asideMs = Math.max(0, Number(env.GAS_LEASE_ASIDE_S ?? 900) || 0) * 1000;
  // The outside tools this gateway offers, as a turn's stamp names them
  // (shared/authority_epoch.js). Every lease mint and run admit reports them;
  // the ledger's writer stamps and checks the rest itself.
  function authorityTools() {
    return outsideServers.length ? outside.offered().filter((t) => !t.withdrawn).map((t) => toolId(t.offered, t)) : [];
  }
  // What a lease was granted under, as its ledger row's stamp records it.
  function leaseStamp(leaseId) {
    return leaseId ? parseStamp(sink.leases?.()?.get(leaseId)?.authority_epoch) : null;
  }
  // Does the lease still fit what is in force? The writer answers.
  function stillGranted(leaseId) {
    return authorityStatus(sink, { lease_id: leaseId, tools: authorityTools(), env }).ok;
  }
  // Bind the request's selected grants (not confidence scores) to what the
  // writer currently permits. The broker separately binds the approved subset
  // when it records and spends the approval.
  function authorityOf(cls, labels = []) {
    const rows = (cls?.decisions ?? []).filter((d) => d.selected || d.mint);
    const now = currentAuthority(sink, {
      label: cls?.category ?? null, labels, selected: rows.map((d) => d.label), tools: authorityTools(),
    });
    if (!now?.id || !now.grant_id) return { authority_id: null, grant_id: null };
    const decisions = rows.map((d) => JSON.stringify([d.label, d.action, d.reason, d.envelope, d.egress, d.axis])).sort();
    const request = JSON.stringify([now.id, cls?.envelope, cls?.approval, cls?.egress, decisions]);
    return { authority_id: `sha256:${createHash("sha256").update(request).digest("hex")}`, grant_id: now.grant_id };
  }
  // An outside tool offered after the turn's lease was granted is not under
  // that grant: the turn is admitted again with it first (readmitTurn).
  function outsideGranted(offered, tool) {
    const id = toolId(offered, tool);
    const covers = () => {
      const g = leaseStamp(identity.turnLeaseId);
      return !g || g.tools.includes(id);
    };
    return covers() || (readmitTurn() && covers());
  }

  // GAS_ROW_DESTINATIONS=on: an outside call is admitted by a lease of the
  // turn, its own or a sibling, whose rows all name the tool, and reaches
  // only destinations from the user's own words, the row's pinned values or
  // the own records this turn's results showed (shared/destinations.js). A
  // call no lease admits is put to the approver: this tool under one row,
  // including every held destination. Without an approver it is refused.
  const rowDestinations = String(env.GAS_ROW_DESTINATIONS || "").trim() === "on";
  // An e-mail address or URL in a sending call's other arguments is a
  // destination too; GAS_EMBEDDED_DESTINATIONS=off checks only the named ones.
  const embeddedDestinations = embeddedDestinationsOn(env);
  // The user's own visible words per turn, without classifier fallback.
  const ownWordsByTurn = new Map();
  // What a held turn asked, as the developer it is put to reads it (approver/server.js asked).
  const askedByTurn = new Map();
  const REFUSALS_BEFORE_QUIET = 2;
  let outsideTurn = null;

  // The taint an outside call is asked under, null when untainted: each
  // result that taints makes it another one.
  function taintRef() {
    return isTainted() ? `${identity.taint.taint_id}:${identity.taint.generation ?? 0}` : null;
  }

  // The same synchronous read at admission, before sending, and on result.
  // No startup-catalog fallback when the writer or the lease chain is gone.
  function outsideSnapshot(offered, entry, channelLeaseId) {
    if (closing || entry.withdrawn || identity.held || !identity.turnLeaseId || lastMintedTurn !== currentTurn) return null;
    const tools = authorityTools();
    const tool = toolId(offered, entry);
    if (!tools.includes(tool)) return null;
    const siblings = siblingsOf(identity.catalogAdmit).map((a) => a.lease_id);
    if (channelLeaseId && !siblings.includes(channelLeaseId)) return null;
    const now = outsideAuthority(sink, { turn_id: identity.turnLeaseId, siblings, offered, tool, tools, session: identity.session, taint_ref: taintRef(), env });
    if (!now || (!now.scoped && catalogScopesTools(gatewayCatalog))) return null;
    const cap = planCap(now.turn);
    const within = (row) => !row || siblingDecisions([{ ...row, mint: true }], { cap })[0].mint;
    const grants = now.grants.filter((g) => (!channelLeaseId || g.lease_id === channelLeaseId) && within(g.row));
    const extensions = channelLeaseId ? [] : now.extensions.filter(within)
      .sort((a, b) => a.tools.length - b.tools.length || a.role_id - b.role_id);
    const key = JSON.stringify([identity.session, currentTurn, identity.turnLeaseId, now.digest, cap,
      identity.taint?.generation ?? 0, isTainted(), tools.sort()]);
    return { key, grants, extensions, digest: now.digest, scoped: now.scoped };
  }
  // A held outside call put to the approver; resolves its decision, or
  // { decision: "unavailable" } with no approver or no answer in time.
  async function askOutsideCall({ offered, entry, args, reason, grant, digest, destinations }) {
    if (!approver) return { decision: "unavailable", reason: "no_approver" };
    const { label, lease_id } = grant;
    const held = destinations[0] ?? null;
    const waitMs = holdWaitMs || 120_000;
    const approval = {
      approval_id: randomUUID(),
      kind: "outside_call",
      session: identity.session,
      turn: currentTurn,
      call: {
        offered,
        server: entry.server,
        tool: entry.name,
        tool_digest: entry.digest,
        tool_id: toolId(offered, entry),
        catalog_digest: digest,
        lease_id,
        args,
        reason,
        row: label,
        ...(reason === "not_in_row" ? { row_digest: grant.row.row_digest, taint_ref: taintRef() } : {}),
        destinations,
        held,
      },
      wait_s: waitMs / 1000,
      requester: requester(),
      taint: isTainted() ? taintSummary(identity.taint) : null,
      requested_at: Date.now() / 1000,
    };
    const expected = outsideCallDigest(approval);
    if (!expected) return { decision: "unavailable", reason: "unreviewable_action" };
    approval.call_digest = expected;
    const shown = {
      ...approval,
      call: {
        offered,
        reason,
        row: label,
        lease_id,
        destination_count: destinations.length,
        args_digest: ingressDigest(JSON.stringify(args ?? {})),
        held: held ? { arg: held.arg, reason: held.reason ?? null, value_digest: ingressDigest(String(held.value ?? "")) } : null,
      },
    };
    emitApproval("pending", shown);
    log(`turn ${currentTurn}: ${offered} held (${reason}${label ? `, row ${label}` : ""}): approval ${approval.approval_id} requested`);
    let timer;
    const late = new Promise((resolve) => {
      timer = setTimeout(() => resolve({ decision: "unavailable", reason: "no_answer_in_time" }), waitMs);
    });
    let d = await Promise.race([approver.request(approval), late]).finally(() => clearTimeout(timer));
    if (d?.decision === "approved" && (d.type !== "decision" || d.approval_id !== approval.approval_id ||
        d.call_digest !== expected || outsideCallDigest(approval) !== expected)) {
      d = { decision: "unavailable", reason: "wrong_action" };
    }
    emitApproval("decided", {
      approval_id: approval.approval_id,
      call_digest: expected,
      kind: "outside_call",
      turn: approval.turn,
      offered,
      reason,
      row: label ?? null,
      decision: d.decision,
      approver: d.approver ?? null,
      approver_uid: d.approver_uid ?? null,
      approver_source: d.approver_source ?? null,
      approver_role: d.approver_role ?? null,
      latency_ms: Math.round(((d.decided_at ?? Date.now() / 1000) - approval.requested_at) * 1000),
    });
    log(`turn ${currentTurn}: ${offered} approval ${approval.approval_id} ${d.decision}`);
    return { ...d, approval_id: approval.approval_id };
  }
  // The approver's yes to a tool no row of the turn grants counts once the
  // broker holds its record, which the approver writes on its own broker
  // socket, and this gateway, still waiting, takes it. Without a broker
  // process the gateway is the writer and records it itself, as a development
  // broker takes the gateway's word.
  function takeApprovedTool(d, { lease_id, label, tool, turn, row_digest, taint_ref }) {
    const ask = { approval_id: d.approval_id, session: identity.session, lease_id };
    if (sink?.brokerRemote) {
      const took = sink.brokerRemote.takeOutsideTool(ask);
      if (!took.ok) log(`outside tool ${tool}: approval ${d.approval_id} not taken (${took.reason})`);
      return;
    }
    const parsed = approvalRecordFromWire(sink, {
      kind: "outside_tool",
      approval_id: d.approval_id,
      session: identity.session,
      turn,
      held_lease_id: lease_id,
      category: label,
      tool,
      row_digest,
      taint_ref,
      approver: d.approver ?? null,
      approver_uid: d.approver_uid ?? null,
      approver_source: d.approver_source ?? null,
      approver_role: d.approver_role ?? null,
      decided_at: d.decided_at ?? null,
    }, { catalog: sink.authorityCatalog?.current?.()?.catalog ?? null });
    let out = parsed.ok ? sink.recordApproval(parsed.row) : parsed;
    if (out.ok) out = takeOutsideTool(sink, ask);
    if (!out.ok) log(`outside tool ${tool}: approval ${d.approval_id} not recorded (${out.reason})`);
  }
  async function admitOutsideCall(offered, entry, args, channelLeaseId) {
    const refused = { ok: false, why: "not_granted" };
    const turn = currentTurn;
    await awaitChecks();
    if (turn !== currentTurn || (!channelLeaseId && !outsideGranted(offered, entry))) return refused;
    const snapshot = () => outsideSnapshot(offered, entry, channelLeaseId);
    const start = snapshot();
    if (!start) return refused;
    if (outsideTurn?.key !== start.key) {
      outsideTurn = { key: start.key, sources: new Map(), approved: new Map(), refused: new Map() };
    }
    const st = outsideTurn;
    const words = ownWordsByTurn.get(currentTurn) ?? "";
    const tool = `${offered}@${entry.digest}`;
    const refusals = st.refused.get(tool) ?? 0;
    const grants = start.grants;
    const fields = { turn };
    let widen = false;
    if (!grants.length) {
      const row = start.extensions[0];
      if (!row) return { ok: false, why: "not_in_row", fields: { widen_row: null } };
      if (refusals >= REFUSALS_BEFORE_QUIET) return { ok: false, why: "not_in_row", fields: { widen_row: row.label, widen_decision: "refused_this_turn" } };
      widen = true;
      // Asked about under the turn's lease; granted only once the broker
      // holds the approver's record of it (approved_row).
      grants.push({ lease_id: identity.turnLeaseId, label: row.label, row, by: "approved_row", asked: true });
    }
    // Prefer a grant that needs no exception. Evidence never moves between
    // rows, even if another lease could also have fetched the same result.
    let chosen;
    for (const g of grants) {
      const sourceKey = JSON.stringify([g.lease_id, g.label]);
      const policyKey = JSON.stringify([sourceKey, tool]);
      const owned = new Set();
      for (const [source, values] of st.sources.get(sourceKey) ?? []) {
        if (g.row?.destinations?.own_records?.[source]) for (const v of values) owned.add(v);
      }
      const approved = new Set(st.approved.get(policyKey));
      const check = () => destinationCheck({ row: g.row, offered, args, ownWords: words, owned, approved, embedded: embeddedDestinations });
      const result = check();
      if (!chosen || result.ok) chosen = { g, sourceKey, policyKey, approved, check, result };
      if (result.ok) break;
    }
    const { g, sourceKey, policyKey, approved, check, result } = chosen;
    let asked = g.asked === true;
    const current = () => {
      if (outsideTurn !== st || pendingChecks.size || tool !== `${offered}@${entry.digest}`) return false;
      const live = snapshot();
      if (!live || live.key !== st.key) return false;
      if (asked) return live.extensions.some((r) => r.label === g.label);
      return live.grants.some((a) => a.lease_id === g.lease_id && a.label === g.label && a.by === g.by);
    };
    if (result.invalid) return { ok: false, why: "destination_held", fields };
    const destinations = result.required ?? [];
    if (!widen) Object.assign(fields, { lease_id: g.lease_id, label: g.label, by: g.by });
    if (destinations.length) {
      const { arg, reason, value } = destinations[0];
      fields.held = { arg, reason, value_digest: ingressDigest(value) };
      fields.destination_count = destinations.length;
    }
    if (widen || destinations.length) {
      const reason = widen ? "not_in_row" : "destination_held";
      const taint_ref = taintRef();
      const d = await askOutsideCall({ offered, entry, args, reason, grant: g, digest: start.digest, destinations });
      if (!current()) return refused;
      if (widen) Object.assign(fields, { widen_row: g.label, widen_approval_id: d.approval_id ?? null, widen_decision: d.decision });
      if (destinations.length) Object.assign(fields, { destination_approval_id: d.approval_id ?? null, destination_decision: d.decision });
      if (d.decision !== "approved") {
        if (widen) st.refused.set(tool, refusals + 1);
        return { ok: false, why: reason, fields };
      }
      for (const { value } of destinations) approved.add(destinationKey(value));
      if (!check().ok) return refused;
      if (widen) {
        takeApprovedTool(d, { lease_id: g.lease_id, label: g.label, tool: toolId(offered, entry), turn, row_digest: g.row.row_digest, taint_ref });
        asked = false;
        if (!current()) return { ok: false, why: "not_in_row", fields: { ...fields, widen_recorded: false } };
      }
    }
    return {
      ok: true,
      fields: { ...fields, lease_id: g.lease_id, label: g.label, by: g.by },
      // The outbound consult may have waited. Only cache what is still
      // authorized when actually dispatching, never a partial approval.
      recheck() {
        if (!current()) return false;
        if (widen) st.refused.delete(tool);
        if (destinations.length) {
          const saved = st.approved.get(policyKey) ?? new Set();
          for (const v of approved) saved.add(v);
          st.approved.set(policyKey, saved);
        }
        return true;
      },
      observe(text) {
        if (!g.row?.destinations?.own_records?.[offered] || !current()) return;
        const sources = st.sources.get(sourceKey) ?? new Map();
        const values = sources.get(offered) ?? new Set();
        for (const v of ownRecordValues(g.row, offered, text)) values.add(v);
        sources.set(offered, values);
        st.sources.set(sourceKey, sources);
      },
    };
  }
  // Leases whose `export` this session froze.
  const exported = new Set();
  // Ended turns' leases a retire kept ACTIVE for an export; the session's end revokes them.
  const keptTurns = new Set();
  // lease_id → its channel's server (bindLeaseChannels), one per catalog child in force.
  const leaseServers = new Map();
  const leaseChannelFailures = new Set();
  let leaseChannelDir = null;
  let leaseChannelSync = Promise.resolve();
  // GAS_PLANNING=on serves the planning tools (gateway/planning.js);
  // GAS_PLAN_FIRST=on also starts every turn ReadOnly, so a turn acts only
  // under the execution lease its approved plan mints.
  const planFirst = String(env.GAS_PLAN_FIRST || "").trim() === "on";
  const planning = planFirst || String(env.GAS_PLANNING || "").trim() === "on";
  const planDir = plansDir(cfg.auditDb, env);
  // A push needs a named approver, and production has no GATEWAY_APPROVER.
  // Only a lease the approver service released has one here: the approved
  // turn's, and the catalog leases whose labels that approval named.
  const leaseApprover = new Map();

  let currentTurn = 0;
  let classifyCounter = 0;
  let lastMintedTurn = -1;
  // Leases this session ended at a turn boundary or an approval, whose
  // native calls are still kept (GAS_NATIVE_FILE_TOOLS=staged; native_view.js).
  const endedHere = new Set();
  let turnTrace = null; // the trace of the turn identity.turnLeaseId belongs to
  // The turn and lease a plan's approval minted, while they stand.
  let approvedPlan = null;
  let sessionStart = null; // memoized once-only session start promise
  let lineageSettled = () => {};
  // Settles once the session's start has tried to bind its work-root.
  const lineageDone = new Promise((resolve) => {
    lineageSettled = resolve;
  });
  let sessionStarted = null; // its axis.session_start row, and the axis.session_end that ends it
  let sessionEnded = null;
  // What the launcher opened of the harness (shared/harness_launch.js).
  const harnessLaunch = harnessLaunchFromEnv(env);
  let door = null; // GATEWAY_SESSION_DOOR (session_door.js), set below
  let serviceTool = null; // GAS_SERVICE_PORTS (service_tool.js), set below
  // With a door, the bearer for /mcp and model calls once the session is bound:
  // minted then, and handed only to the account the kernel named at the door.
  // The pinned token stops being one, so another desk user who can read it
  // cannot call into this session.
  let sessionToken = null;
  const currentToken = () => (door && door.isBound() ? sessionToken : cfg.mcpToken);
  let lineageStart = null; // the work-root's last answer (commitLineageStart), for the door

  // Bind the session's work-root. The session door's ask is for this start
  // only: newWork is AXIS_NEW_WORK, which the configuration cannot carry, and
  // resume presents that lease as AXIS_LEASE_ID would. A resume that does not
  // bind leaves the lineage as it was, so the session can still ask for new work.
  // A start refused for the rows it asked for is remembered: a call, which
  // asks nothing (`ask` null), then starts no other work in its place, with
  // other rows or without the refused work's taint. Only the door's next
  // start replaces it.
  let refusedStart = null;
  function startLineage(ask = null) {
    if (!ask && refusedStart) return refusedStart;
    const { newWork = false, resume = null, ceiling = null } = ask ?? {};
    const before = { lease_id: identity.lineage.lease_id, campaign_id: identity.lineage.campaign_id };
    if (resume && before.lease_id && before.lease_id !== resume) {
      // The configuration names other work (AXIS_LEASE_ID).
      lineageStart = { ok: false, minted: false, lookup: false, lease: null, code: LEASE_CODE.conflicting_intent, candidates: null };
      return lineageStart;
    }
    if (resume) identity.lineage.lease_id = resume;
    const s = commitLineageStart(sink, {
      identity,
      env: newWork ? { ...env, AXIS_NEW_WORK: "1" } : env,
      ceiling,
      ...workStart,
    });
    refusedStart = ceilingRefused(s) ? s : null;
    if (resume && !identity.lineageBound) Object.assign(identity.lineage, before);
    lineageStart = s;
    if (s?.ok && typeof identity.rememberWallet === "function") {
      identity.rememberWallet({ lease_id: identity.lineage.lease_id });
    }
    if (s?.ok) bindConversation();
    if (s?.ok) inheritWorkTaint();
    // A taint whose rows were written before the work was bound names no work-root.
    if (s?.ok && identity.taint && !identity.taint.rooted) inheritedPending = true;
    // A start after session_start records it now; the first start records it
    // after session_start (ensureSession).
    if (s?.ok && identity.started) recordInherited();
    return s;
  }

  // Boots the session sandbox once the session has its work-root, which starts
  // the guest harness under HARNESS_IN_VM: nothing else would, as the harness
  // is what makes the calls that would otherwise boot it. A boot that failed
  // after the work was bound is tried again by the next door start, which
  // would otherwise find the work bound and boot nothing.
  let warmFailed = false;
  async function warmSessionSandbox() {
    if (sandboxing.executor && (experiment || envFlagOn(env.SANDBOX_PREWARM) || envFlagOn(env.HARNESS_IN_VM))) {
      try {
        const binding = await sandboxing.executor.warm();
        if (experiment && !binding) throw new Error("GAS_EXPERIMENTAL_AXIS_MODE requires a verified session sandbox");
        if (binding) identity.effectiveAxisMode = binding.axis_mode;
        warmFailed = false;
        return binding;
      } catch (e) {
        warmFailed = true;
        throw e;
      }
    }
  }

  // Session start, parity with the stdio connector's ensureSessionStarted:
  //   (1) mint the work-root lease + remember it in the wallet;
  //   (2) stamp D0 gating/chokepoint attestation on axis.session_start;
  // Catalog admission is each user turn's (classifyTurn), never the session's.
  // Memoized so concurrent inference + tool paths start the session exactly once.
  // With a session door, the start waits for the session's user to be bound there.
  function ensureSession() {
    if (!sessionStart) {
      sessionStart = (async () => {
        if (door) await door.bound;
        const startedAt = Date.now();
        startOutside();
        const gating_attested = gatingAttestedFromEnv(env);
        const chokepoint = resolveChokepoint(env);
        const extra = {};
        if (gating_attested !== undefined) extra.gating_attested = gating_attested;
        if (chokepoint !== undefined) extra.chokepoint = chokepoint;
        const limitsDigest = leaseLimitsDigest(env);
        if (limitsDigest) extra.lease_limits_digest = limitsDigest;
        if (harnessLaunch) extra.harness_launch = harnessLaunch;
        if (door) extra.session_door = { pid: door.startedBy().pid };
        else if (kernelUser) extra.session_door = { session: kernelUser.session };
        if (nativeBaseline) extra.native_file_tools = { mode: "staged", baseline_digest: nativeBaseline.digest, baseline_entries: nativeBaseline.entries.length };
        const delegatedBy = env.AXIS_PARENT_SESSION ? parseTraceparent(env.TRACEPARENT) : null;
        if (delegatedBy) extra.delegated_by = delegatedBy;
        extra.profile = gasProfile(env);
        // Bind first, then emit: session_start is the campaign bookend.
        const s = startLineage(door?.firstAsk());
        lineageSettled();
        if (s && !s.ok) {
          identity.catalogAdmit = { skipped: true, reason: s.code || "unknown_lease", authorities: [] };
        }
        // Experiments must compare all four pins before reporting a
        // binding. Leave the normal lazy launch and door retries intact.
        if (experiment && s?.ok) extra.binding = await warmSessionSandbox();
        extra.wallMs = Date.now() - startedAt;
        // close() writes axis.session_end only for a started identity.
        identity.start();
        if (dcSession) extra.defenseclaw_session = "on";
        try {
          sessionStarted = buildSessionStart(identity, extra);
          sink.emit(sessionStarted);
        } catch (e) {
          log("session_start failed:", e.message || e);
        }
        // Project memory nobody named by GAS_PROJECT_MEMORY_REF: the session
        // starts tainted, before its first turn or catalog lease is minted.
        const memoryTaint = projectMemoryTaint(harnessLaunch);
        if (memoryTaint) {
          try {
            taintSession(identity.session, currentTurn, memoryTaint);
          } catch (e) {
            log("project memory taint not recorded:", e.message || e);
          }
        }
        // The same for the project's skills from such a commit.
        const skillsTaint = developerSkillsTaint(harnessLaunch);
        if (skillsTaint) {
          try {
            taintSession(identity.session, currentTurn, skillsTaint);
          } catch (e) {
            log("project skills taint not recorded:", e.message || e);
          }
        }
        if (dcSession) await dcSession.start();
        recordInherited();
        if (!experiment && s?.ok) await warmSessionSandbox();
        if (!identity.catalogAdmit) {
          identity.catalogAdmit = { skipped: true, reason: "classify_owns_admit", authorities: [] };
        }
      })();
    }
    return sessionStart;
  }

  // The harness conversation the launcher named (GAS_HARNESS_CONVERSATION_ID)
  // belongs to the work-root the broker bound for this session, once.
  let conversationBound = false;
  function bindConversation() {
    if (conversationBound || !identity.lineageBound) return;
    conversationBound = true;
    try {
      const bound = bindHarnessConversation({
        env,
        auditDb: cfg.auditDb,
        rootLeaseId: identity.lineage.campaign_id || identity.lineage.lease_id,
      });
      if (bound) {
        emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildHarnessConversation(identity, bound) });
      }
    } catch (e) {
      log("harness conversation binding failed:", e.message || e);
    }
  }

  // Revoking a lease also ends whatever its commands still run (lease_cgroups.js).
  function retire(leaseId, { turnEnd = false, over = false, end = null } = {}) {
    // Ordinary replacement/close ends all commands too, but, unlike an
    // explicit stop, can leave already-staged versions for a later turn.
    // `end` (LEASE_END) is any other ordinary end: work received from the
    // lease still stands after it (broker/checks.js dependencyStanding).
    const revoked = turnEnd ? retireTurnCone(sink, leaseId, [], { over }).revoked : retireLeaseCone(sink, leaseId, end ? { end } : {});
    for (const id of revoked) {
      hostCalls.end(id);
      void leaseCgroups?.release(id);
      leaseApprover.delete(id);
    }
    return revoked;
  }

  // A turn's catalog leases other than its own: its siblings.
  function siblingsOf(admit) {
    return (admit?.authorities ?? []).filter((a) => a?.mint && a.lease_id && !a.turn_row);
  }

  // A turn's lease re-minted within its turn takes its siblings with it.
  function retireWithSiblings(leaseId) {
    const revoked = retire(leaseId, { turnEnd: true });
    for (const s of siblingsOf(identity.catalogAdmit)) revoked.push(...retire(s.lease_id, { turnEnd: true }));
    return revoked;
  }

  // A turn's lease ends with the turn, or with its narrowing for taint, with
  // everything under it and its `siblings`, except a lease that froze an
  // export and the leases between it and the turn's or sibling's
  // (retireTurnCone): the push, in a later turn, is granted only while its
  // writer and the writer's ancestors are ACTIVE (walkForPublish). The kept
  // leases' commands still end with the turn, and no call can claim one after it.
  // `over`: the turn itself is over (retireTurnCone).
  function retireTurnLease(leaseId, siblings = siblingsOf(identity.catalogAdmit), { over = false } = {}) {
    const revoked = [];
    const kept = [];
    for (const id of [leaseId, ...siblings.map((s) => s.lease_id)].filter(Boolean)) {
      const r = retireTurnCone(sink, id, [...exported], { over });
      revoked.push(...r.revoked);
      kept.push(...r.kept);
      if (r.kept.length) keptTurns.add(id);
    }
    for (const id of revoked) {
      void leaseCgroups?.release(id);
      leaseApprover.delete(id);
    }
    if (!kept.length) return { revoked, kept };
    for (const id of kept) void leaseCgroups?.release(id);
    const gone = new Set(kept);
    if (Array.isArray(identity.catalogAdmit?.authorities)) {
      identity.catalogAdmit = {
        ...identity.catalogAdmit,
        authorities: identity.catalogAdmit.authorities.filter((a) => !gone.has(a?.lease_id)),
      };
      void syncLeaseChannels();
    }
    return { revoked, kept };
  }

  // The next turn revokes this turn's lease and everything under it, or sets
  // the lease aside (setAsideTurn), which ends the turn: axis.turn_end, on the
  // ended turn's trace and lineage, names every lease the revoke reached, and
  // those set aside for a later turn (setAsideRows).
  function endTurn(nextTurn) {
    const leaseId = identity.turnLeaseId;
    const { aside: setAsideIds, retire: ending } = setAsideRows(lastMintedTurn, siblingsOf(identity.catalogAdmit));
    const { waits, under, held } = setAsideTurn(leaseId);
    if (waits) setAsideIds.unshift(leaseId);
    else endedHere.add(leaseId);
    const { revoked: ended, kept: exporters } = retireTurnLease(waits ? null : leaseId, ending, { over: true });
    const kept = [...held, ...exporters];
    const revoked = [...new Set([...under, ...ended])];
    if (!waits) seeder.retired(leaseId);
    emitDurable({
      sqliteSink: sink,
      fallbackSink: fallback,
      event: buildTurnEnd(identity, turnTrace, {
        turn: lastMintedTurn,
        lease_id: leaseId,
        reason: "next_turn",
        next_turn: nextTurn,
        revoked,
        ...(kept.length ? { kept } : {}),
        ...(setAsideIds.length ? { aside: setAsideIds } : {}),
      }),
    });
    clearTurnLease();
    turnTrace = null;
  }

  // What a sibling was minted for: its row, envelope, egress and AXIS
  // capabilities after the taint cap, and the taint the session held. A later
  // turn whose decision for the row has the same key may keep that lease.
  function siblingKey(d) {
    const list = (items) => (Array.isArray(items) ? items.map((i) => JSON.stringify(i)).sort() : []);
    return JSON.stringify([d.label, d.envelope ?? null, list(d.egress), list(d.axis), taintNow()]);
  }

  // Whether lease `id` lives, and none of the work it holds is from a lease
  // since stopped: the ledger's writer says, since with a broker only it sees
  // what a lease depends on. Names no source, so it records nothing.
  function workStands(id) {
    return Boolean(id) && recordLeaseDependencies(sink, { lease_id: id, sources: [] }).ok === true;
  }

  // Whether what runs beside the calls, an open service or an install that
  // waited for an approval, may go on under lease `id`: as a call would, so
  // not on a lease set aside for a later turn.
  function leaseUsable(id) {
    const waits = [...asideTurns.values()].some((a) => a.leaseId === id) || [...asideRows.values()].some((a) => a.entry.lease_id === id);
    return !waits && workStands(id);
  }

  // Whether a later turn may act on lease `id`: also only once it was given
  // the work's files.
  function leaseLive(id) {
    return Boolean(id) && !seeder.refused(id) && workStands(id);
  }

  // A turn's siblings its next turn does not use stay ACTIVE, with their
  // files, for up to GAS_LEASE_ASIDE_S, out of reach of every call, for a
  // later turn that asks for their row with the same grant (takeBackRow). One
  // minted on an approval is not set aside: an approval answers its own turn.
  // GAS_TURN_LEASE=turn or GAS_LEASE_ASIDE_S=0 ends them with their turn.
  // Returns the leases set aside, and those to retire with the turn.
  function setAsideRows(turn, siblings) {
    const aside = [];
    const retire = [];
    for (const s of siblings) {
      if (!asideMs || !leasePerAuthority || !s.keep_key || s.reason === "approved" || !leaseLive(s.lease_id)) {
        retire.push(s);
        continue;
      }
      const before = asideRows.get(s.label);
      if (before) endAsideRow(s.label, before.entry.lease_id);
      const timer = setTimeout(() => endAsideRow(s.label, s.lease_id), asideMs);
      timer.unref?.();
      asideRows.set(s.label, { entry: s, turn, timer });
      aside.push(s.lease_id);
    }
    if (aside.length) log(`turn ${turn}: siblings ${aside.join(",")} set aside for up to ${asideMs / 1000}s`);
    return { aside, retire };
  }

  // A sibling set aside, for the decision `d` of a new turn, when its row's
  // grant is the same, it still fits what is in force, and its lease as it
  // stands fits beside the new turn's (siblingFits, with the turn's caps in
  // `beside`); it leaves the set. One that no longer fits ends.
  function takeBackRow(d, beside) {
    const a = asideRows.get(d.label);
    if (!a || a.entry.keep_key !== siblingKey(d)) return null;
    const store = sink.leases?.();
    if (!leaseLive(a.entry.lease_id) || !stillGranted(a.entry.lease_id) || !siblingFits(store, store?.get?.(a.entry.lease_id), beside)) {
      endAsideRow(d.label, a.entry.lease_id);
      return null;
    }
    asideRows.delete(d.label);
    clearTimeout(a.timer);
    return { ...a.entry, kept_from: a.turn };
  }

  function endAsideRow(label, leaseId) {
    const a = asideRows.get(label);
    if (!a || a.entry.lease_id !== leaseId) return;
    asideRows.delete(label);
    clearTimeout(a.timer);
    retireTurnLease(leaseId, [], { over: true });
    log(`turn ${a.turn}: set-aside sibling ${leaseId} (${label}) ended`);
  }

  function endAsideRows() {
    for (const [label, a] of [...asideRows]) endAsideRow(label, a.entry.lease_id);
  }

  // A turn's own lease, when the next turn asks for another authority, stays
  // ACTIVE with its files for up to GAS_LEASE_ASIDE_S, as its siblings do, for
  // a later turn that asks for exactly its authority again (takeBackTurn).
  // Its commands, and every lease under it, end now. Only with staging, which
  // brings its copy up to what the turns in between committed before its next
  // call; and only a lease keepTo could keep, that froze no export (its writer
  // has its own rule, retireTurnLease) and was minted under the taint the
  // session holds. One per row: a newer one ends the one before it. Returns
  // whether it waits, the leases under it that ended, and those kept for an
  // export of their own.
  function setAsideTurn(leaseId) {
    const ends = { waits: false, under: [], held: [] };
    if (!asideMs || !staging || !leasePerAuthority || identity.held) return ends;
    if (!turnAuthority || turnAuthority.leaseId !== leaseId || exported.has(leaseId) || !leaseLive(leaseId)) return ends;
    if (JSON.parse(turnAuthority.key).taint !== taintNow()) return ends;
    const { revoked: under, kept } = retireTurnCone(sink, leaseId, [...exported], { aside: true });
    for (const id of under) {
      void leaseCgroups?.release(id);
      leaseApprover.delete(id);
    }
    // A broker from before `aside` ended the lease too.
    if (!leaseLive(leaseId)) return { ...ends, under };
    const row = turnAuthority.category;
    endAsideTurn(row);
    const timer = setTimeout(() => endAsideTurn(row, leaseId), asideMs);
    timer.unref?.();
    const { lineage } = identity;
    asideTurns.set(row, {
      ...turnAuthority,
      lineage: {
        ...lineage,
        egress: Array.isArray(lineage.egress) ? [...lineage.egress] : [],
        axis: Array.isArray(lineage.axis) ? [...lineage.axis] : [],
      },
      timer,
    });
    turnAuthority = null;
    void leaseCgroups?.release(leaseId);
    serviceTool?.released(leaseId, "set_aside");
    log(`turn ${lastMintedTurn}: lease ${leaseId} set aside for up to ${asideMs / 1000}s`);
    return { waits: true, under, held: kept.filter((id) => id !== leaseId) };
  }

  // The lease set aside whose authority is exactly what `turn` asks for, which
  // leaves the set; null when there is none. One that no longer lives, or no
  // longer fits what is in force, ends.
  function takeBackTurn(turn) {
    const key = asideTurns.size ? authorityKey(turn) : null;
    const [row, a] = [...asideTurns].find(([, t]) => key && t.key === key) ?? [];
    if (!a) return null;
    if (!leaseLive(a.leaseId) || !stillGranted(a.leaseId)) {
      endAsideTurn(row);
      return null;
    }
    asideTurns.delete(row);
    clearTimeout(a.timer);
    return a;
  }

  function endAsideTurn(row, leaseId = asideTurns.get(row)?.leaseId) {
    const a = asideTurns.get(row);
    if (!a || a.leaseId !== leaseId) return;
    asideTurns.delete(row);
    clearTimeout(a.timer);
    endedHere.add(leaseId);
    retireTurnLease(leaseId, [], { over: true });
    seeder.retired(leaseId);
    log(`turn ${a.turn}: set-aside lease ${leaseId} (${row}) ended`);
  }

  // The turn acts on the lease `a` again. The work's head follows it, as it
  // would a new lease, so a later session starts from a lease that lives.
  function resumeTurnLease({ lineage, timer: _timer, ...authority }) {
    identity.held = null;
    approvedHold = null;
    Object.assign(identity.lineage, lineage);
    identity.turnLeaseId = authority.leaseId;
    turnAuthority = authority;
    if (aside || !seeder.tracks(authority.leaseId)) return;
    try {
      writeHead(stateRoot, identity.presentedLeaseId || lineage.campaign_id, authority.leaseId);
    } catch (e) {
      log(`workspace head to ${authority.leaseId}: ${e.message || e}`);
    }
  }

  function clearTurnLease() {
    identity.turnLeaseId = null;
    identity.catalogAdmit = null;
    void syncLeaseChannels();
  }

  // The turn's row is one its work may not reach (shared/session_ceiling.js):
  // a refused call and an approved plan say so.
  function noteOutsideCeiling(turn, r) {
    identity.outsideCeiling = r?.outside_ceiling ? { turn, label: r.outside_ceiling, rows: r.ceiling ?? [] } : null;
  }

  // Mint once per turn after the envelope is in memory. Classify path does this
  // before inference; runTool is the fallback when classify did not run.
  // Previous turn's cone is revoked so catalog children do not accumulate.
  function mintTurnIfNeeded(turn) {
    if (turn === lastMintedTurn) return;
    noteOutsideCeiling(turn, null);
    try {
      staging?.turnStarted(turn);
    } catch (e) {
      log(`staging: carrying the staging into turn ${turn} failed: ${e.message || e}`);
    }
    if (aside && aside.lease_id !== grant?.lease_id) endAside(turn);
    // A previous approval or lease is not a decision on this prompt's check.
    const needsConfirmation = turnState.get(identity.session, turn)?.consult?.class === "confirm";
    const from = needsConfirmation ? null : carryTo(turn);
    if (from) {
      if (aside && from.lease_id === aside.lease_id) takeAside(turn);
      lastMintedTurn = turn;
      turnTrace = infProxy.traceState.ensure();
      noteTurnTrace(turn, turnTrace);
      void syncLeaseChannels();
      emitApproval("carried", {
        approval_id: from.approval_id,
        state: from.state,
        from_turn: from.turn,
        turn,
        envelope: from.envelope,
        category: from.category,
        lease_id: identity.turnLeaseId,
      });
      log(`turn ${turn}: asks no more than turn ${from.turn}'s ${from.state} ${from.envelope}; keeps lease ${identity.turnLeaseId}`);
      return;
    }
    if (!asksLess(turn)) endAside(turn);
    else if (identity.turnLeaseId === grant.lease_id) setAside();
    const kept = needsConfirmation ? null : keepTo(turn);
    const back = kept || needsConfirmation ? null : takeBackTurn(turn);
    const same = kept ?? back;
    if (same) {
      // The turn's lease is kept, or taken back once the turn before this one
      // has ended; each sibling is kept only for a row this turn asks for
      // with the same grant, and the others are set aside.
      const prev = lastMintedTurn;
      let revoked = [];
      if (back) {
        if (identity.turnLeaseId) endTurn(turn);
        resumeTurnLease(back);
      } else {
        const { retire: ending } = setAsideRows(prev, siblingsOf(identity.catalogAdmit));
        revoked = retireTurnLease(null, ending, { over: true }).revoked;
      }
      lastMintedTurn = turn;
      turnTrace = infProxy.traceState.ensure();
      const cls = turnState.get(identity.session, turn);
      const lease = sink.leases?.()?.get?.(identity.turnLeaseId);
      if (cls?.decisions && lease) admitTurnCatalog(cls, cls.decisions, { lease, held: false }, { keep: takeBackRow });
      else void syncLeaseChannels();
      if (back) noteTurnTrace(turn, turnTrace);
      // For a lease taken back, the turn before named these in its axis.turn_end.
      const setAsideIds = back ? [] : [...asideRows.values()].filter((a) => a.turn === prev).map((a) => a.entry.lease_id);
      emitDurable({
        sqliteSink: sink,
        fallbackSink: fallback,
        event: buildTurnLeaseKept(identity, turnTrace, {
          turn,
          from_turn: same.turn,
          lease_id: identity.turnLeaseId,
          envelope: same.envelope,
          category: same.category,
          catalog: siblingsOf(identity.catalogAdmit).map((a) => a.lease_id),
          ...(setAsideIds.length ? { aside: setAsideIds } : {}),
          ...(revoked.length ? { revoked } : {}),
        }),
      });
      log(`turn ${turn}: asks for turn ${same.turn}'s authority; ${back ? "takes back" : "keeps"} lease ${identity.turnLeaseId}`);
      return;
    }
    if (identity.turnLeaseId) endTurn(turn);
    identity.held = null;
    approvedHold = null;
    const r = mintTurnChild({
      sink,
      identity,
      turn,
      env,
      envelopeSource: turnSource(),
      approver: isTainted() ? null : env.GATEWAY_APPROVER || null,
      catalog: gatewayCatalog,
      tools: authorityTools(),
    });
    noteOutsideCeiling(turn, r);
    if (r.minted) {
      lastMintedTurn = turn;
      identity.turnLeaseId = r.lease.lease_id;
      turnTrace = infProxy.traceState.ensure();
      noteTurnTrace(turn, turnTrace);
      const cls = turnState.get(identity.session, turn);
      if (cls?.decisions) admitTurnCatalog(cls, cls.decisions, r, { keep: takeBackRow });
      // Not kept for the next turn: the rows in force may be wider by then.
      const key = r.held || r.outside_ceiling ? null : authorityKey(turn);
      turnAuthority = key ? { leaseId: r.lease.lease_id, turn, key, envelope: r.envelope, category: r.category ?? null } : null;
      log(
        `turn ${turn}: minted child ${r.lease.lease_id} ` +
          `envelope=${r.envelope} category=${r.category || "?"}` +
          (r.outside_ceiling ? ` (${r.outside_ceiling} is outside the rows this work started with: ReadOnly)` : ""),
      );
      if (r.held) requestTurnApproval(turn, r.lease.lease_id);
    } else if (r.held) {
      lastMintedTurn = turn;
      log(
        `turn ${turn}: ${r.envelope} held (${r.reason}) — acting ReadOnly until re-admission`,
      );
    }
  }

  // A follow-up from the user ("try again", "continue") is a new turn. While
  // the current turn's approval is pending, a new turn that asks for no wider
  // envelope, no other category and no other egress keeps the held lease and
  // that approval. Within GAS_APPROVAL_CARRY_S of it being approved, only a
  // turn of the approved category does, and no wider: one with no category
  // or another gets a lease of its own, and if it is ReadOnly the approved
  // lease is set aside for a later turn that asks for it again (asksLess).
  // A turn that asks for more, a classifier that failed, or a tainted
  // session ends the turn as before.
  function carryTo(turn) {
    if (!carryMs || !identity.turnLeaseId || isTainted()) return null;
    const cls = turnState.get(identity.session, turn);
    if (!cls || cls.source === "fail_closed") return null;
    let from = null;
    const held = identity.held;
    if (held?.state === "pending" && holdDecision?.approval_id === held.approval_id && holdDecision.held_lease_id === identity.turnLeaseId) {
      from = { ...held, state: "pending", lease_id: identity.turnLeaseId, authority_id: holdDecision.authority_id, egress: turnState.get(identity.session, held.turn)?.egress ?? [] };
    } else if (liveGrant()) {
      if (!cls.category || cls.category !== grant.category) return null;
      from = { ...grant, state: "approved" };
    }
    if (!from || !from.authority_id || from.authority_id !== authorityOf(cls).authority_id) return null;
    // A carry reuses the existing leases. It cannot introduce a row, keep
    // one absent from this request, or resurrect one revoked while set aside.
    const admit = from.lease_id === aside?.lease_id ? aside.catalogAdmit : identity.catalogAdmit;
    const named = new Set((cls.decisions ?? []).filter((d) => d.selected).map((d) => d.label));
    const siblings = siblingsOf(admit);
    if (siblings.some((s) => !named.has(s.label))) return null;
    for (const id of [from.lease_id, ...siblings.map((s) => s.lease_id)]) {
      if (!workStands(id) || !stillGranted(id)) return null;
    }
    if ((ENVELOPE_RANK[cls.envelope] ?? 0) > (ENVELOPE_RANK[from.envelope] ?? 0)) return null;
    if (cls.category && cls.category !== from.category) return null;
    const allowed = new Set((from.egress || []).map((e) => JSON.stringify(e)));
    if ((cls.egress || []).some((e) => !allowed.has(JSON.stringify(e)))) return null;
    return from;
  }

  // What a turn asks for, as its lease would be minted: the envelope,
  // category, approval and egress after the taint and plan-first caps
  // (turnSource), the catalog decision for its own row (label, action,
  // envelope, egress and AXIS capabilities), and the taint the session holds.
  // Its siblings are kept or not row by row (siblingKey). Null for a turn
  // that was not classified, or whose classifier failed.
  function authorityKey(turn) {
    const cls = turnSource()(identity.session, turn);
    const full = turnState.get(identity.session, turn);
    if (!cls || !full || full.source === "fail_closed") return null;
    const list = (items) => (Array.isArray(items) ? items.map((i) => JSON.stringify(i)).sort() : []);
    const decisions = (full.decisions ?? [])
      .filter((d) => d?.label === (cls.category ?? null))
      .map((d) => JSON.stringify([d.label, d.action, d.mint === true, d.envelope ?? null, list(d.egress), list(d.axis)]))
      .sort();
    return JSON.stringify({
      envelope: cls.envelope,
      category: cls.category ?? null,
      approval: cls.approval ?? null,
      egress: list(cls.egress),
      plan_first: cls.plan_first === true,
      decisions,
      taint: taintNow(),
    });
  }

  function taintNow() {
    return isTainted() ? taintSeen(taintSummary(identity.taint)) : null;
  }

  // A new turn that asks for exactly the authority the current turn's lease
  // was minted under keeps that lease instead of ending it, and its siblings
  // row by row (setAsideRows, takeBackRow), so what the work built there (a .venv the registry hop
  // installed, which sync-back never brings back) stays. Asking for more or
  // for less, or with other taint, ends the turn as before; so does a lease
  // that was held, approved, re-minted within its turn, or no longer fits,
  // and one whose seed was refused, so the next turn seeds a new lease.
  // Unlike carryTo, a tainted session may keep: the key holds the taint, so
  // the kept lease was minted under the same taint caps a new one would get,
  // and an approval, which taint must not carry, is never kept.
  function keepTo(turn) {
    if (!leasePerAuthority || !turnAuthority || turnAuthority.leaseId !== identity.turnLeaseId || identity.held) return null;
    if (!leaseLive(identity.turnLeaseId) || !stillGranted(identity.turnLeaseId)) return null;
    const key = authorityKey(turn);
    return key && key === turnAuthority.key ? turnAuthority : null;
  }

  // The approved grant a turn may still carry: within GAS_APPROVAL_CARRY_S,
  // on the turn's lease or set aside, in an untainted session.
  function liveGrant() {
    if (!carryMs || !grant || isTainted() || Date.now() - grant.at > carryMs) return false;
    return grant.lease_id === identity.turnLeaseId || grant.lease_id === aside?.lease_id;
  }

  // A ReadOnly lead can provisionally set a wider grant aside. Admission
  // checks the actual primary and siblings before exposing any channel.
  function asksLess(turn) {
    if (!liveGrant()) return false;
    const cls = turnState.get(identity.session, turn);
    if (!cls || cls.source === "fail_closed" || cls.envelope !== "ReadOnly") return false;
    if (!stillGranted(grant.lease_id) || !grant.authority_id || grant.authority_id !== authorityOf(turnState.get(identity.session, grant.turn)).authority_id) return false;
    return (ENVELOPE_RANK[grant.envelope] ?? 0) > ENVELOPE_RANK.ReadOnly;
  }

  function checkReadOnlyAside() {
    if (!aside) return;
    // Inspect the leases after caps, including retained siblings. A held
    // or unasked row grants nothing and cannot change the work's files.
    const leases = sink.leases?.();
    const ids = [identity.turnLeaseId, ...siblingsOf(identity.catalogAdmit).map((s) => s.lease_id)];
    if (ids.some((id) => leases?.get(id)?.envelope !== "ReadOnly")) endAside(lastMintedTurn);
  }

  function setAside() {
    const lineage = {
      ...identity.lineage,
      egress: Array.isArray(identity.lineage.egress) ? [...identity.lineage.egress] : [],
      axis: Array.isArray(identity.lineage.axis) ? [...identity.lineage.axis] : [],
    };
    const timer = setTimeout(() => endAside(null), Math.max(0, grant.at + carryMs - Date.now()));
    timer.unref?.();
    aside = { lease_id: grant.lease_id, turn: lastMintedTurn, lineage, catalogAdmit: identity.catalogAdmit, trace: turnTrace, timer };
    clearTurnLease();
    turnTrace = null;
    log(`turn ${aside.turn}: approved lease ${aside.lease_id} set aside while a turn that asks for less acts on its own`);
  }

  // The turn that asks for the grant again ends the one that acted on its
  // own lease, and acts on the grant's.
  function takeAside(turn) {
    const a = aside;
    aside = null;
    clearTimeout(a.timer);
    if (identity.turnLeaseId) endTurn(turn);
    Object.assign(identity.lineage, a.lineage);
    identity.catalogAdmit = a.catalogAdmit;
    identity.turnLeaseId = a.lease_id;
    void syncLeaseChannels();
  }

  // The set-aside lease ends as its turn would have: at the next turn that
  // neither carries it nor asks for less, or when the carry window closes
  // (next_turn null).
  function endAside(nextTurn) {
    const a = aside;
    if (!a) return;
    aside = null;
    clearTimeout(a.timer);
    endedHere.add(a.lease_id);
    const { revoked, kept } = retireTurnLease(a.lease_id, siblingsOf(a.catalogAdmit), { over: true });
    seeder.retired(a.lease_id);
    const view = identity.forCall();
    Object.assign(view.lineage, a.lineage);
    emitDurable({
      sqliteSink: sink,
      fallbackSink: fallback,
      event: buildTurnEnd(view, a.trace, {
        turn: a.turn,
        lease_id: a.lease_id,
        reason: nextTurn === null ? "carry_expired" : "next_turn",
        next_turn: nextTurn,
        revoked,
        ...(kept.length ? { kept } : {}),
      }),
    });
    log(`turn ${a.turn}: set-aside lease ${a.lease_id} ended (${nextTurn === null ? "carry window closed" : `turn ${nextTurn}`})`);
  }

  // The turn lease is the row its authority stamp names, the row the turn is
  // classified as, unless it is held or the row is gone; every other row the
  // broker may mint is a sibling (catalog_session.js), kept from an earlier
  // turn when `keep` returns one. The siblings get the turn's caps
  // (siblingDecisions), for a kept one as for a new one.
  function admitTurnCatalog(cls, decisions, minted, { approved = false, keep = null } = {}) {
    const row = minted.held ? null : (parseStamp(minted.lease.authority_epoch)?.label ?? null);
    const cap = planCap(minted.lease);
    const capped = siblingDecisions(decisions, { approved, cap, row });
    const admit = commitTurnCatalogAdmit({
      sink,
      identity,
      decisions: capped,
      turn: {
        lease_id: minted.lease.lease_id,
        parent_lease_id: minted.lease.parent_lease_id,
        label: row,
      },
      keep,
      maxEnvelope: cap,
      jev_source: cls.source || "unknown",
      replay: cls.source === "replay" || cls.source === "keyword",
      live: cls.source === "laya" || Boolean(cls.source && cls.source !== "keyword" && cls.source !== "replay" && cls.source !== "fail_closed"),
      task_digest: cls.task_digest,
      task_source: cls.task_source || "chat",
      catalog: gatewayCatalog,
      env,
    });
    identity.catalogAdmit = {
      ...admit,
      authorities: admit.authorities.map((a, i) =>
        a?.mint && a.lease_id && !a.turn_row && !a.keep_key ? { ...a, keep_key: siblingKey(capped[i]) } : a,
      ),
    };
    checkReadOnlyAside();
    void syncLeaseChannels();
  }

  // Plan first: what a sibling of `lease` may hold, the turn's own cap
  // (turnSource): ReadOnly until a plan is approved, then the envelope of the
  // lease that plan minted. Null without plan first.
  function planCap(lease) {
    if (!planFirst) return null;
    if (approvedPlan && lease && approvedPlan.lease_id === lease.lease_id) return lease.envelope ?? ENVELOPE.ReadOnly;
    return ENVELOPE.ReadOnly;
  }

  // The decisions a turn's siblings are admitted from: capped for taint,
  // unless approved, and to the plan cap, but for the turn lease's own `row`.
  function siblingDecisions(decisions, { approved = false, cap = null, row = null } = {}) {
    const tainted = isTainted() && !approved ? capToTainted(capMintForTaint(decisions), row) : decisions;
    return capMintForPlan(tainted, cap, row);
  }

  // A sibling that asks for more than the session held when it was tainted is
  // not minted; the turn's own `row` was held to that by turnSource.
  function capToTainted(decisions, row) {
    return decisions.map((d) =>
      d?.mint && d.label !== row && widerThanTainted(d) ? { ...d, mint: false, action: "skip", reason: "tainted_widen" } : d,
    );
  }

  // An approval links to the root span of the turn it is about: the turn it
  // names, else the current one.
  const turnTraces = new Map();
  function noteTurnTrace(turn, trace) {
    turnTraces.delete(turn);
    turnTraces.set(turn, trace);
    if (turnTraces.size > 64) turnTraces.delete(turnTraces.keys().next().value);
  }
  function emitApproval(kind, approval) {
    const trace = (approval?.turn != null && turnTraces.get(approval.turn)) || turnTrace;
    const links = linksTo("for_turn", trace ? { trace_id: trace.trace_id, span_id: trace.root_span_id } : null);
    emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildApprovalEvent(identity, kind, approval, links) });
  }

  // Whose session asks: the user the session door's kernel check named, else
  // the account this gateway runs as. The approver refuses that uid's approve.
  function requester() {
    if (identity.userSource === "kernel" && Number.isInteger(identity.uid)) {
      return { uid: identity.uid, user: identity.user, source: "kernel" };
    }
    const uid = typeof process.getuid === "function" ? process.getuid() : null;
    let user = null;
    try {
      user = userInfo().username;
    } catch {
      /* no account name for this uid */
    }
    return { uid, user, source: uid === null ? null : "gateway_account" };
  }

  // A held turn acts ReadOnly while the approver decides. Approved and not
  // stale (staleDecision): its ReadOnly child is retired and the requested envelope
  // minted, with the held catalog labels. Anything else is recorded and the
  // turn stays ReadOnly. A consult veto is not approvable.
  // What the turn's calls tell the model while it is held (identity.held,
  // tool_plane/run_handler.js describeHold) and session_info shows.
  function holdTurn(turn, cls, state, approvalId = null) {
    approvedHold = null;
    identity.held = {
      turn,
      envelope: cls.envelope,
      category: cls.category ?? null,
      egress: cls.egress ?? [],
      state,
      since: Date.now() / 1000,
      approval_id: approvalId,
      ...heldByCrossCheck(cls),
    };
  }

  // The current turn's hold as its user sees it at the session door, without
  // the model: unresolved, as the model is told it, with the calls waiting
  // for the decision; approved, until a turn that does not carry it.
  function holdView() {
    const h = identity.held ?? approvedHold;
    if (!h) return null;
    const iso = (s) => (Number.isFinite(s) ? new Date(Math.floor(s) * 1000).toISOString().replace(".000Z", "Z") : null);
    return {
      turn: h.turn,
      envelope: h.envelope,
      category: h.category ?? null,
      state: h.state,
      approval_id: h.approval_id ?? null,
      since: iso(h.since),
      decided_by: h.decided_by ?? null,
      decided_at: iso(h.decided_at),
      waiting: h.state === "pending" ? holdWaiting : 0,
      note: identity.held ? describeHold(identity.held) : null,
      ...(h.why === "cross_check" ? { why: h.why, other: h.other ?? null, failed: Boolean(h.failed) } : {}),
    };
  }

  // Who may approve what a turn holds or plans (approver/server.js
  // selfApprovable): the approver rule of its rows as the catalog is in force,
  // and what held it. A row's own hold is `row`, or `envelope` for a
  // WriteCapable turn; anything else, such as a DefenseClaw confirm, a policy
  // engine's.
  function approverTerms(cls) {
    const catalog = sink.authorityCatalog?.current?.().catalog ?? gatewayCatalog;
    const holding = (cls?.decisions ?? []).filter((d) => d.action === "require_approval");
    const by = new Set(holding.map((d) => HELD_BY[d.reason] ?? "other"));
    if (by.size === 0 && cls?.approval === "require_approval") by.add("other");
    if (cls?.envelope === "WriteCapable") by.add("envelope");
    const rows = [cls?.category, ...holding.map((d) => d.label)];
    return {
      approver_rule: approverRuleFor(catalog, rows),
      row_envelope: rowEnvelopeFor(catalog, rows),
      held_by: [...by].sort(),
    };
  }

  function requestTurnApproval(turn, heldLeaseId) {
    const cls = turnState.get(identity.session, turn);
    if (!cls || cls.category === "consult_veto") return;
    // Plan first: only an approved plan widens the turn (submitPlan). A broker
    // holds a plan-first turn whose catalog row needs approval; approving the
    // turn itself would widen it with no plan.
    if (planFirst) return;
    if (!approver) {
      holdTurn(turn, cls, "no_approver");
      return;
    }
    const labels = (cls.decisions || []).filter((d) => APPROVABLE.has(d.reason)).map((d) => d.label);
    if (!labelsWhole(labels)) {
      log(`turn ${turn}: ${labels.length} rows need approval, more than an approver is shown at once (${APPROVAL_LABELS}); the turn stays held`);
      holdTurn(turn, cls, "too_many_rows");
      return;
    }
    const approval = {
      approval_id: randomUUID(),
      session: identity.session,
      turn,
      envelope: cls.envelope,
      category: cls.category ?? null,
      labels,
      egress: cls.egress ?? [],
      held_lease_id: heldLeaseId,
      requester: requester(),
      taint: taintSummary(identity.taint),
      ...authorityOf(cls, labels),
      ...approverTerms(cls),
      requested_at: Date.now() / 1000,
    };
    // The ledger keeps the approval without the user's words; the approver keeps their digest.
    const words = askedByTurn.get(turn) || null;
    const heard = (q) => {
      if (identity.held?.approval_id === approval.approval_id && q.self_approvable !== undefined) identity.held.self_approvable = q.self_approvable;
    };
    const ask = (pages) => {
      emitApproval("pending", approval.changes ? { ...approval, changes: ledgerChanges(approval.changes) } : approval);
      log(`turn ${turn}: approval ${approval.approval_id} requested for ${approval.envelope}`);
      return approver.request(words ? { ...approval, asked: words } : approval, { ...(pages ? { pages } : {}), onQueued: heard });
    };
    // A tainted session's approver is shown what changed in the work's files
    // first, each file's whole diff as pages after the request, and a clear
    // is checked against what was shown (recheckChanges).
    const shown = projectDoor && isTainted() ? approvalChanges() : null;
    holdTurn(turn, cls, "pending", approval.approval_id);
    const asked = shown
      ? shown.then((c) => {
          if (!c) return ask();
          const { pages, ...changes } = c;
          approval.changes = changes;
          return ask(pages);
        })
      : ask();
    const settled = asked
      .then((d) => recheckChanges(approval, d))
      .then((d) => applyApprovalDecision(approval, cls, d))
      .catch((e) => log(`approval ${approval.approval_id}: ${e.message || e}`));
    holdDecision = { approval_id: approval.approval_id, held_lease_id: heldLeaseId, authority_id: approval.authority_id, settled };
    approvalsInFlight.add(settled);
    settled.finally(() => approvalsInFlight.delete(settled));
  }

  function rememberApproved(approval, turnLeaseId, approverName) {
    const who = String(approverName || "").trim();
    if (!who) return;
    leaseApprover.set(turnLeaseId, who);
    const named = new Set(approval.labels || []);
    for (const a of identity.catalogAdmit?.authorities || []) {
      if (a.mint && a.lease_id && named.has(a.label)) leaseApprover.set(a.lease_id, who);
    }
  }

  // A call on the held lease that fell short of it (shortOfEnvelope) waits
  // up to GAS_HOLD_WAIT_S for the approver instead of failing at once: a
  // person takes longer to decide than the model takes to write. Approved,
  // it runs once more, as a new tool call on the minted lease, unless a turn
  // that did not carry that lease has ended it by then. Decided otherwise,
  // its note says so; still pending, it returns as it was. While it waits,
  // `tell` (holdProgress) tells the harness so every HOLD_PROGRESS_MS.
  async function waitOnHold(out, rerun, tell = null) {
    const hold = holdDecision;
    if (!holdWaitMs || !hold || out.event?.lease_id !== hold.held_lease_id || !shortOfEnvelope(out)) return out;
    const again = async () => {
      const minted = superseded.get(hold.held_lease_id);
      return (minted && (await rerun(minted))) || out;
    };
    // Decided while the call ran, which took its note while still pending.
    if (approvedHold?.approval_id === hold.approval_id) {
      await hold.settled;
      return again();
    }
    if (identity.held?.approval_id !== hold.approval_id) return out;
    if (identity.held.state !== "pending") {
      const pending = describeHold({ ...identity.held, state: "pending" });
      return { ...out, mcpText: out.mcpText.replace(pending, describeHold(identity.held)) };
    }
    const before = describeHold(identity.held);
    const started = Date.now();
    const total = Math.ceil(holdWaitMs / 1000);
    const say = () => {
      const waited = Math.min(total, Math.round((Date.now() - started) / 1000));
      tell?.(waited, total, `Waiting for approval (${waited}s of ${total}s): ${holdWaitingText(identity.held, hold.approval_id)}`);
    };
    if (!tell) log(`approval ${hold.approval_id}: a call waits on it, and asked for no progress to be told it`);
    let timer;
    const ticker = tell ? setInterval(say, HOLD_PROGRESS_MS) : null;
    ticker?.unref?.();
    say();
    holdWaiting += 1;
    const outcome = await Promise.race([
      hold.settled,
      new Promise((r) => {
        timer = setTimeout(() => r("waiting"), holdWaitMs);
        timer.unref?.();
      }),
    ]).finally(() => {
      holdWaiting -= 1;
      clearInterval(ticker);
    });
    clearTimeout(timer);
    if (outcome === "approved") return again();
    const after = identity.held?.approval_id === hold.approval_id ? describeHold(identity.held) : null;
    return after && after !== before ? { ...out, mcpText: out.mcpText.replace(before, after) } : out;
  }

  // What of the session's taint an approver decides on: a decision taken on
  // other content than the session now holds mints nothing.
  const taintSeen = (summary) =>
    summary ? JSON.stringify([summary.taint_id, summary.digests, summary.cleared?.at ?? null]) : null;

  // Why an approve that asked to clear the taint did not, by the decision's outcome.
  const NOT_CLEARED = {
    stale: "the hold it answered was no longer the turn's (stale), so nothing was approved or cleared",
    epoch_changed:
      "the catalog row or the outside tools this request was made under changed before the decision applied (epoch_changed), so nothing was approved or cleared",
    taint_changed:
      "the session read more outside content after this request was made (taint_changed): it is asked again, with that content",
    changes_changed:
      "the work's files changed after this request showed them (changes_changed): it is asked again, with the changes as they are now",
    changes_unread:
      "the work's files were not compared for this request (changes_unread), so nothing was approved or cleared: it is asked again, with a fresh comparison",
  };

  // A plan is not asked again: the agent is told, and submits it again.
  const PLAN_NOT_CLEARED = {
    changes_changed:
      "the work's files changed after this plan's request showed them (changes_changed), so nothing was approved or cleared: the agent is told to submit it again",
    changes_unread:
      "the work's files were not compared for this plan's request (changes_unread), so nothing was approved or cleared: the agent is told to submit it again",
  };

  // A clear answers the work's files as its approver was shown them: an
  // approve that clears is compared with them as they are now first. One on
  // files that were never compared clears nothing.
  async function recheckChanges(approval, d) {
    if (d.decision !== "approved" || !d.clear_taint || !approval.changes) return d;
    if (!approval.changes.digest) return { ...d, changes_unread: true };
    const now = await approvalChanges({ advise: false });
    return now?.digest && now.digest === approval.changes.digest ? d : { ...d, changes_changed: true };
  }

  function applyApprovalDecision(approval, cls, d) {
    let outcome = d.decision;
    let cleared = null;
    let leaseId = null;
    let seeding = null;
    let askAgain = false;
    if (d.decision === "approved") {
      if (identity.held?.approval_id !== approval.approval_id || identity.turnLeaseId !== approval.held_lease_id) {
        outcome = "stale";
      } else if (!approval.authority_id || authorityOf(cls, approval.labels).authority_id !== approval.authority_id) {
        outcome = "epoch_changed";
      } else if (taintSeen(taintSummary(identity.taint)) !== taintSeen(approval.taint)) {
        outcome = "taint_changed";
        askAgain = true;
      } else if (d.changes_unread || d.changes_changed) {
        outcome = d.changes_unread ? "changes_unread" : "changes_changed";
        askAgain = true;
      } else {
        endedHere.add(identity.turnLeaseId);
        retireWithSiblings(identity.turnLeaseId);
        seeder.retired(identity.turnLeaseId);
        clearTurnLease();
        const r = mintTurnChild({
          sink,
          identity,
          turn: approval.turn,
          env,
          envelopeSource: turnState.source(),
          approver: d.approver,
          approval_id: approval.approval_id,
          catalog: gatewayCatalog,
          tools: authorityTools(),
        });
        if (r.minted && !r.held) {
          identity.turnLeaseId = r.lease.lease_id;
          leaseId = r.lease.lease_id;
          noteOutsideCeiling(approval.turn, r);
          cleared = clearTaint(approval, d);
          superseded.set(approval.held_lease_id, leaseId);
          seeding = seeder.supersede(approval.held_lease_id, identity.forCall());
          admitTurnCatalog(cls, approvedDecisions(cls.decisions || [], approval.approval_id, approval.labels), r, { approved: true });
          rememberApproved(approval, leaseId, d.approver);
          grant = {
            approval_id: approval.approval_id,
            turn: approval.turn,
            envelope: r.envelope,
            category: cls.category ?? null,
            egress: cls.egress ?? [],
            authority_id: approval.authority_id,
            lease_id: leaseId,
            at: Date.now(),
          };
          log(`turn ${approval.turn}: approved by ${d.approver}; minted ${r.envelope} child ${leaseId}`);
        } else {
          // The broker held the turn again (no record of this approval): act on that lease.
          if (r.minted) identity.turnLeaseId = r.lease.lease_id;
          outcome = "mint_failed";
          log(`turn ${approval.turn}: approved by ${d.approver}, not minted (${r.approval_refused || r.reason || "held"})`);
        }
      }
    }
    if (identity.held?.approval_id === approval.approval_id) {
      const decided = { decided_by: d.approver ?? null, decided_at: d.decided_at ?? Date.now() / 1000 };
      if (outcome === "approved") {
        approvedHold = { ...identity.held, ...decided, state: "approved" };
        identity.held = null;
      } else {
        Object.assign(identity.held, decided, { state: outcome });
      }
    }
    emitApproval("decided", {
      approval_id: approval.approval_id,
      turn: approval.turn,
      decision: d.decision,
      outcome,
      approver: d.approver ?? null,
      approver_uid: d.approver_uid ?? null,
      approver_source: d.approver_source ?? null,
      approver_role: d.approver_role ?? null,
      reason: d.reason ?? null,
      latency_ms: Math.round(((d.decided_at ?? Date.now() / 1000) - approval.requested_at) * 1000),
      lease_id: leaseId,
      // What the decision answered of the work's files: the changes and
      // DefenseClaw's advice the approver was shown, and whether it cleared.
      ...(approval.changes
        ? {
            changes_digest: approval.changes.digest ?? null,
            advice_class: approval.changes.advice?.class ?? null,
            cleared_taint: cleared?.cleared === true,
          }
        : {}),
    });
    if (d.clear_taint) approver.report?.(approval.approval_id, cleared ?? { cleared: false, why: NOT_CLEARED[outcome] ?? outcome });
    if (askAgain) requestTurnApproval(approval.turn, approval.held_lease_id);
    // Settled once the approved lease has its workspace, so a call waitOnHold
    // runs again finds it there.
    return seeding ? seeding.then(() => outcome) : outcome;
  }

  // A command a policy engine held for approval waits here for the
  // approver. Approved, it runs once, as a new tool call under fresh lease
  // checks whose record names the approval; anything else returns the held
  // call. The approver sees the redacted command (a file call as its shell
  // form); the ledger never does.
  async function approveHeldCommand(held, runArgs) {
    const engine = runArgs.admissionEngine ?? null;
    const approval = {
      approval_id: randomUUID(),
      kind: "command",
      session: identity.session,
      turn: currentTurn,
      seq: runArgs.seq,
      lease_id: held.event.lease_id ?? null,
      rule_ids: engine?.rule_ids ?? [],
      requester: requester(),
      taint: taintSummary(identity.taint),
      requested_at: Date.now() / 1000,
    };
    emitApproval("pending", approval);
    log(`command seq=${runArgs.seq}: approval ${approval.approval_id} requested (${approval.rule_ids.join(",") || "policy"})`);
    const d = await approver.request({ ...approval, command: redactCommand(runArgs.shell ?? runArgs.command), reason: engine?.reason ?? null });
    let result = held;
    if (d.decision === "approved") {
      // The turn may be over by now, or its lease set aside for a later one.
      const leaseId = runArgs.identity?.lineage?.lease_id ?? approval.lease_id;
      result = await handleRun({
        ...runArgs,
        seq: identity.nextSeq(),
        leaseEnded: !leaseUsable(leaseId),
        requireApproval: false,
        policyDigest: null,
        admissionEngine: engine
          ? { ...engine, approval: { approval_id: approval.approval_id, approver: d.approver ?? null } }
          : null,
      });
    }
    emitApproval("decided", {
      approval_id: approval.approval_id,
      kind: "command",
      seq: approval.seq,
      decision: d.decision,
      outcome: d.decision !== "approved" ? d.decision : result.ran ? "ran" : result.event.block_reason,
      approver: d.approver ?? null,
      approver_uid: d.approver_uid ?? null,
      approver_source: d.approver_source ?? null,
      approver_role: d.approver_role ?? null,
      reason: d.reason ?? null,
      latency_ms: Math.round(((d.decided_at ?? Date.now() / 1000) - approval.requested_at) * 1000),
      run_seq: result === held ? null : result.event.command?.seq ?? null,
    });
    return result;
  }

  // A plan the agent submits (gateway/planning.js), whatever the harness: kept
  // under its digest, recorded, and sent to the approver. Approved while its
  // turn, that turn's lease and the taint it was sent with still stand
  // (staleDecision), it is what mints the turn's
  // execution lease: the envelope the plan asks for, the plan's digest on the
  // row, the turn's catalog leases again under it. Anything else leaves the
  // turn's lease as it was. The ledger gets the digest, never the text.
  async function submitPlan(args, { via = "submit_plan" } = {}) {
    await ensureSession();
    const turn = currentTurn;
    const cls = turnState.get(identity.session, turn);
    // A plan that does not say (a harness's own ExitPlanMode cannot) needs
    // what the user's request was classified as, ExecuteLocal at least.
    const classified = cls?.envelope;
    const p = planArgs({ ...args, needs: args?.needs ?? (PLAN_NEEDS.includes(classified) ? classified : undefined) });
    if (p.error) return { outcome: "invalid", error: p.error };
    const stored = storePlan(planDir, p.text);
    const planned = { plan_digest: stored.digest, bytes: stored.bytes, turn, lease_id: identity.lineage.lease_id ?? null, needs: p.needs, via };
    emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildPlanEvent(identity, planned) });
    // As for a held turn, a consult veto on the user's request is not approvable.
    if (cls?.category === "consult_veto") return { outcome: "vetoed", plan_digest: stored.digest };
    if (!approver) return { outcome: "unavailable", plan_digest: stored.digest };
    // The category is the one the execution lease is minted under: a broker
    // mints a plan only on a record of the same category. What the request
    // was classified as, and whether a person was already to decide it, tell
    // the approver whether the plan's requester may approve it
    // (approver/server.js selfApprovable).
    const approval = {
      approval_id: randomUUID(),
      kind: "plan",
      session: identity.session,
      turn,
      plan_digest: stored.digest,
      needs: p.needs,
      category: cls?.category ?? null,
      classified: classified ?? null,
      held: cls?.approval === "require_approval" || (cls?.decisions ?? []).some((x) => APPROVABLE.has(x.reason)),
      ...authorityOf(cls),
      ...approverTerms(cls),
      egress: cls?.egress ?? [],
      via,
      held_lease_id: identity.turnLeaseId ?? null,
      requester: requester(),
      taint: taintSummary(identity.taint),
      requested_at: Date.now() / 1000,
    };
    // A plan may clear the taint too, so it is shown the work's changed files
    // as a held turn is, and a clear on them is checked again (recheckChanges).
    const shown = projectDoor && isTainted() ? await approvalChanges() : null;
    const { pages, ...changes } = shown ?? {};
    if (shown) approval.changes = changes;
    emitApproval("pending", approval.changes ? { ...approval, changes: ledgerChanges(approval.changes) } : approval);
    log(`turn ${turn}: plan ${stored.digest} submitted for ${p.needs} (${via})`);
    const d = await recheckChanges(approval, await approver.request({ ...approval, plan: p.text }, pages ? { pages } : undefined));
    const r = { ...applyPlanDecision(approval, d), plan_digest: stored.digest, approver: d.approver ?? null, reason: d.reason ?? null };
    emitApproval("decided", {
      approval_id: approval.approval_id,
      kind: "plan",
      turn,
      plan_digest: stored.digest,
      decision: d.decision,
      outcome: r.outcome,
      approver: d.approver ?? null,
      approver_uid: d.approver_uid ?? null,
      approver_role: d.approver_role ?? null,
      reason: d.reason ?? null,
      latency_ms: Math.round(((d.decided_at ?? Date.now() / 1000) - approval.requested_at) * 1000),
      lease_id: r.lease_id ?? null,
      envelope: r.envelope ?? null,
      ...(approval.changes
        ? {
            changes_digest: approval.changes.digest ?? null,
            advice_class: approval.changes.advice?.class ?? null,
            cleared_taint: r.cleared_taint === true,
          }
        : {}),
    });
    const { cleared_taint: _cleared, ...told } = r;
    return told;
  }

  function applyPlanDecision(approval, d) {
    const finish = (outcome, extra = {}, cleared = null) => {
      if (d.clear_taint) {
        approver.report?.(approval.approval_id, cleared ?? { cleared: false, why: PLAN_NOT_CLEARED[outcome] ?? NOT_CLEARED[outcome] ?? outcome });
      }
      return { outcome, ...extra };
    };
    if (d.decision !== "approved") return finish(PLAN_DECISIONS.has(d.decision) ? d.decision : "denied");
    if (staleDecision(approval)) return finish("stale");
    const cls = turnState.get(identity.session, approval.turn);
    if (!approval.authority_id || approval.authority_id !== authorityOf(cls).authority_id) return finish("epoch_changed");
    if (d.changes_unread || d.changes_changed) return finish(d.changes_unread ? "changes_unread" : "changes_changed");
    if (identity.turnLeaseId) {
      retireWithSiblings(identity.turnLeaseId);
      seeder.retired(identity.turnLeaseId);
      clearTurnLease();
    }
    // The plan sets the envelope; what reaches outside stays what the user's
    // request matched in the catalog (its row and egress), and only for a
    // plan that needs WriteCapable.
    const execution = {
      envelope: approval.needs,
      approval: null,
      egress: approval.needs === "WriteCapable" ? (cls?.egress ?? []) : [],
      category: cls?.category ?? null,
      plan_digest: approval.plan_digest,
    };
    // A broker mints a plan on the approver's record of it
    // (approver/server.js brokerAuthorizes), as it does a held turn.
    const r = mintTurnChild({
      sink,
      identity,
      turn: approval.turn,
      env,
      envelopeSource: () => execution,
      approver: d.approver,
      approval_id: approval.approval_id,
      catalog: gatewayCatalog,
      tools: authorityTools(),
    });
    if (!r.minted || r.held) {
      log(`turn ${approval.turn}: plan ${approval.plan_digest} approved by ${d.approver}, not minted (${r.approval_refused || r.reason || "held"})`);
      return finish("mint_failed");
    }
    identity.turnLeaseId = r.lease.lease_id;
    noteOutsideCeiling(approval.turn, r);
    const cleared = clearTaint(approval, d);
    // The turn's lease is this one now: the next call must not mint over it.
    lastMintedTurn = approval.turn;
    approvedPlan = { turn: approval.turn, lease_id: r.lease.lease_id };
    if (cls?.decisions) admitTurnCatalog(cls, cls.decisions, r, { approved: true });
    log(`turn ${approval.turn}: plan ${approval.plan_digest} approved by ${d.approver}; minted ${r.envelope} child ${r.lease.lease_id}`);
    return finish("approved", { lease_id: r.lease.lease_id, envelope: r.envelope, outside: describeOutsideCeiling(identity.outsideCeiling), cleared_taint: cleared?.cleared === true }, cleared);
  }

  // A question for the user, through the approver; the answer is the user's
  // own words. The ledger gets digests, never the question or the answer.
  async function askUser(args, { via = "ask_user" } = {}) {
    await ensureSession();
    const q = questionArgs(args);
    if (q.error) return { decision: "invalid", error: q.error };
    if (!approver) return { decision: "unavailable" };
    const approval = {
      approval_id: randomUUID(),
      kind: "question",
      session: identity.session,
      turn: currentTurn,
      requester: requester(),
      requested_at: Date.now() / 1000,
    };
    emitApproval("pending", { ...approval, via, question_digest: textDigest(q.question), options: q.options.length });
    const d = await approver.request({ ...approval, question: q.question, header: q.header, options: q.options });
    const answer = d.decision === "answered" && typeof d.answer === "string" && d.answer ? d.answer : null;
    const decision = answer ? "answered" : d.decision === "answered" ? "denied" : d.decision;
    emitApproval("decided", {
      approval_id: approval.approval_id,
      kind: "question",
      turn: approval.turn,
      decision,
      approver: d.approver ?? null,
      approver_uid: d.approver_uid ?? null,
      approver_role: d.approver_role ?? null,
      reason: d.reason ?? null,
      answer_digest: answer ? textDigest(answer) : null,
      latency_ms: Math.round(((d.decided_at ?? Date.now() / 1000) - approval.requested_at) * 1000),
    });
    return answer ? { decision, answer, approver: d.approver ?? null } : { decision, reason: d.reason ?? null };
  }

  // Claude Code's --permission-prompt-tool: its plan approval and its
  // questions go through submitPlan and askUser; every other prompt is denied.
  function permissionPrompt(args) {
    log(`permission prompt: ${args?.tool_name ?? "?"}(${Object.keys(args?.input ?? {}).join(",")})`);
    const approved = () => approvedPlan?.turn === currentTurn && approvedPlan.lease_id === identity.turnLeaseId;
    return answerPermission(args, { submit: submitPlan, ask: askUser, approved });
  }

  // Approver stop: revoke the session's work-root cone (every turn child and
  // catalog child under it) and destroy the sandbox without sync-back. Later
  // admits on those leases refuse. The door says who stopped it: only a stop
  // that ended the root, not one that came after it was revoked, completed or
  // expired.
  let stoppedBy = null;
  const rootLive = (row) => row?.state === LEASE_STATE.ACTIVE && !(Number.isFinite(row.expiry) && row.expiry <= Date.now() / 1000);
  // The approver hears whether this gateway held the session once its leases
  // are revoked, before the sandbox is closed.
  async function onApproverStop(msg, answer) {
    if (msg.session !== identity.session) {
      answer({ held: false, revoked: 0 });
      return;
    }
    // Unbound, campaign_id is only the claimed id: not this session's root.
    const root = identity.lineageBound ? identity.lineage.campaign_id || identity.lineage.lease_id : null;
    // Before the first turn there is nothing to revoke, and the stop does not
    // hold back the turns that come after it: not a stop to confirm.
    if (!root) {
      answer({ held: false, no_work: true, revoked: 0 });
      log(`approver stop by ${msg.approver}: the session has no work yet; nothing stopped`);
      return;
    }
    const before = sink?.leases?.()?.get?.(root);
    const revoked = retire(root);
    if (revoked.includes(root) && (before ? rootLive(before) : !stoppedBy)) {
      stoppedBy = { by: msg.approver ?? null, reason: msg.reason ?? null, at: Date.now() / 1000 };
    }
    killInFlight(revoked);
    clearTurnLease();
    grant = null;
    clearTimeout(aside?.timer);
    aside = null;
    for (const a of [...asideRows.values(), ...asideTurns.values()]) clearTimeout(a.timer);
    asideRows.clear();
    asideTurns.clear();
    holdDecision = null;
    approvedHold = null;
    answer({ held: true, revoked: revoked.length });
    const killed = sandboxing.executor ? await sandboxing.executor.stop({ reason: "approver_stop" }) : false;
    emitApproval("stop", {
      approver: msg.approver ?? null,
      approver_uid: msg.approver_uid ?? null,
      approver_source: msg.approver_source ?? null,
      reason: msg.reason ?? null,
      revoked,
      sandbox_killed: killed,
    });
    log(`approver stop by ${msg.approver}: revoked ${revoked.length} lease(s), sandbox_killed=${killed}`);
  }
  approver?.onStop((msg, answer = () => {}) => {
    const p = onApproverStop(msg, answer).catch((e) => log(`approver stop: ${e.message || e}`));
    approvalsInFlight.add(p);
    p.finally(() => approvalsInFlight.delete(p));
  });

  // Approver hold (GAS_TURN_STAGING): the work's releases go to an approver
  // while the agent keeps working; nothing else is narrowed. The approver is
  // told the hold took only once the staging store has written it, under the
  // lock every release takes.
  function onApproverHold(msg, answer) {
    if (msg.session !== identity.session) return answer({ held: false, applied: false });
    if (!staging) return answer({ held: true, applied: false, outcome: "staging_off" });
    const by = msg.approver ?? null;
    const who = { by, reason: msg.reason ?? null, approver_uid: msg.approver_uid ?? null, approver_source: msg.approver_source ?? null };
    let r;
    try {
      r = msg.type === "hold" ? staging.holdReleases({ ...who, hold_id: msg.hold_id, session: identity.session }) : staging.unholdReleases(who);
    } catch (e) {
      log(`approver ${msg.type} by ${by}: ${e.message || e}`);
      return answer({ held: true, applied: false, outcome: "hold_failed" });
    }
    if (r.outcome === "no_work") return answer({ held: false, applied: false, no_work: true });
    answer({ held: true, applied: true, outcome: r.outcome });
    log(`approver ${msg.type} by ${by}: ${r.outcome}`);
  }
  approver?.onHold?.((msg, answer = () => {}) => onApproverHold(msg, answer));

  // Untrusted content can only narrow authority (shared/ingress.js). Once a
  // tool result taints the session, a turn that wants more than ExecuteLocal
  // without egress, or more than the session held when it was tainted, is
  // proposed held, with no egress, whatever the selector or GATEWAY_APPROVER
  // said; the approver can still grant what the turn asked for.
  // An approver's clear lifts that until the next result that taints.
  function isTainted() {
    return Boolean(identity.taint && !identity.taint.cleared);
  }

  // The active leases of this turn a local, install or pull request may act
  // on: the turn's own and its siblings', each with its catalog row and the
  // grant it is routed by (shared/route.js). A lease with no row it can be
  // traced to counts as publishing.
  function routeCandidates() {
    const leases = sink.leases?.();
    const admit = identity.catalogAdmit;
    const turnId = identity.turnLeaseId;
    const turnLabel = (admit?.authorities ?? []).find((a) => a?.turn_row && a.lease_id === turnId)?.label ?? null;
    const rows = new Map((gatewayCatalog?.rows ?? []).map((r) => [r.label, r]));
    const out = [];
    for (const a of [{ lease_id: turnId, label: turnLabel, turn: true }, ...siblingsOf(admit)]) {
      const lease = a.lease_id ? leases?.get?.(a.lease_id) : null;
      if (lease?.state !== LEASE_STATE.ACTIVE) continue;
      if (lease.expiry && Number(lease.expiry) <= Date.now() / 1000) continue;
      const row = a.label ? rows.get(a.label) ?? null : null;
      out.push({
        lease_id: a.lease_id,
        label: a.label ?? null,
        turn: a.turn === true,
        lease,
        row,
        grant: { envelope: lease.envelope, project: row?.project ?? "publish", egress: lease.egress ?? [], axis: lease.axis ?? a.axis ?? [] },
      });
    }
    return out;
  }

  // The lease a call acts on, and the item of it `itemOf` finds: the row the
  // call names, else the least privileged lease that holds one. null when
  // none does; { refused } when the call names a row this turn does not hold
  // with such an item, or a row that does not exist, or when no lease is
  // below the others (the call names a row instead).
  function routeTool(itemOf, authority, candidates = routeCandidates()) {
    const omitted = authority === undefined || authority === null || authority === "";
    const claim = omitted ? null : claimedRow(gatewayCatalog, authority);
    const row = claim?.row ?? null;
    if (!omitted && !row) return { refused: claim.reason === AUTHORITY_MISMATCH_REASON.ambiguous_row ? "ambiguous_row" : "unknown_row" };
    const fitting = [];
    for (const c of candidates) {
      if (row && c.label !== row.label) continue;
      const item = itemOf(c);
      if (item) fitting.push({ ...c, item });
    }
    if (row) return fitting.length ? { ...fitting[0], route: { by: "named", label: row.label } } : { refused: "row_not_held" };
    const least = leastPrivileged(fitting);
    if (!least || least.refused) return least;
    return { ...least.pick, route: { by: least.pick.turn ? "turn" : "routed", label: least.pick.label } };
  }

  // Routed among the leases whose item fits the request as it is (its own
  // limits, branches or envelope) before they are ranked: by the first of
  // `tiers` any lease fits, else among those with any such item, whose check
  // then says why it refuses.
  function routeFitting(itemOf, tiers, authority, candidates = routeCandidates()) {
    for (const fits of tiers) {
      const r = routeTool((c) => {
        const item = itemOf(c);
        return item && fits(item, c) ? item : null;
      }, authority, candidates);
      if (r && r.refused !== "row_not_held") return r;
    }
    return routeTool(itemOf, authority, candidates);
  }

  // GAS_TURN_STAGING=on, a turn with siblings: the lease an unnamed run or
  // file call acts on. A read: the least privileged lease. A run: the least
  // privileged writer of a `local` row, else the turn's own lease when it is
  // the only writer. A write: the turn's own lease when it is the only
  // writer, else the one writer of a `publish` row, whose change is kept;
  // with more than one it is refused, so the call names a row; with none,
  // the least privileged local writer.
  // Null: as without staging. { refused, labels } or { pick }.
  function stagingRoute(kind) {
    const all = routeCandidates();
    if (all.length <= 1) return null;
    const writers = all.filter((c) => (c.lease.envelope ?? "ReadOnly") !== "ReadOnly");
    const local = writers.filter((c) => c.grant.project === "local");
    const publish = writers.filter((c) => c.grant.project !== "local");
    const name = () => ({ refused: "name_a_row", labels: writers.map((c) => c.label).filter(Boolean) });
    const onlyTurn = writers.length === 1 && writers[0].turn;
    if (kind === "read") return leastPrivileged(all);
    if (!writers.length || onlyTurn) return kind === "run" && local.length ? leastPrivileged(local) : null;
    if (kind === "run") return local.length ? leastPrivileged(local) : name();
    if (publish.length === 1) return { pick: publish[0] };
    return publish.length ? name() : leastPrivileged(local);
  }

  // The turn's leases of a `publish` row that may write.
  function publishWriters() {
    return routeCandidates().filter((c) => (c.lease.envelope ?? "ReadOnly") !== "ReadOnly" && c.grant.project !== "local");
  }

  // The lease a restore commits under: the publish row it names, else the
  // turn's only one. { pick } or { refused, labels? }.
  function restoreLease(authority) {
    const omitted = authority === undefined || authority === null || authority === "";
    const claim = omitted ? null : claimedRow(gatewayCatalog, authority);
    const row = claim?.row ?? null;
    if (!omitted && !row) return { refused: claim.reason === AUTHORITY_MISMATCH_REASON.ambiguous_row ? "ambiguous_row" : "unknown_row" };
    if (row && row.project === "local") return { refused: "not_a_publish_row" };
    const fit = publishWriters().filter((c) => !row || c.label === row.label);
    if (!fit.length) return { refused: row ? "row_not_held" : "no_publish_row" };
    if (fit.length > 1) return { refused: "name_a_row", labels: fit.map((c) => c.label).filter(Boolean) };
    return { pick: fit[0] };
  }

  // An unnamed run or file call on the session's own server, routed
  // (stagingRoute): null to run as asked, { text } for a refusal, else
  // { authority, route }.
  async function stagedCallRoute(kind, authority, channelLeaseId) {
    if (!staging || channelLeaseId || !(authority === undefined || authority === null || authority === "")) return null;
    await ensureSession();
    await awaitChecks();
    mintTurnIfNeeded(currentTurn);
    const r = stagingRoute(kind);
    if (!r) return null;
    if (r.refused) {
      const rows = r.labels.length ? ` (${r.labels.join(", ")})` : "";
      return {
        text:
          `[blocked] name_a_row: this turn holds more than one row this call could act under${rows}. ` +
          "Give authority as the row to use: a local row's changes stay in its own copy; a publish row's commit to this turn's staging, " +
          "which reaches the developer when you call release.\n",
      };
    }
    if (r.pick.turn) return { authority: undefined, route: { by: "turn", label: r.pick.label } };
    return { authority: r.pick.label, route: { by: "routed", label: r.pick.label } };
  }

  // Selection and delivery use the same writer read. A lease can be
  // retained across turns; a pending web request cannot.
  function routedWebGrant(itemOf, tiers, authority) {
    const turn_id = identity.turnLeaseId;
    if (!turn_id || closing || lastMintedTurn !== currentTurn || (pendingChecks.size && !isTainted())) return null;
    const siblings = siblingsOf(identity.catalogAdmit).map((a) => a.lease_id);
    const grants = webAuthority(sink, { turn_id, siblings, tools: authorityTools(), env });
    if (!Array.isArray(grants)) return null;
    const r = routeFitting(itemOf, tiers, authority, grants);
    if (!r || r.refused) return r;
    const binding = JSON.stringify([identity.session, currentTurn, turn_id, r.authority_id, identity.taint?.generation ?? 0, isTainted()]);
    return { lease_id: r.lease_id, item: r.item, route: r.route, binding };
  }

  // The web item a fetch acts under (gateway/web_fetch.js), routed: one that
  // lists the URL within its own limits (and trusts the page, in a tainted
  // session) if a lease holds one, else any, which refuses the URL.
  function webGrant({ url, authority } = {}) {
    let href = null;
    try {
      href = url ? fetchUrl(url) : null;
    } catch {
      href = null;
    }
    const web = (c) => c.grant.egress.find((e) => e?.audience === WEB_AUDIENCE);
    const listed = (e) => Boolean(href) && urlClass(href, e) === "green";
    const takes = (e) => listed(e) && !urlRefusal(url, fetchLimits(e)) && (!isTainted() || isTrustedPage(href, e));
    return routedWebGrant(web, [takes, listed], authority);
  }

  // The github item granting pull requests a call acts under
  // (gateway/pull_request.js), routed, with its lease's catalog row: a
  // lease's own row, else the one row that grants pull requests. A lease
  // that is not WriteCapable, or whose row does not take `head` into `base`,
  // is passed over for one that does.
  function pullRequestGrant({ authority, head, base } = {}) {
    const granting = (gatewayCatalog?.rows ?? []).filter((r) => (r.egress ?? []).some(grantsPullRequests));
    const rowOf = (c) => (c.row && granting.includes(c.row) ? c.row : !c.label && granting.length === 1 ? granting[0] : null);
    const fits = (item, c) => {
      const dest = pullRequestDest(item);
      return c.lease.envelope === ENVELOPE.WriteCapable && !pullRequestBranchRefusal(dest, { head, base: base ?? dest.base });
    };
    const r = routeFitting((c) => (rowOf(c) ? c.grant.egress.find(grantsPullRequests) : null), [fits], authority);
    if (!r || r.refused) return r;
    const row = rowOf(r);
    return {
      lease_id: r.lease_id,
      item: r.item,
      envelope: r.lease.envelope,
      egress: r.grant.egress,
      label: row.label,
      approver_rule: rowApprover(row),
      row_envelope: row.envelope ?? null,
      route: r.route,
    };
  }

  // The search item a search acts under (gateway/web_search.js), routed: one
  // whose own limits take the query if a lease holds one.
  function searchGrant({ authority, query } = {}) {
    const search = (c) => c.grant.egress.find((e) => e?.audience === SEARCH_AUDIENCE);
    return routedWebGrant(search, [(e) => !queryRefusal(typeof query === "string" ? query : "", searchLimits(e))], authority);
  }

  function turnSource() {
    const source = turnState.source();
    if (!isTainted() && !planFirst) return source;
    return (session, turn) => {
      let cls = source(session, turn);
      // Plan first: the turn plans under ReadOnly whatever it was classified
      // as; more comes only from an approved plan (submitPlan).
      if (cls && planFirst && cls.envelope !== "ReadOnly") cls = { ...cls, envelope: "ReadOnly", approval: null, egress: [], plan_first: true };
      if (!cls || !isTainted()) return cls;
      const hold = { ...cls, approval: "require_approval", egress: [] };
      const capped = exceedsTaintCap(cls) ? (narrowForTaint(cls) ?? hold) : cls;
      // Nor more than the session held when it was tainted, without the approver.
      return capped.approval !== "require_approval" && widerThanTainted(capped) ? hold : capped;
    };
  }

  // What the session holds now: the widest envelope of the turn's lease and
  // its siblings, and their egress. ReadOnly with none before a turn lease.
  function heldNow() {
    const leases = sink.leases?.();
    const ids = [identity.presentedLeaseId, identity.turnLeaseId, ...siblingsOf(identity.catalogAdmit).map((s) => s.lease_id)].filter(Boolean);
    let envelope = ENVELOPE.ReadOnly;
    const egress = new Set();
    for (const id of ids) {
      const lease = leases?.get?.(id);
      if (!lease || lease.state !== LEASE_STATE.ACTIVE) continue;
      if ((ENVELOPE_RANK[lease.envelope] ?? 0) > ENVELOPE_RANK[envelope]) envelope = lease.envelope;
      for (const e of lease.egress ?? []) egress.add(egressKey(e));
    }
    return { envelope, egress };
  }

  // An egress item as held, whatever the taint cap narrowed of its scopes.
  function egressKey(e) {
    const { scopes: _scopes, ...rest } = e ?? {};
    return JSON.stringify(rest);
  }

  // Whether `d` (a classification or a catalog decision) asks for more than
  // the session held when it was tainted: a wider envelope, or egress it did
  // not hold. A session that started tainted (inherited) held what it had at
  // its first check: the lease it was given, else nothing.
  function widerThanTainted(d) {
    if (!identity.taint) return false;
    const held = (identity.taint.held ??= heldNow());
    if ((ENVELOPE_RANK[d?.envelope ?? "ReadOnly"] ?? 0) > (ENVELOPE_RANK[held.envelope] ?? 0)) return true;
    return (Array.isArray(d?.egress) ? d.egress : []).some((e) => !held.egress.has(egressKey(e)));
  }

  // What the approver sees: why, from which tools, and per tainting result
  // the classifier's verdict as evidence ("flagged", "no_flag", "no_answer",
  // or null when it did not run), never as a recommendation.
  function taintSummary(t) {
    if (!t) return null;
    return {
      taint_id: t.taint_id,
      generation: t.generation,
      since_turn: t.since_turn,
      reasons: [...t.reasons],
      tools: [...t.tools],
      rule_ids: [...t.rule_ids],
      digests: t.digests.slice(-16),
      evidence: t.evidence.slice(-8).map((e) => ({ ...e, reasons: [...e.reasons] })),
      cleared: t.cleared,
      wrote: Boolean(t.wrote),
      ...(t.wrote
        ? { wrote_base: t.wrote.base_lease_id ?? null, wrote_at: t.wrote.at ?? null, ...(staging ? { wrote_generation: t.wrote.generation ?? null } : {}) }
        : {}),
      conversation_id: harnessConversation,
      ...(t.inherited?.length ? { inherited: t.inherited } : {}),
    };
  }

  // A tainted session that runs a call able to change the work's files carries
  // its taint to later sessions on the work (shared/work_taint.js). Marked
  // before the call runs, so a call cut short still counts, and after a call
  // whose own result tainted the session (reportRun); a clear and a new taint
  // start over. `base_lease_id` is the checkout's prior head, not an active
  // turn copied by a private child. Null falls back to the work root. With
  // staging, `generation` is the head's (null before the head is taken: the
  // head is then made from a lease's copy, which these writes may be in).
  function markWrote(envelope, leaseId) {
    if (!isTainted() || identity.taint.wrote || envelope === ENVELOPE.ReadOnly) return;
    identity.taint.wrote = { lease_id: leaseId ?? null, base_lease_id: seeder.sourceOf(leaseId), turn: currentTurn, at: Date.now() / 1000 };
    if (staging) identity.taint.wrote.generation = stagedHeadGeneration();
    emitDurable({
      sqliteSink: sink,
      fallbackSink: fallback,
      event: buildTaintEvent(identity, { ...taintSummary(identity.taint), turn: currentTurn, narrowed: null, wrote_on: leaseId ?? null }),
    });
    log(`turn ${currentTurn}: a tainted session ran a call that can change the work's files (${leaseId}); its taint carries to the work`);
  }

  // Why the work head's files may not go out to the developer's checkout
  // (gateway/project_door.js), or null: a session changed them after it read
  // outside content, this one or an earlier one, and no approver cleared that
  // taint. Through the checkout the files reach tools no taint cap holds.
  // A tainted session's ExecuteLocal turns run without an approver; one that asks for more is held.
  const CLEAR_HINT =
    (staging && !isProduction(env) ? "approving this session's held release clears it (session_door.mjs project show ID, then project approve ID DIGEST); or, " : "") +
    "to clear it, ask this session for a change that needs more than ExecuteLocal (to edit or write the work's files): " +
    "while tainted that turn is held for an approver, who reviews it with gas-approve list and clears it with --clear-taint" +
    (staging && autoExit("review") ? "; to read it meanwhile, session_door.mjs project review --into DIR writes it into a new, empty directory once GAS's checks of it pass" : "");
  // The taints that keep the work's files tainted: this session's own once it
  // wrote, and earlier sessions' carried by files (null when the work's taint
  // cannot be read, which counts as all of them).
  function filesTaint() {
    const own = isTainted() && identity.taint.wrote ? identity.taint : null;
    if (workTaintMode === "off" || !identity.lineageBound) return { own, sources: [] };
    const root = identity.lineage.campaign_id || identity.lineage.lease_id;
    const rows = typeof sink.taintHistory === "function" ? sink.taintHistory(root) : null;
    if (!Array.isArray(rows)) return { own, sources: null };
    return { own, sources: workTaint(rows, { conversation: harnessConversation }).sources.filter((s) => s.carried_by.includes("files")) };
  }
  function pullTainted() {
    const { own, sources } = filesTaint();
    if (own) return `this session changed the work's files after it read outside content (${[...own.tools].join(", ") || "unknown tool"}); ${CLEAR_HINT}`;
    if (!sources) return `the work's taint could not be read from the ledger, so its files are taken as changed under it; ${CLEAR_HINT}`;
    if (!sources.length) return null;
    return `session ${sources.map((s) => s.session).join(", ")} changed the work's files after it read outside content; ${CLEAR_HINT}`;
  }

  // Where the approver's diff of the work's files starts: the base of the
  // taint whose writes began first (`wrote_at`), not the order the ledger
  // lists sessions in, which is by their newest row. A taint that did not
  // record its base, writes whose order is not recorded, or a history that
  // cannot be read, start it at the work-root: every change since the work's
  // files came in.
  function changesBase({ own, sources }) {
    const root = identity.lineage.campaign_id || identity.lineage.lease_id;
    const writes = [
      ...(sources ?? [null]).map((s) => s && { base: s.wrote_base, at: s.wrote_at }),
      ...(own ? [{ base: own.wrote.base_lease_id ?? null, at: own.wrote.at ?? null }] : []),
    ];
    if (!writes.length || writes.some((w) => !w?.base)) return root;
    if (writes.length === 1) return writes[0].base;
    if (writes.some((w) => !Number.isFinite(w.at))) return root;
    return writes.reduce((a, b) => (b.at < a.at ? b : a)).base;
  }
  // With a staged head, what a pull sends is the head, which only a release
  // moves: the diff starts at the head generation the taint whose writes
  // began first started from, by the same order. Null when a taint did not
  // record one (a gateway without staging, a subagent's, or writes before the
  // head was taken), or their order is not recorded: the diff then runs from
  // changesBase's lease to the head's tree.
  function changesGeneration({ own, sources }) {
    const writes = [
      ...(sources ?? [null]).map((s) => s && { generation: s.wrote_generation, at: s.wrote_at }),
      ...(own ? [{ generation: own.wrote.generation ?? null, at: own.wrote.at ?? null }] : []),
    ];
    if (!writes.length || writes.some((w) => !Number.isSafeInteger(w?.generation))) return null;
    if (writes.length === 1) return writes[0].generation;
    if (writes.some((w) => !Number.isFinite(w.at))) return null;
    return writes.reduce((a, b) => (b.at < a.at ? b : a)).generation;
  }

  // What an approver deciding on this session's taint is shown of the work's
  // files: null when no taint keeps them tainted, else what changed since
  // changesBase, or with a staged head since changesGeneration
  // (gateway/work_changes.js), with DefenseClaw's advice on what the
  // changes add, or why they could not be compared. Advice only: it holds
  // nothing and clears nothing.
  const changesConsult = createPromptConsult(env);
  let projectDoor = null;
  async function approvalChanges({ advise = true, paged = advise } = {}) {
    if (!projectDoor || !isTainted() || !identity.lineageBound) return null;
    const taint = filesTaint();
    if (!taint.own && taint.sources?.length === 0) return null;
    try {
      const work = safeLeaseId(identity.lineage.campaign_id || identity.lineage.lease_id);
      const g = staging && work ? changesGeneration(taint) : null;
      const staged = g === null ? null : await staging.headChanges(work, g);
      const c = staged ?? (await projectDoor.changes(changesBase(taint)));
      if (!c) return { error: "the work's files changed in the directory they are compared from, so there is no earlier copy to compare" };
      const { added, entries, ...shown } = c;
      const advice = advise ? await screenChanges(added, { consult: changesConsult, env }) : null;
      const { files: _perFile, ...overall } = advice ?? {};
      return {
        ...shown,
        files: listedFiles(entries, advice),
        files_total: entries.length,
        advice: advice ? overall : null,
        pages: paged ? changesPages(entries, advice) : [],
      };
    } catch (e) {
      return { error: `the work's files could not be compared: ${e.message || e}` };
    }
  }

  // tainted_exits auto_check for `exit` (pull or review): GAS's own check
  // (gateway/exit_check.js) of what staged head `generation` brings since the
  // head generation the taint's changes began on (changesGeneration), the
  // same changes an approver would be shown. Null when the catalog leaves
  // that exit to an approver.
  async function pullCheck(work, generation, exit) {
    if (!autoExit(exit) || !staging) return null;
    const failed = (why) => ({ pass: false, why, record: { pass: false, why } });
    const taint = filesTaint();
    if (!taint.sources) return failed("the work's taint could not be read from the ledger");
    const g = changesGeneration(taint);
    if (g === null) return failed("the head generation the tainted changes began on is not recorded");
    const c = await staging.headChanges(work, g);
    if (!c || c.head_generation !== generation) return failed("the work's head moved during the check");
    const r = await checkExit(c.added, { consult: changesConsult, env });
    log(`project: automatic ${exit} check of generation ${generation} since ${g}: ${r.pass ? "passed" : `did not pass (${r.why})`}`);
    return { ...r, record: { ...r.record, base_generation: g } };
  }

  // The ledger keeps what the approver was shown of the changes by digest and
  // counts, never names or content: the lease directories, or the staged
  // head's generations, it names hold them.
  const ledgerChanges = (c) =>
    c && {
      ...(c.error
        ? { error: c.error }
        : Number.isSafeInteger(c.base_generation)
          ? { base_generation: c.base_generation, head_generation: c.head_generation, digest: c.digest, counts: c.counts, clipped: c.clipped }
          : {
              base_lease_id: c.base_lease_id,
              head_lease_id: c.head_lease_id,
              ...(Number.isSafeInteger(c.head_generation) ? { head_generation: c.head_generation } : {}),
              digest: c.digest,
              counts: c.counts,
              clipped: c.clipped,
            }),
      advice: c.advice ? { ...c.advice, flagged: c.advice.flagged.length } : null,
    };

  // A held release (staging_plane.js askRelease): its approver is shown the
  // staging's changes to the head it started from, or to the head a person
  // last saw while automatic releases are on it, each file's whole diff as
  // pages, with DefenseClaw's advice, and approves them by their digest
  // (approver/server.js). The decision is applied when it comes (`apply`)
  // and recorded with what came of it. Null without an approver.
  async function requestReleaseApproval(ask, apply) {
    if (!approver) return null;
    const { added, entries, ...shown } = ask.changes;
    const advice = await screenChanges(added, { consult: changesConsult, env });
    const { files: _perFile, ...overall } = advice ?? {};
    const rows = ask.rows ?? [];
    const approval = {
      approval_id: ask.approval_id,
      kind: "release",
      session: identity.session,
      turn: currentTurn,
      release: {
        staging_id: ask.staging_id,
        by: ask.by,
        from_session: ask.session,
        from_turn: ask.turn,
        base_generation: ask.base_generation,
        generation: ask.generation,
        marked: ask.marked,
        rows,
        held: ask.held === true,
      },
      // The narrowest of the rows that committed into it: a row that says
      // approver: approvers keeps its release from the developer.
      approver_rule: ask.approver_rule,
      requester: requester(),
      taint: isTainted() ? taintSummary(identity.taint) : (ask.mark ?? null),
      changes: { ...shown, files: listedFiles(entries, advice), files_total: entries.length, advice: advice ? overall : null },
      requested_at: Date.now() / 1000,
    };
    emitApproval("pending", { ...approval, changes: ledgerChanges(approval.changes), ...(ask.auto_check ? { auto_check: ask.auto_check } : {}) });
    log(`staging ${ask.staging_id}: release approval ${approval.approval_id} requested (${entries.length} file(s), by ${ask.by})`);
    const settled = approver
      .request(approval, { pages: changesPages(entries, advice) })
      .then((d) => {
        const r = apply(d);
        emitApproval("decided", {
          approval_id: approval.approval_id,
          kind: "release",
          turn: approval.turn,
          staging_id: ask.staging_id,
          decision: d.decision,
          outcome: r.outcome,
          generation: r.generation ?? null,
          approver: d.approver ?? null,
          approver_uid: d.approver_uid ?? null,
          approver_source: d.approver_source ?? null,
          approver_role: d.approver_role ?? null,
          reason: d.reason ?? null,
          latency_ms: Math.round(((d.decided_at ?? Date.now() / 1000) - approval.requested_at) * 1000),
          changes_digest: approval.changes.digest,
          advice_class: approval.changes.advice?.class ?? null,
        });
        log(`staging ${ask.staging_id}: release approval ${approval.approval_id} ${d.decision}: ${r.outcome}`);
      })
      .catch((e) => log(`release approval ${approval.approval_id}: ${e.message || e}`));
    approvalsInFlight.add(settled);
    settled.finally(() => approvalsInFlight.delete(settled));
    return { approval_id: approval.approval_id };
  }

  // Taint belongs to the work (PLANNED_ROUTES.md, "Provenance across
  // sessions"): a session that binds to a work another session left tainted
  // starts tainted, capped like any tainted session, and its first taint row
  // names each session it inherited from. A history the ledger cannot give
  // taints it too. Read once, when the work is bound.
  let workTaintRead = false;
  function inheritWorkTaint() {
    if (workTaintMode === "off" || workTaintRead || !identity.lineageBound) return;
    workTaintRead = true;
    const root = identity.lineage.campaign_id || identity.lineage.lease_id;
    const rows = typeof sink.taintHistory === "function" ? sink.taintHistory(root) : null;
    const work = Array.isArray(rows) ? workTaint(rows, { conversation: harnessConversation }) : null;
    if (work && !work.tainted) return;
    const reason = work ? "inherited" : "work_taint_unreadable";
    const sources = work?.sources ?? [];
    if (!identity.taint) {
      identity.taint = {
        taint_id: randomUUID(),
        generation: 0,
        since_turn: currentTurn,
        reasons: new Set(),
        tools: new Set(),
        rule_ids: new Set(),
        digests: [],
        evidence: [],
        cleared: null,
      };
    }
    const t = identity.taint;
    t.generation = (t.generation ?? 0) + 1;
    t.reasons.add(reason);
    for (const s of sources) {
      for (const tool of s.tools) t.tools.add(tool);
      for (const id of s.rule_ids) t.rule_ids.add(id);
      for (const d of s.digests) if (!t.digests.includes(d)) t.digests.push(d);
    }
    const named = new Set((t.inherited ?? []).map((s) => s.session));
    t.inherited = [...(t.inherited ?? []), ...sources.filter((s) => !named.has(s.session))];
    if (!t.began) t.began = { tool: null, reasons: [reason], at: Date.now() / 1000, ...(sources[0] ? { session: sources[0].session } : {}) };
    inheritedPending = true;
    log(
      work
        ? `work ${root} is tainted by ${sources.map((s) => s.session).join(", ")}: this session starts tainted`
        : `work ${root}: its taint could not be read from the ledger, so this session starts tainted`,
    );
  }

  function recordInherited() {
    if (!inheritedPending || !identity.lineageBound || !identity.taint) return;
    inheritedPending = false;
    const t = identity.taint;
    t.rooted = true;
    emitDurable({
      sqliteSink: sink,
      fallbackSink: fallback,
      event: buildTaintEvent(identity, {
        ...taintSummary(t),
        turn: currentTurn,
        ...(t.inherited_from ? { inherited_from: t.inherited_from } : {}),
        narrowed: null,
      }),
    });
  }

  // Background classifier checks on tool results (inference_plane/ingress_screen.js)
  // not yet answered. While the session is untainted, its next command and its
  // next turn's lease wait for them; each settles by its own deadline.
  const pendingChecks = new Set();
  function trackCheck(_session, check) {
    pendingChecks.add(check);
    check.finally(() => pendingChecks.delete(check));
  }
  async function awaitChecks() {
    while (pendingChecks.size && !isTainted()) await Promise.race(pendingChecks);
  }

  function noteClassified(record) {
    const e = identity.taint?.evidence.find((x) => x.digest === record.digest);
    if (e) e.classifier = record.classifier?.verdict ?? null;
  }

  // A decision answers what its approver was shown: the turn, the turn's lease
  // and the session's taint as they stood when it was asked. A lease within
  // the cap is not narrowed when more taint arrives, so the lease alone does
  // not show it; the taint's generation does.
  function staleDecision(approval) {
    return (
      currentTurn !== approval.turn ||
      (identity.turnLeaseId ?? null) !== approval.held_lease_id ||
      (identity.taint?.generation ?? 0) !== (approval.taint?.generation ?? 0)
    );
  }

  // An approved decision may also clear the session's taint, with a written
  // reason. The clear lasts until the next result that taints; it is recorded
  // like a taint, with who cleared it and why. Only once the lease the
  // decision approved is minted: one that mints nothing leaves the cap on.
  function clearTaint(approval, d) {
    const reason = typeof d.clear_taint?.reason === "string" ? d.clear_taint.reason.trim() : "";
    if (!d.clear_taint) return null;
    if (!reason) return { cleared: false, why: "no reason was given" };
    if (!isTainted()) return { cleared: false, why: "the session's taint was already cleared" };
    identity.taint.cleared = { by: d.approver ?? null, reason, turn: approval.turn, approval_id: approval.approval_id, at: Date.now() / 1000 };
    emitDurable({
      sqliteSink: sink,
      fallbackSink: fallback,
      event: buildTaintEvent(identity, { ...taintSummary(identity.taint), turn: approval.turn, narrowed: null }),
    });
    if (identity.lineageBound) identity.taint.rooted = true;
    log(`turn ${approval.turn}: taint cleared by ${d.approver} (${reason})`);
    return { cleared: true };
  }

  // The current turn holds more than a tainted session may: retire its lease
  // and mint it again through turnSource, which holds it at ReadOnly with no
  // egress, or keeps a turn whose only egress is a registry claim with that
  // claim narrowed to the pinned lockfile. Its siblings are re-admitted
  // under the cap with it. A turn lease within the cap stays, and only the
  // siblings that are not are (narrowSiblingsForTaint). Returns null when
  // there was nothing to narrow.
  function narrowTurnForTaint(turn) {
    if (turn !== currentTurn || !identity.turnLeaseId) return null;
    const cls = turnState.get(identity.session, turn);
    const from = {
      lease_id: identity.turnLeaseId,
      envelope: identity.lineage.envelope ?? null,
      egress: identity.lineage.egress ?? [],
    };
    if (!cls) return null;
    if (!exceedsTaintCap(from)) return narrowSiblingsForTaint(cls, from);
    // Narrowing takes authority away; an export the turn already froze stays pushable.
    const { kept } = retireTurnLease(identity.turnLeaseId);
    const keptFor = kept.length ? { kept } : {};
    seeder.retired(identity.turnLeaseId);
    clearTurnLease();
    const r = mintTurnChild({ sink, identity, turn, env, envelopeSource: turnSource(), approver: null, catalog: gatewayCatalog, tools: authorityTools() });
    if (!r.minted) return { from, to: null, ...keptFor };
    identity.turnLeaseId = r.lease.lease_id;
    if (cls.decisions) admitTurnCatalog(cls, cls.decisions, r);
    return { from, to: { lease_id: r.lease.lease_id, envelope: r.envelope, held: r.held === true }, ...keptFor };
  }

  // The turn's lease is within the taint cap: each sibling that is not ends
  // (keeping an export it froze, as retireTurnLease does) and its row is
  // admitted again under the cap beside the turn's lease; the siblings within
  // it stay as they are. Null when none was over.
  function narrowSiblingsForTaint(cls, from) {
    const leases = sink.leases?.();
    const current = siblingsOf(identity.catalogAdmit);
    const over = current.filter((s) => {
      const lease = leases?.get?.(s.lease_id);
      return !lease || exceedsTaintCap({ envelope: lease.envelope ?? null, egress: lease.egress ?? [] });
    });
    const turnLease = leases?.get?.(from.lease_id);
    if (!over.length || !turnLease) return null;
    const gone = new Set(over.map((s) => s.lease_id));
    const stay = new Map(current.filter((s) => !gone.has(s.lease_id)).map((s) => [s.label, s]));
    const held = !(identity.catalogAdmit?.authorities ?? []).some((a) => a?.turn_row);
    const { kept } = retireTurnLease(null, over);
    if (cls.decisions) admitTurnCatalog(cls, cls.decisions, { lease: turnLease, held }, { keep: (d) => stay.get(d.label) ?? null });
    const now = new Map(siblingsOf(identity.catalogAdmit).map((s) => [s.label, s.lease_id]));
    return {
      from: null,
      to: null,
      siblings: over.map((s) => ({ from: s.lease_id, label: s.label, to: now.get(s.label) ?? null })),
      ...(kept.length ? { kept } : {}),
    };
  }

  // A tool result that taints (inference_plane/ingress_screen.js), before the
  // model sees the request carrying it. The taint lasts the session: the
  // content stays in the harness's context, and summaries of it outlive the
  // result. Recorded before the narrowed turn is submitted to the approver.
  // `began` is the result that started the taint in force, which refusals
  // name (tool_plane/run_handler.js); the ledger rows do not carry it.
  function taintSession(_session, turn, ingress) {
    if (!identity.taint) {
      identity.taint = {
        taint_id: randomUUID(),
        generation: 0,
        since_turn: turn,
        reasons: new Set(),
        tools: new Set(),
        rule_ids: new Set(),
        digests: [],
        evidence: [],
        cleared: null,
      };
    }
    const t = identity.taint;
    t.generation = (t.generation ?? 0) + 1;
    const retainted = t.cleared;
    t.cleared = null;
    if (retainted) t.wrote = null;
    // What the session holds as the taint begins, before narrowTurnForTaint: no turn widens past it on its own.
    if (!t.held || retainted) t.held = heldNow();
    const why = ingress.taint.includes("consult_unreachable") ? (ingress.consult?.reason ?? null) : null;
    if (!t.began || retainted) {
      t.began = { tool: ingress.tool ?? null, reasons: [...ingress.taint], at: Date.now() / 1000, ...(why ? { consult_reason: why } : {}) };
    }
    for (const reason of ingress.taint) t.reasons.add(reason);
    if (ingress.tool) t.tools.add(ingress.tool);
    for (const id of ingress.consult?.rule_ids ?? []) t.rule_ids.add(id);
    if (!t.digests.includes(ingress.digest)) t.digests.push(ingress.digest);
    let e = t.evidence.find((x) => x.digest === ingress.digest);
    if (!e) {
      e = { tool: ingress.tool ?? null, source_class: ingress.source_class ?? null, digest: ingress.digest, reasons: new Set(), classifier: null };
      t.evidence.push(e);
    }
    if (why) e.consult_reason = why;
    for (const reason of ingress.taint) e.reasons.add(reason);
    if (ingress.classifier?.verdict) e.classifier = ingress.classifier.verdict;
    const narrowed = narrowTurnForTaint(turn);
    emitDurable({
      sqliteSink: sink,
      fallbackSink: fallback,
      event: buildTaintEvent(identity, {
        ...taintSummary(t),
        turn,
        tool: ingress.tool,
        source_class: ingress.source_class,
        digest: ingress.digest,
        withheld: ingress.withheld,
        reasons: ingress.taint,
        narrowed,
        ...(retainted ? { retainted_after: retainted } : {}),
      }),
    });
    if (identity.lineageBound) t.rooted = true;
    log(
      `turn ${turn}: tainted by ${ingress.tool || ingress.source_class || "unknown tool"} (${ingress.taint.join(",")})` +
        (narrowed?.from ? `; ${narrowed.from.envelope} lease retired, now ${narrowed.to?.envelope ?? "none"}` : "") +
        (narrowed?.siblings ? `; siblings ${narrowed.siblings.map((s) => `${s.label} ${s.from} -> ${s.to ?? "none"}`).join(", ")}` : ""),
    );
    if (narrowed?.to?.held) requestTurnApproval(turn, narrowed.to.lease_id);
  }

  // GAS project memory in a request's system prompt that the launch record
  // does not account for (a gateway started without the record, or a harness
  // given other memory): the session is tainted as if the memory were
  // unreviewed. Each block once, once its taint is recorded: until then the
  // request is refused, and the next one tries again.
  const recordedMemory = harnessLaunch?.project_memory?.state === "loaded" ? harnessLaunch.project_memory : null;
  // The same for a GAS skills list (shared/skills.js) the record does not account for.
  const recordedSkills = harnessLaunch?.skills?.state === "loaded" ? harnessLaunch.skills : null;
  // And for a developer skills list (shared/developer_skills.js).
  const recordedDeveloperSkills = harnessLaunch?.developer_skills?.state === "loaded" ? harnessLaunch.developer_skills : null;
  const memoryBlocksSeen = new Set();
  function checkSystemMemory(_session, turn, texts) {
    const unrecorded = [
      ...unrecordedMemory(texts, recordedMemory).map((digest) => ({ digest, reason: "project_memory_unrecorded", source_class: "project_memory" })),
      ...unrecordedSkills(texts, recordedSkills).map((digest) => ({ digest, reason: "skills_unrecorded", source_class: "skills" })),
      ...unrecordedDeveloperSkills(texts, recordedDeveloperSkills).map((digest) => ({
        digest,
        reason: "developer_skills_unrecorded",
        source_class: "developer_skills",
      })),
    ];
    for (const { digest, reason, source_class } of unrecorded) {
      if (memoryBlocksSeen.has(digest)) continue;
      taintSession(identity.session, turn, {
        taint: [reason],
        tool: null,
        source_class,
        digest,
        withheld: false,
        consult: null,
      });
      memoryBlocksSeen.add(digest);
    }
  }

  const ownToolName = (name = "run") => gatewayNaming.spell(name);

  // DEFENSECLAW_SESSION=on. A chain DefenseClaw found across this session's
  // calls taints the session before the call that completes it runs: in a
  // turn wider than a tainted session may hold, the turn's lease is retired,
  // so that call is refused (lease_revoked) and the next runs narrowed.
  function taintForChain(engine, command, tool = "run") {
    const chains = chainRuleIds(engine?.rule_ids);
    if (!chains.length) return;
    taintSession(identity.session, currentTurn, {
      tool: ownToolName(tool),
      source_class: SOURCE_CLASS.workspace,
      digest: ingressDigest(redactCommand(command)),
      withheld: false,
      consult: { rule_ids: chains },
      taint: ["defenseclaw_chain"],
    });
  }

  // DEFENSECLAW_SESSION=on: how a run call ended, which DefenseClaw needs to
  // keep state. Its verdict on the result acts as the ingress screen's does: a
  // finding withholds the result from the model and taints the session; a
  // chain the call completed taints it. One llm.ingress row (screen post_run).
  // A file tool call is reported as its check presented it (admission).
  async function reportRun(out, { callId, command, tool = "run", admission = null, cwd, prerun, trace, lineage, envelope }) {
    const report = await dcSession.ran({
      command: admission?.command ?? command,
      tool: admission?.tool ?? null,
      input: admission?.input ?? null,
      toolUseId: callId,
      cwd,
      ran: out.ran === true,
      event: out.event,
      result: out.result ?? null,
      prerun,
      trace,
    });
    if (!report) return out;
    const text = String(out.mcpText ?? "");
    const consult = contentConsult(consultSummary(consultFromVerdict(report.verdict, consultCfg)));
    const chains = chainRuleIds(report.verdict.engine?.ruleIds);
    const withheld = out.ran === true && withholds(consult);
    const taint =
      out.ran === true
        ? [
            ...taintReasons({
              source_class: SOURCE_CLASS.workspace,
              consultClass: consult.class,
              truncated: report.truncated,
              timedOut: consultTimedOut(consult),
              matched: consultMatched(consult),
            }),
            ...(chains.length ? ["defenseclaw_chain"] : []),
          ]
        : [];
    const record = {
      screen: "post_run",
      hook_event: report.event,
      tool_use_id: callId,
      tool: ownToolName(tool),
      source_class: SOURCE_CLASS.workspace,
      digest: ingressDigest(text),
      chars: text.length,
      scanned_chars: report.scanned,
      truncated: report.truncated,
      consult,
      withheld,
      taint,
    };
    const parentSpanId = infProxy.traceState.resultParent(callId, trace);
    emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildLlmIngress(identity, trace, record, lineage, null, { parentSpanId }) });
    if (taint.length) {
      taintSession(identity.session, currentTurn, record);
      // The call that tainted it already ran: on a lease that can change the work's files, it may have.
      markWrote(envelope, lineage?.lease_id);
    }
    return withheld ? { ...out, mcpText: withheldNotice({ digest: record.digest, consult }) } : out;
  }

  // Single place the turn envelope is recorded in memory for the tool plane.
  // Keyed on the GATEWAY identity.session (not the proxy's session arg) so the
  // write key always matches the read key in runTool, even if the two planes'
  // session resolution ever diverged. Awaits session start then mints the
  // turn child so lineageOf / device ticks during this request see the new lease.
  async function recordTurn(_session, turn, proposed, said = {}) {
    const cls = followUp(turn, proposed);
    turnState.set(identity.session, turn, cls);
    const asked = typeof said?.ownWords === "string" ? said.ownWords.replace(/\s+/g, " ").trim().slice(0, ASKED_CHARS) : "";
    askedByTurn.set(turn, asked || (cls.follows_turn !== undefined ? askedByTurn.get(cls.follows_turn) ?? "" : ""));
    for (const t of askedByTurn.keys()) if (t < turn - 8) askedByTurn.delete(t);
    if (rowDestinations) {
      outsideTurn = null;
      const words = typeof said?.ownWords === "string" ? said.ownWords : "";
      const before = words && cls.follows_turn !== undefined ? ownWordsByTurn.get(cls.follows_turn) ?? "" : "";
      ownWordsByTurn.set(turn, before ? `${before}\n${words}` : words);
      for (const t of ownWordsByTurn.keys()) if (t < turn - 8) ownWordsByTurn.delete(t);
    }
    currentTurn = turn;
    // A turn that runs ReadOnly though no catalog row made it so has no hold
    // to explain it; the developer and the model are told why (run_handler
    // describeClassification).
    const why = readOnlyWhy(cls);
    identity.classification = why ? { turn, why } : null;
    log(`turn ${turn}: classified ${cls.envelope} (${cls.category || (cls.timed_out ? "timed out" : cls.unset ? "no classifier set" : why || "?")})`);
    await ensureSession();
    await awaitChecks();
    mintTurnIfNeeded(turn);
    await leaseChannelSync;
    return cls;
  }

  // A follow-up that names no new work ("try again", "the approver has
  // approved it") asks for what the turn before it asked for, whatever row the
  // selector picked for it alone. carryTo and keepTo then decide, as for any
  // turn, whether that turn's approval or lease still holds. A prompt the
  // consult vetoed or held for confirmation, or one that follows no
  // classified turn, keeps its own classification.
  function followUp(turn, cls) {
    if (!cls?.continuation || cls.source === "fail_closed" || cls.category === "consult_veto" || currentTurn === turn) return cls;
    if (cls.consult?.class === "confirm") return cls;
    const last = turnState.get(identity.session, currentTurn);
    if (!last || last.source === "fail_closed") return cls;
    log(`turn ${turn}: names no new work; asks for turn ${currentTurn}'s ${last.envelope} (${last.category || "?"}), not the selector's ${cls.envelope} (${cls.category || "?"})`);
    return { ...last, task_digest: cls.task_digest, consult: cls.consult, hidden_chars: cls.hidden_chars, continuation: true, follows_turn: currentTurn };
  }

  // The FULL inference pipeline (router/frontier/lemonade/gpu/telemetry). On a
  // classified new turn it feeds recordTurn (the in-memory seam). Shares the sink
  // so both planes write one ledger, and we FORCE the proxy's session to the
  // gateway's identity.session so llm.request and axis.toolcall correlate (and the
  // seam key agrees) regardless of whether AXIS_SESSION was set.
  let harnessClient = null;
  const trustedFetchDigests = new Map();
  // GAS_NATIVE_FILE_TOOLS=staged: the verdict on each of Claude Code's own
  // file calls the inference plane holds, under the current turn's lease.
  async function admitNative({ id, tool, input }) {
    const ask = nativeAdmission(tool, input);
    if (!ask) return { policyWouldDeny: true, admissionEngine: { reason: "the call is missing what it needs" } };
    const forCall = identity.forCall();
    return admission.judge({
      command: ask.command,
      tool: ask.tool,
      input: ask.input,
      argvRedacted: ask.argvRedacted,
      identity: forCall,
      trace: infProxy.traceState.ensure(),
      cwd: admissionCwd(stateRoot, forCall),
      toolUseId: id,
    });
  }
  // The native writes released since the last commit (native_session.js),
  // and the harness's view across turns (native_view.js): filled from each
  // turn's lease before that turn's first native call is judged, committed
  // at each sync point under the lease it holds.
  // The lineage each lease the view was filled from had then: its policy is
  // the one its commits are applied under.
  const viewLineage = new Map();
  const nativeSession = nativeFiles
    ? createNativeSession({
        baseline: nativeBaseline.entries,
        judgeRewind: async (rewind) => {
          await awaitChecks();
          mintTurnIfNeeded(currentTurn);
          return judgeRewind(rewind, { envelope: identity.lineage?.envelope ?? null, admit: admitNative });
        },
      })
    : null;
  const nativeView =
    nativeFiles && sandboxing.executor
      ? createNativeView({
          session: nativeSession,
          executor: sandboxing.executor,
          prepare: async (leaseId) => {
            const call = identity.forCall();
            if (call.lineage?.lease_id === leaseId) {
              viewLineage.set(leaseId, { envelope: call.lineage.envelope ?? null, axis: call.lineage.axis ?? [] });
              await seeder.ensure(call);
            }
            ensureLeaseWorkspace(stateRoot, leaseId);
          },
          leaseState: (id) => sink.leases?.()?.get?.(id)?.state ?? null,
          endedHere: (id) => endedHere.has(id),
          policyFor: (id) => {
            const sel = selectPolicyForLease(viewLineage.get(id) ?? null, env);
            if (!sel.policy) return null;
            try {
              return readFileSync(sel.policy, "utf8");
            } catch (e) {
              log(`native view: the policy for ${id} (${sel.policy}): ${e.message}`);
              return null;
            }
          },
          onRecord: (record) => {
            const lineage = boundLineage();
            sink.emit(
              buildLlmNativeCommit(infProxy.identity, infProxy.traceState.ensure(), record, lineage ? { ...lineage, lease_id: record.lease_id } : null),
            );
          },
          log,
        })
      : null;
  async function judgeNative(call) {
    await awaitChecks();
    mintTurnIfNeeded(currentTurn);
    if (nativeView) {
      const ready = await nativeView.ensure(identity.turnLeaseId).catch((e) => {
        log(`native view: the fill from ${identity.turnLeaseId} failed: ${e.message}`);
        return false;
      });
      if (!ready) return { allow: false, reason: notReadyText(call.name) };
    }
    return judgeNativeCall(call, { envelope: identity.lineage?.envelope ?? null, admit: admitNative, held: describeHold(identity.held) ?? describeOutsideCeiling(identity.outsideCeiling) });
  }
  // Claude Code's own Bash (native_bash.js): checked against its table, then
  // run down the run tool's path under the turn's lease, at the hold, with a
  // receipt bound to the call's id and exact command. Its result waits for
  // native_bash, which Claude Code calls in its place.
  const nativeBashResults = nativeFiles ? createNativeBashResults() : null;
  async function runNativeBash(call) {
    const checked = checkBashInput(call.input);
    if (!checked.ok) return { allow: false, reason: `GAS refused this Bash: ${checked.reason}` };
    if (nativeSession.pending().length) return { allow: false, reason: BASH_NOT_READY_TEXT };
    await awaitChecks();
    mintTurnIfNeeded(currentTurn);
    if (nativeView) {
      const ready = await nativeView.ensure(identity.turnLeaseId).catch((e) => {
        log(`native view: the fill from ${identity.turnLeaseId} failed: ${e.message}`);
        return false;
      });
      if (!ready) return { allow: false, reason: notReadyText(call.name) };
    }
    const spec = { command: checked.command, native: { tool: call.name, toolUseId: call.id }, timeoutMs: checked.timeoutMs };
    const out = await runGoverned(spec, exec, { ...(harnessClient ? { client: harnessClient } : {}), toolUseId: call.id });
    nativeBashResults.settle(call.id, checked.command, out);
    return { allow: true, ran: out.ran === true, command_sha256: commandDigest(checked.command), command_id: out.receipt?.command_id ?? null };
  }
  const infProxy = createInferenceProxy({
    env: { ...env, AXIS_SESSION: identity.session, LLM_SESSION: identity.session },
    sink,
    onTurnClassified: recordTurn,
    onIngress: taintSession,
    onIngressCheck: trackCheck,
    onIngressClassified: noteClassified,
    onSystemPrompt: checkSystemMemory,
    onAuditedRequest: ensureSession,
    trustedOrigin: (r) => (isWebFetchTool(r.tool, gatewayNaming) ? (trustedFetchDigests.get(r.digest) ?? null) : null),
    onNewTurn: dcSession ? (_session, _turn, trace) => dcSession.turn(trace) : null,
    lineageOf: boundLineage,
    harnessOf: () => identity.harness || { ...(harnessClient ? { client: harnessClient } : {}), ...sessionIds },
    harnessInVm: envFlagOn(env.HARNESS_IN_VM),
    catalog: gatewayCatalog,
    ownTools: servedToolNames,
    nativeJudge: nativeFiles ? judgeNative : null,
    nativeBash: nativeFiles ? { run: runNativeBash, splitReason: BASH_SPLIT_TEXT, display: displayInput } : null,
    nativeSync: nativeView ? (body) => nativeView.sync(body) : null,
    onNativeCalls: nativeFiles ? (calls) => nativeSession.announce(calls) : null,
  });
  if (infProxy.ingressPosture?.note) log(infProxy.ingressPosture.note);
  // One session trace for both planes' session rows (TELEMETRY_CONTRACT §8).
  identity.sessionTrace = infProxy.sessionTrace;
  if (kernelUser) infProxy.identity.adoptKernelUser(kernelUser);

  const doorConfig = sessionDoorFromEnv(env);
  // The door can ask before this assignment runs only if a request arrives
  // during construction, which it cannot: listen() is after it.
  let deskApi = async () => ({ status: 503, body: { error: "desk_mcp_not_ready" } });
  // The developer's checkout in and out of the work (GAS #103), and the
  // approver's view of what changed in it under a taint (approvalChanges).
  projectDoor = stateRoot
    ? createProjectDoor({
        stateRoot,
        identity,
        executor: sandboxing.executor,
        record: projectRecorder(identity, (event) => emitDurable({ sqliteSink: sink, fallbackSink: fallback, event })),
        log,
        env,
        outTainted: pullTainted,
        outChecked: pullCheck,
        onReceived: (work, dir) => sessionRegistryTool?.pinStart(work, dir),
        onOffered: (files) => landing.offered(files),
        onKept: (kept) => {
          landing.kept(kept);
          staging?.kept(kept);
        },
        stagedHead: staging ? (work) => staging.head(work) : null,
      })
    : null;
  if (projectDoor && staging) {
    projectDoor.staging = {
      status: () => staging.status(),
      release: (id) => staging.releaseById(id),
      discard: (id) => staging.discard(id),
      exportBackup: (id) => staging.exportBackup(id),
      showRelease: (id, options) => staging.showRelease(id, options),
      decideRelease: (id, d) => staging.decideRelease(id, d),
    };
  }
  if (doorConfig) {
    const onTerminal = Boolean(sandboxing.executor?.harnessLaunch?.tty);
    // One gateway is one session, and its work is bound for good: with the
    // harness gone, a new session is a new gateway, which the installed unit
    // (Restart=always) starts once this one exits.
    const endsWithHarness = onTerminal && envFlagOn(env.GAS_SESSION_ENDS_WITH_HARNESS) && typeof onHarnessEnded === "function";
    door = createSessionDoor({
      ...sessionDoor,
      config: doorConfig,
      identity,
      env,
      log,
      endsWithHarness,
      isEnding: () => closing,
      deskMcp: (ask) => deskApi(ask),
      // A later start that finds no work-root asks again, as a call would, with its own ask.
      start: async ({ newWork = false, resume = null, ceiling = null, first = false } = {}) => {
        await ensureSession();
        if (!first && !identity.lineageBound && startLineage({ newWork, resume, ceiling })?.ok) await warmSessionSandbox();
        else if (warmFailed && identity.lineageBound) await warmSessionSandbox();
        await startPersonServers();
        return lineageStart;
      },
      onBound: (who) => {
        sessionToken = randomBytes(32).toString("base64url");
        if (sandboxing.executor?.harnessLaunch) {
          sandboxing.executor.harnessLaunch = guestHarnessLaunch(env, { token: sessionToken, modelAuth: cfg.modelAuth });
        }
        infProxy.identity.adoptKernelUser(who);
        if (personServers.length) personReady = ensureSession().then(() => startPersonServers());
      },
      // The harness's terminal reaches its person only through the door,
      // each attach checked by the broker against the work's lease.
      terminal: onTerminal
        ? createDoorTerminal({
            sink,
            identity,
            terminalSandbox: () => sandboxing.executor.terminalSandbox(),
            socketPath: sandboxing.executor.socketPath,
            log,
            onHarnessEnded: (ended) => {
              if (!endsWithHarness) return;
              log(`the harness on ${ended.sandbox_id} exited: the session ends (GAS_SESSION_ENDS_WITH_HARNESS=on), work ${ended.lease_id} stays resumable`);
              onHarnessEnded(ended);
            },
          })
        : null,
      project: projectDoor,
      record: (refused) =>
        emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildSessionDoorRefused(identity, refused) }),
      hold: holdView,
      services: () => serviceTool?.view() ?? [],
      classification: () => (identity.classification ? describeClassification(identity.classification) : null),
      unlanded: () => landing.unlanded(),
      signinRequired: () => outside.signinRequired().map((server) => ({ server, command: signinCommandFor(server, env) })),
      sessionToken: () => sessionToken,
      // As a start would offer it to `who`: the kernel's uid and its account, in this session's tenant.
      listWork: ({ uid, user }) =>
        listResumableWork(sink, {
          identity: {
            session: identity.session,
            user,
            userSource: "kernel",
            uid,
            tenant: identity.tenant ?? null,
            workspace: identity.workspace ?? null,
            lineageBound: false,
            lineage: {},
          },
        }),
      workCeiling: () => sink?.leases?.()?.get?.(identity.lineage.campaign_id || identity.lineage.lease_id)?.ceiling ?? null,
      workEnded: () => {
        const root = identity.lineage.campaign_id || identity.lineage.lease_id;
        const row = root ? sink?.leases?.()?.get?.(root) : null;
        if (!row) return null;
        const expired = row.state === LEASE_STATE.ACTIVE && Number.isFinite(row.expiry) && row.expiry <= Date.now() / 1000;
        if (row.state === LEASE_STATE.ACTIVE && !expired) return null;
        return {
          lease_id: root,
          state: expired ? LEASE_STATE.EXPIRED : row.state,
          ...(stoppedBy && [LEASE_STATE.DRAINING, LEASE_STATE.REVOKED].includes(row.state) ? { stopped: stoppedBy } : {}),
        };
      },
    });
  }

  const deviceSampler = startDeviceSampler({
    sink, deviceId: identity.deviceId, identity, env, diskPath: dirname(resolve(cfg.auditDb)),
    health: createRuntimeHealth({ env }),
  });

  // Outside MCP servers reach the harness only through this gateway
  // (gateway/outside_mcp.js), under the MCP server name the harness gives it
  // (GAS_MCP_SERVER_NAME, default axis). Trusted servers' tools join the
  // user's side for the screen. Stdio servers run contained, through the
  // launcher (GAS_MCP_LAUNCHER_SOCKET).
  const ingressCfg = ingressConfig(env, { production: isProduction(env) });
  const mcpServerName = String(env.GAS_MCP_SERVER_NAME || "axis").trim() || "axis";
  // How the harness names the gateway's tools (GAS_HARNESS's profile).
  const gatewayNaming = toolNaming({ profile: ingressCfg.harness, server: mcpServerName });
  const outsideServers = outsideServersFromEnv(env);
  const outsideEvents = {
    tools: buildOutsideToolsEvent,
    call: buildOutsideCallEvent,
    stop: buildOutsideStopEvent,
    egress: buildOutsideEgressEvent,
  };
  // A person server ("auth": "person") is reached with the token of the
  // session's user, which the credential proxy gives for one request at a
  // time under the session's work-root: only once the door has named that
  // user and the session has its root.
  const personServers = outsideServers.filter((s) => s.auth === "person");
  const ticketSock = credentialTicketSock(env);
  function personToken({ server, url, staleGeneration = null }) {
    if (identity.userSource !== "kernel" || !Number.isInteger(identity.uid) || !identity.lineageBound) {
      return Promise.resolve({ ok: false, reason: "no_verified_user" });
    }
    return personTokenHttp(ticketSock, {
      server,
      url,
      lease_id: identity.lineage.campaign_id || identity.lineage.lease_id,
      uid: identity.uid,
      session: identity.session,
      ...(staleGeneration ? { stale_generation: staleGeneration } : {}),
    });
  }
  const deskLookupAll = deskLookup ?? dnsLookupAll;
  // A desk server's header values, one request at a time, under the session's
  // root and the uid the door read (shared/desk_secrets.js). A server
  // connected as the session starts waits for its root to be bound.
  async function deskHeaders({ server, url }) {
    if (!ticketSock) return { ok: false, reason: "no_credential_proxy" };
    await lineageDone;
    if (identity.userSource !== "kernel" || !Number.isInteger(identity.uid) || !identity.lineageBound) {
      return { ok: false, reason: "no_verified_user" };
    }
    return deskHeadersHttp(ticketSock, {
      server,
      url,
      lease_id: identity.lineage.campaign_id || identity.lineage.lease_id,
      uid: identity.uid,
      session: identity.session,
    });
  }
  const outside = createOutsideMcp({
    servers: outsideServers,
    env: sessionEnv,
    routerChecks: ingressCfg.routerChecks ? createRouterChecks(routerChecksConfig(env)) : null,
    checkDeadlineMs: ingressCfg.routerCheckDeadlineMs,
    isTainted,
    granted: outsideGranted,
    ...(rowDestinations ? { admitCall: admitOutsideCall } : {}),
    emit: (kind, record) =>
      emitDurable({
        sqliteSink: sink,
        fallbackSink: fallback,
        event: outsideEvents[kind](identity, record, kind === "call" ? infProxy.traceState.askedLinks(record?.tool_use_id) : null),
      }),
    log,
    personToken: personServers.length && ticketSock ? personToken : null,
    signinCommand: (server) => signinCommandFor(server, env),
    ...(outsideConnect ? { connect: outsideConnect } : {}),
    ...(outsideConsult !== undefined ? { consult: outsideConsult } : {}),
    deskTransport: (s) => pinnedFetch({ allowPrivate: s.allowPrivate === true, lookupAll: deskLookupAll }),
    deskHeaders,
  });

  // A desk user's own HTTPS servers (gateway/desk_mcp.js): the list beside
  // this gateway's state, one row per uid, names and header names only.
  const deskStore = createDeskStore({ file: join(stateRoot, "desk-mcp.json") });
  const operatorNames = new Set(outsideServers.map((s) => s.name));
  const deskOrigins = parseOrigins(env.GAS_DESK_MCP_ORIGINS);
  // "Ever tainted in this session": a cleared taint still counts.
  const deskGate = () => (identity.taint ? "session_tainted" : identity.egressSeen?.lease_id ? "session_had_egress" : null);
  const deskRecord = (row) =>
    emitDurable({
      sqliteSink: sink,
      fallbackSink: fallback,
      event: buildDeskMcpEvent(identity, { ...row, profile: gasProfile(env) }),
    });
  deskApi = (ask) =>
    deskRequest(ask, {
      store: deskStore,
      outside,
      servers: outsideServers,
      origins: deskOrigins,
      lookupAll: deskLookupAll,
      midSession: () => Boolean(door?.isBound()),
      gate: deskGate,
      record: deskRecord,
    });

  // WebFetch (gateway/web_fetch.js): offered when a catalog row names sites.
  const webFetch = createWebFetch({
    env: sessionEnv,
    catalog: gatewayCatalog,
    approver,
    isTainted,
    grantOf: webGrant,
    approvalContext: () => ({
      session: identity.session,
      turn: currentTurn,
      requester: requester(),
      taint: taintSummary(identity.taint),
    }),
    emit: (phase, record) =>
      emitDurable({
        sqliteSink: sink,
        fallbackSink: fallback,
        event: buildFetchEvent(identity, phase, record, infProxy.traceState.askedLinks(record?.tool_use_id)),
      }),
    onApproval: emitApproval,
    onTrusted: (digest, origin) => trustedFetchDigests.set(digest, origin),
    log,
  });
  // open_pull_request (gateway/pull_request.js): offered when a catalog row grants pull requests.
  const pullRequests = createPullRequestTool({
    catalog: gatewayCatalog,
    approver,
    grantOf: pullRequestGrant,
    approvalContext: () => ({
      session: identity.session,
      turn: currentTurn,
      requester: requester(),
      taint: taintSummary(identity.taint),
    }),
    emit: (record, phase = "result") =>
      emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildPullRequestEvent(identity, phase, record) }),
    onApproval: emitApproval,
    open: credentialTicketSock(sessionEnv) ? (ask) => openPullRequestHttp(credentialTicketSock(sessionEnv), ask) : null,
    lastPush: ({ repo, ref }) =>
      identity.lineageBound && typeof sink?.lastAppliedPush === "function"
        ? sink.lastAppliedPush({ campaign_id: identity.lineage.campaign_id, repo, ref })
        : null,
    log,
  });
  const trustOutside = () => infProxy.trustTools(outside.trusted().flatMap((t) => gatewayNaming.names(t)));
  // With a session door they start once its user is bound there (ensureSession):
  // none is launched or connected to, and no tool list is screened or recorded,
  // before someone the kernel named has started the session. close() waits for
  // a start under way and starts none after it.
  let outsideStart = null;
  let outsideClosed = false;
  // The desk list is read when the session's user is bound, and a server
  // added after that connects on this gateway (desk_mcp.js). Neither restarts it.
  async function adoptDeskServers() {
    if (!door?.isBound()) return;
    let rows;
    try {
      rows = deskStore.list(door.startedBy().uid);
    } catch (e) {
      log(`desk MCP: ${e.message || e}`);
      return;
    }
    const uid = door.startedBy().uid;
    for (const row of rows) {
      try {
        const entry = await checkDeskServer(
          { name: row.name, url: row.url, ...(row.headers?.length ? { headers: row.headers } : {}) },
          { operatorNames, lookupAll: deskLookupAll, origins: deskOrigins },
        );
        await outside.add(entry);
      } catch (e) {
        if (e.code === "already_listed") continue;
        log(`desk MCP ${row?.name ?? "?"}: not offered this session, ${e.message || e}`);
        deskRecord({ action: "load", uid, user: door.startedBy().user, mid_session: false, decision: "refused", reason: e.code ?? "desk_mcp_failed", server: row?.name ?? null });
      }
    }
  }
  function startOutside() {
    outsideStart ??= outsideClosed
      ? Promise.resolve()
      : adoptDeskServers()
          .then(() => outside.start())
          .then(trustOutside)
          .catch((e) => log("outside MCP servers:", e.message || e));
    return outsideStart;
  }
  if (!door) startOutside();
  // /mcp waits for the person servers' connect as for the others'.
  let personReady = Promise.resolve();
  let personAttempt = null;
  if (personServers.length && !doorConfig) outside.personUnavailable("needs_session_door");
  else if (personServers.length && !ticketSock) outside.personUnavailable("no_credential_proxy");
  function startPersonServers() {
    if (personAttempt) return personAttempt;
    if (!personServers.length || !door || !ticketSock || identity.userSource !== "kernel" || !identity.lineageBound) {
      return Promise.resolve();
    }
    personAttempt = outside
      .startPerson({ uid: identity.uid })
      .then(trustOutside)
      .catch((e) => log("outside MCP person servers:", e.message || e));
    personReady = personAttempt;
    return personAttempt;
  }

  // GAS_REGISTRY_HOP=on serves install_packages (gateway/registry_tool.js).
  // auto is resolved to on or off before start (run_unified.sh); one that
  // reaches here unresolved serves nothing, as the launches were planned off.
  let sessionRegistryTool = null;
  if (String(env.GAS_REGISTRY_HOP ?? "").trim() === "auto") {
    log("GAS_REGISTRY_HOP=auto was not resolved before start (gateway/run_unified.sh does): install_packages is not offered");
  }
  if (registryHopOn(env)) {
    if (process.platform === "win32") {
      log("GAS_REGISTRY_HOP=on is not supported on Windows yet: install_packages is not offered");
    } else {
      sessionRegistryTool = createRegistryTool({
        env,
        auditDb: cfg.auditDb,
        stateRoot,
        sink,
        fallback,
        identity,
        admission,
        approver,
        isTainted,
        currentTurn: () => currentTurn,
        taintSummary,
        emitApproval,
        requester,
        runTool,
        fresh: (leaseId) => sandboxing.executor?.fresh?.(leaseId) ?? false,
        route: (itemOf, authority) => routeTool(itemOf, authority),
        usable: leaseUsable,
        fetchImpl: registryFetch,
        log,
      });
    }
  }

  // GAS_SERVICE_PORTS=on serves open_service and close_service (gateway/service_tool.js).
  if (servicePortsOn(env)) {
    if (!sandboxing.executor) {
      log("GAS_SERVICE_PORTS=on needs the session sandbox (SANDBOX_SOCKET): open_service is not offered");
    } else {
      serviceTool = createServiceTool({
        env,
        sink,
        fallback,
        identity,
        stateRoot,
        executor: () => sandboxing.executor,
        approver,
        emitApproval,
        requester,
        taintSummary,
        isTainted,
        ownerKnown: () => Boolean(door?.isBound()) && identity.userSource === "kernel",
        currentTurn: () => currentTurn,
        usable: leaseUsable,
        // The turn's lease as a run call would have it: the session, the turn's lease, its seeded directory.
        prepare: async () => {
          await ensureSession();
          await awaitChecks();
          if (!identity.lineageBound) startLineage();
          mintTurnIfNeeded(currentTurn);
          const call = identity.forCall();
          if (!call.turnLeaseId || call.lineage.lease_id !== call.turnLeaseId) return { reason: "no_turn_lease" };
          const unseeded = unseededReason(await seedCall(call, call.turnLeaseId));
          if (unseeded) return { reason: unseeded };
          const sel = selectPolicyForLease(call.lineage, env);
          call.lineage.policy_digest = sel.policyDigest;
          const catalogNow = sink.authorityCatalog?.current?.().catalog ?? gatewayCatalog;
          const limits = leaseLimitsFor(env, sel.envelope, { rows: leaseRows(sink.leases?.(), catalogNow, call.lineage.lease_id) });
          return { call, policyPath: sel.policy, policyVerified: sel.verified === true, limits: limits.values };
        },
        log,
      });
    }
  }

  // WebSearch (gateway/web_search.js): offered when a catalog row names a
  // search provider and the gateway holds its key (GAS_WEBSEARCH_KEY_FILE).
  const webSearch = createWebSearch({
    env: sessionEnv,
    catalog: gatewayCatalog,
    approver,
    isTainted,
    grantOf: searchGrant,
    approvalContext: () => ({ session: identity.session, turn: currentTurn, taint: taintSummary(identity.taint) }),
    emit: (phase, record) =>
      emitDurable({
        sqliteSink: sink,
        fallbackSink: fallback,
        event: buildSearchEvent(identity, phase, record, infProxy.traceState.askedLinks(record?.tool_use_id)),
      }),
    onApproval: emitApproval,
    log,
  });

  // Programmatic/test entry point: classify a request body directly (the real
  // path is infProxy.handle). Mirrors the proxy's classify step.
  async function classifyRequest(reqBody) {
    if (!reqBody || infProxy.sideRequest(reqBody) || !isNewUserTurn(reqBody)) {
      return { classified: false, turn: currentTurn };
    }
    await ensureSession();
    if (dcSession) await dcSession.turn();
    classifyCounter += 1;
    const info = extractRequest(reqBody);
    const ownWords = userText(messageUserWords(reqBody), ingressCfg.harness);
    const classifyText = userText(info.lastUserText || info.promptText, ingressCfg.harness);
    const cls = await classifyTurn(classifyText, sessionEnv, { catalog: gatewayCatalog, lineage: boundLineage() });
    sink.emit(buildTurnClassified(identity, { turn: classifyCounter }, cls));
    const recorded = await recordTurn(identity.session, classifyCounter, cls, { ownWords });
    return { classified: true, turn: classifyCounter, envelope: recorded.envelope };
  }

  // Tool plane: child is usually already minted at classify. Fallback mint
  // only when this turn has no child yet (its classify failed).
  function claimedRawFor(authority, channelLeaseId) {
    if (channelLeaseId) {
      const a = (identity.catalogAdmit?.authorities || []).find(
        (x) => x.mint && x.lease_id === channelLeaseId,
      );
      return a ? { claimedRaw: a.role_id, missing: false } : { claimedRaw: undefined, missing: true };
    }
    // Guest splice lands on the session socket. Ordinals there are guest-controlled
    // until this channel is lease-bound. Ignore them when the harness is in the VM.
    if (envFlagOn(env.HARNESS_IN_VM)) return { claimedRaw: undefined, missing: false };
    return { claimedRaw: authority, missing: false };
  }

  function runTool(command, execImpl = exec, harness = null, authority = undefined, channelLeaseId = undefined, tell = null) {
    return runGoverned({ command }, execImpl, harness, authority, channelLeaseId, tell);
  }

  // A file tool call (tool_plane/file_tools.js) goes down run's path.
  // Arguments the tool cannot take are refused before anything is asked or run.
  // A read that stops at a file with other names in the workspace goes down it
  // once more, with each name judged as a read of its own.
  async function runFileTool(name, args, execImpl = exec, harness = null, authority = undefined, channelLeaseId = undefined, route = null, tell = null) {
    const call = compileFileCall(name, args);
    if (!call.ok) return { ran: false, mcpText: call.text, event: null };
    const out = await runGoverned({ ...call, route }, execImpl, harness, authority, channelLeaseId, tell);
    const names = alsoNamed(out);
    if (!names) return out;
    const named = compileFileCall(name, args, { alsoNamed: names });
    if (!named.ok) return { ...out, mcpText: named.text };
    return runGoverned({ ...named, route }, execImpl, harness, authority, channelLeaseId, tell);
  }

  // `spec` is a run call ({ command }) or a compiled file call, which also
  // names what the policy authority is asked (admission), what the ledger
  // records (argvRedacted, tool) and what an approver sees (shell).
  async function runGoverned(spec, execImpl, harness, authority, channelLeaseId, tell = null) {
    if (sessionRegistryTool) await sessionRegistryTool.restore(harness);
    const once = (onLease = null) => runGovernedOnce(spec, execImpl, harness, authority, channelLeaseId, false, onLease);
    let out = await once();
    if (out.event?.block_reason === "authority_changed") {
      if (!channelLeaseId) {
        const retry = readmitTurn();
        await leaseChannelSync;
        if (retry) out = await once();
      } else if (identity.catalogAdmit?.authorities?.some((a) => a.mint && a.lease_id === channelLeaseId)) {
        // Reconcile the current catalog, but never replay a channel-
        // bound call or move it onto a different lease.
        readmitTurn();
        await leaseChannelSync;
      }
    }
    if (!channelLeaseId) out = await waitOnHold(out, once, tell);
    return typeof out?.mcpText === "string" ? { ...out, mcpText: landing.tell(staging ? staging.tell(out.mcpText) : out.mcpText) } : out;
  }

  // The writer revoked a lease of this turn because it no longer fit what is
  // in force (axis.authority.changed), or the turn's lease is offered a tool
  // it was not granted with. Only what no longer fits is admitted again,
  // under what is in force now; a row that now asks for approval mints
  // nothing until it is given.
  //
  // The turn's lease itself: a new one is minted for the turn's row, the
  // leases under the old one that still fit are carried under it with their
  // files (carryChildren, axis.authority.carried), and the rest end with the
  // old. Only siblings within the new turn and plan caps stay.
  // Only a sibling: it is admitted again
  // beside the turn's lease, and the others carry on. True when a call
  // refused for this may run again.
  function readmitTurn() {
    const turn = lastMintedTurn;
    const from = identity.turnLeaseId;
    if (turn < 0 || !from) return false;
    if (stillGranted(from)) return readmitChildren(turn, from);
    identity.held = null;
    approvedHold = null;
    grant = null;
    holdDecision = null;
    const r = mintTurnChild({
      sink,
      identity,
      turn,
      env,
      envelopeSource: turnSource(),
      approver: isTainted() ? null : env.GATEWAY_APPROVER || null,
      catalog: gatewayCatalog,
      tools: authorityTools(),
      succeeds: from,
    });
    noteOutsideCeiling(turn, r);
    const moved = r.minted
      ? carryChildren(sink, { from_lease_id: from, to_lease_id: r.lease.lease_id, tools: authorityTools(), env })
      : { carried: [], dropped: [] };
    retire(from, { end: r.minted ? LEASE_END.replaced : LEASE_END.withdrawn });
    seeder.retired(from);
    log(
      `turn ${turn}: authority changed under lease ${from}; ` +
        (r.minted
          ? `re-admitted as ${r.lease.lease_id} envelope=${r.envelope}, ${moved.carried.length} child(ren) carried, ${moved.dropped.length} ended`
          : "not re-admitted"),
    );
    if (!r.minted) {
      retireTurnLease(null, siblingsOf(identity.catalogAdmit));
      clearTurnLease();
      return false;
    }
    identity.turnLeaseId = r.lease.lease_id;
    seeder.supersede(from, identity.forCall());
    for (const c of moved.carried) void seeder.carry(c.from, c.to, identity.forCall());
    const to = new Map(moved.carried.map((c) => [c.from, c.to]));
    const ended = new Map(moved.dropped.map((d) => [d.lease_id, d.reason]));
    // A replacement lease does not inherit the old lease's approved plan.
    // Recheck what each sibling actually holds, including ReadOnly egress.
    const cap = planCap(r.lease);
    const store = sink.leases?.();
    for (const s of siblingsOf(identity.catalogAdmit)) {
      const lease = store?.get?.(s.lease_id);
      const fits = siblingFits(store, lease, {
        turn_lease_id: r.lease.lease_id,
        parent_lease_id: r.lease.parent_lease_id,
        presented_lease_id: identity.presentedLeaseId,
        maxEnvelope: cap,
      });
      if (fits && capMintForPlan([{ ...lease, mint: true }], cap)[0].mint) continue;
      retire(s.lease_id);
      ended.set(s.lease_id, "not_a_sibling");
    }
    if (Array.isArray(identity.catalogAdmit?.authorities)) {
      identity.catalogAdmit = {
        ...identity.catalogAdmit,
        authorities: identity.catalogAdmit.authorities.map((a) => {
          if (!a?.mint) return a;
          if (a.turn_row) {
            return r.held ? { ...a, mint: false, lease_id: null, turn_row: false, reason: "authority_held" } : { ...a, lease_id: r.lease.lease_id };
          }
          const replacement = to.get(a.lease_id);
          if (replacement) return { ...a, lease_id: replacement };
          const sibling = a.parent !== from;
          if (sibling && !ended.has(a.lease_id) && leaseLive(a.lease_id)) return a;
          return { ...a, mint: false, lease_id: null, reason: `authority_${ended.get(a.lease_id) ?? (sibling ? "revoked" : "not_carried")}` };
        }),
      };
      void syncLeaseChannels();
    }
    if (r.held) requestTurnApproval(turn, r.lease.lease_id);
    return true;
  }

  // The turn's lease still fits, and the siblings of it the writer revoked
  // for authority are admitted again beside it, from the turn's own
  // classification and what is in force now, under the turn's caps.
  function readmitChildren(turn, turnLeaseId) {
    const authorities = identity.catalogAdmit?.authorities;
    const lease = sink.leases?.()?.get?.(turnLeaseId);
    if (!Array.isArray(authorities) || !lease) return false;
    // label → the revoked lease the new one replaces (continuing its lease_epoch).
    const gone = new Map(
      authorities
        .filter((a) => a?.mint && a.lease_id && !a.turn_row)
        .filter((a) => authorityStatus(sink, { lease_id: a.lease_id, tools: authorityTools(), env }).revoked_lease_id === a.lease_id)
        .map((a) => [a.label, a.lease_id]),
    );
    const cls = turnState.get(identity.session, turn);
    if (!gone.size || !cls?.decisions) return false;
    const cap = planCap(lease);
    const again = commitTurnCatalogAdmit({
      sink,
      identity,
      decisions: siblingDecisions(cls.decisions.filter((d) => gone.has(d.label)), { cap }).map((d) => ({ ...d, succeeds: gone.get(d.label) })),
      turn: { lease_id: turnLeaseId, parent_lease_id: lease.parent_lease_id, label: null },
      maxEnvelope: cap,
      jev_source: cls.source || "unknown",
      task_digest: cls.task_digest,
      task_source: cls.task_source || "chat",
      catalog: gatewayCatalog,
      env,
    });
    const byLabel = new Map((again.authorities || []).map((a) => [a.label, a]));
    identity.catalogAdmit = {
      ...identity.catalogAdmit,
      authorities: authorities.map((a) => {
        if (!gone.has(a?.label)) return a;
        const again = byLabel.get(a.label);
        if (!again) return { ...a, mint: false, lease_id: null };
        return again.mint && again.lease_id && a.keep_key ? { ...again, keep_key: a.keep_key } : again;
      }),
    };
    checkReadOnlyAside();
    void syncLeaseChannels();
    log(`turn ${turn}: authority changed under ${[...gone.keys()].join(",")}; re-admitted ${[...byLabel.values()].filter((a) => a.mint).length}`);
    return [...byLabel.values()].some((a) => a.mint && a.lease_id);
  }

  // onLease: run only if, once the checks before it are done, that is the
  // turn's lease; else nothing runs and it returns null.
  async function runGovernedOnce(spec, execImpl, harness, authority, channelLeaseId, again = false, onLease = null) {
    if (executionMode(env) !== requestedAxisMode || (requestedAxisMode !== "per_call" && execImpl)) {
      throw new Error("GAS_EXPERIMENTAL_AXIS_MODE: cannot change the session's mode or provider");
    }
    const { command } = spec;
    harness = { ...(harness ?? {}), ...sessionIds };
    identity.harness = harness;
    await ensureSession();
    // A reported call keeps one id from its check to its report, so DefenseClaw
    // can pair them: the harness's, else one minted here.
    const callId = dcSession?.pairing ? harness?.toolUseId || `axis-${randomUUID()}` : (harness?.toolUseId ?? null);
    const seq = identity.nextSeq();
    // Stamp the current turn's OTEL trace on the tool call, under the
    // llm.request that asked for it (the proxy's traceState is in-process here).
    const trace = infProxy.traceState.forCall(harness?.toolUseId ?? null);
    await awaitChecks();
    // A start that did not bind is retried on the session, not only the call:
    // a call binds only itself, and the next call would see its root as a
    // resume candidate.
    if (!identity.lineageBound) startLineage();
    mintTurnIfNeeded(currentTurn);
    const turnLease = identity.turnLeaseId;
    if (onLease && turnLease !== onLease) {
      log(`command seq=${seq}: lease ${onLease} is no longer the turn's; not run again`);
      return null;
    }
    const claim = claimedRawFor(authority, channelLeaseId);
    if (claim.missing) {
      return {
        ran: false,
        mcpText: "[blocked] lease channel is not minted\n",
        event: { decision: "block", block_reason: "unknown_lease", lease_id: channelLeaseId },
      };
    }
    const call = identity.forCall();
    const turnRow = channelLeaseId ? null : (turnState.get(identity.session, currentTurn)?.category ?? null);
    const turnEnvelope = call.lineage.envelope ?? null;
    const turnLineage = { envelope: turnEnvelope, axis: [...(call.lineage.axis ?? [])] };
    const catalogRow = (named) => (named == null || named === "" ? null : (claimedRow(gatewayCatalog, named).row ?? null));
    const out = await withCatalogBind(
      {
        identity: call,
        sink,
        catalog: gatewayCatalog,
        catalogAdmit: call.catalogAdmit,
        claimedRaw: claim.claimedRaw,
        seq,
        fallbackLease: call.turnLeaseId
          ? {
              lease_id: call.lineage.lease_id,
              parent_lease_id: call.lineage.parent_lease_id,
              campaign_id: call.lineage.campaign_id,
              lease_epoch: call.lineage.lease_epoch,
              envelope: call.lineage.envelope,
              policy_digest: call.lineage.policy_digest,
              egress: call.lineage.egress,
              axis: call.lineage.axis,
              // A lease channel is bound to its minted child. Passing the turn's
              // label would send that channel onto the turn lease whenever the
              // turn was classified as the same row.
              label: channelLeaseId ? null : (turnState.get(identity.session, currentTurn)?.category ?? null),
            }
          : null,
      },
      async ({ resolved, bound }) => {
        if (spec.route && call.route?.by === "named") call.route = spec.route;
        let unseeded = unseededReason(await seedCall(call, turnLease));
        let dependencyNotActive = null;
        if (staging && !spec.stagingApply && !unseeded) {
          const up = await staging.beforeCall(call.lineage.lease_id);
          if (up?.refused) unseeded = `${up.refused}: ${up.why}`;
          if (up?.refused === "dependency_not_active") dependencyNotActive = up.dependency ?? null;
        }
        const leaseTmp = tmpPath(stateRoot, call.lineage.lease_id);
        // Fail-closed: H0-verify the lease's policy. A lease without an envelope and
        // any failure get ReadOnly; a null policy refuses the call.
        const sel = selectPolicyForLease(call.lineage, env);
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
          env,
          leaseTmp ? { TMPDIR: leaseTmp, TMP: leaseTmp, TEMP: leaseTmp } : {},
        );
        // The limits follow the policy actually selected: a ReadOnly fallback gets ReadOnly's,
        // lowered by any the rows of the lease and those above it set.
        const catalogNow = sink.authorityCatalog?.current?.().catalog ?? gatewayCatalog;
        const limits = leaseLimitsFor(env, sel.envelope, { rows: leaseRows(sink.leases?.(), catalogNow, call.lineage.lease_id) });
        call.lineage.limits = limits.values;
        const runExec =
          execImpl ||
          ((cmd, ctx = {}) =>
            routeExec(sandboxing, {
              command: cmd,
              cwd: ctx.cwd,
              receipt: ctx.receipt,
              lease: call.lineage,
              policyPath: leasePolicy,
              signal: ctx.signal,
              timeoutMs: ctx.timeoutMs ?? null,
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
                    runInSandbox({ axisBin: cfg.axisBin, requestedMode: requestedAxisMode, policy: leasePolicy, command: cmd, cwd: ctx.cwd, env: sandboxEnv, cgroupProcs, signal: ctx.signal }),
                }),
            }));
        const callCwd = admissionCwd(stateRoot, call);
        // Another row's lease: its output comes back only when it carries
        // nothing the turn's own lease could not read (shared/output_flow.js).
        if (bound && resolved.reason === "catalog_allow") {
          call.output = outputFlow({ turnLineage, rowLineage: call.lineage }, env);
        }
        const judged = await admission.judge({
          command: spec.admission?.command ?? command,
          tool: spec.admission?.tool,
          input: spec.admission?.input,
          also: spec.also ?? [],
          argvRedacted: spec.argvRedacted,
          identity: call,
          trace,
          cwd: callCwd,
          toolUseId: callId,
        });
        if (dcSession) taintForChain(judged.admissionEngine, spec.shell ?? command, spec.tool);
        const runArgs = {
          command,
          ...(spec.argvRedacted ? { argvRedacted: spec.argvRedacted, toolName: spec.tool, shell: spec.shell } : {}),
          ...(spec.native
            ? {
                toolName: spec.native.tool,
                native: { ...spec.native, argvSha256: sandboxArgvDigest(command) },
                timeoutMs: spec.timeoutMs ?? null,
              }
            : {}),
          identity: call,
          seq,
          trace,
          sink,
          fallback,
          env,
          startRefused: refusedStart,
          workStart,
          stateRoot,
          ...judged,
          workspaceNotSeeded: unseeded,
          dependencyNotActive,
          harness,
          exec: runExec,
          approver: env.GATEWAY_APPROVER || leaseApprover.get(call.lineage?.lease_id) || null,
          syncLease: sandboxing.executor
            ? (leaseId) => sandboxing.executor.syncLease(leaseId)
            : null,
          resultBodies: call.output?.to_model !== "hidden",
          resultNote:
            call.output?.to_model === "hidden"
              ? withheldNote({ row: catalogRow(claim.claimedRaw)?.label ?? null, turnRow, turnEnvelope })
              : null,
          authorityTools: authorityTools(),
          rulesDigest: gatewayRulesDigest,
          installTool: sessionRegistryTool && !channelLeaseId && !spec.argvRedacted ? "install_packages" : null,
        };
        markWrote(sel.envelope, call.lineage.lease_id);
        let out = await handleRun(runArgs);
        if (approver && out.event.block_reason === "policy" && out.event.admission?.decision === "require_approval") {
          out = await approveHeldCommand(out, runArgs);
        }
        infProxy.traceState.noteRan(callId, out.event);
        if (out.ran === true && parseWorkspaceExport(command)) exported.add(out.event.lease_id);
        if (RELEASE_ON.has(out.event.block_reason)) {
          if (sandboxing.executor) await sandboxing.executor.release(out.event.lease_id, { reason: out.event.block_reason });
          if (LEASE_ENDED_ON.has(out.event.block_reason)) hostCalls.end(out.event.lease_id);
          await leaseCgroups?.release(out.event.lease_id);
        }
        if (staging && !spec.stagingApply && out.ran === true) {
          const note = await staging.afterCall(out.event?.lease_id ?? call.lineage.lease_id);
          if (note && typeof out.mcpText === "string") out = { ...out, mcpText: out.mcpText + note };
        }
        if (dcSession?.pairing) {
          out = await reportRun(out, {
            callId,
            command,
            tool: spec.tool,
            admission: spec.admission,
            cwd: callCwd,
            prerun: judged.admissionEngine,
            trace,
            lineage: call.lineage,
            envelope: sel.envelope,
          });
        }
        return out;
      },
    );
    // The turn's approval replaced its held lease while this call was on it:
    // nothing ran, and the call runs once more on the lease the approval minted.
    const replacedBy = superseded.get(out?.event?.lease_id);
    if (!again && out?.ran === false && out.event.block_reason === "lease_revoked" && replacedBy && replacedBy === identity.turnLeaseId) {
      return runGovernedOnce(spec, execImpl, harness, authority, channelLeaseId, true);
    }
    return out;
  }

  // A fresh McpServer answers each /mcp request, so the one running a tool
  // call never saw the harness's initialize; its clientInfo is kept here. One
  // gateway session serves one harness.
  function rememberClient(body) {
    const init = (Array.isArray(body) ? body : [body]).find((m) => m?.method === "initialize");
    const info = init?.params?.clientInfo;
    if (info && typeof info === "object") harnessClient = { name: info.name, version: info.version };
  }
  const clientOf = (mcp) => mcp.server.getClientVersion?.() ?? harnessClient;
  // The governed `delegate` tool (GAS_DELEGATE=on; gateway/subagent.js). The
  // task is screened and classified like a user turn, and the broker mints the
  // subagent's lease under this turn's: no wider than it (within the taint cap
  // when this session is tainted), and within the subagent limits on depth and
  // on how many run at once (shared/subagent_limits.js). The subagent runs in
  // a harness of its own against a gateway of its own on that lease, starting
  // from this turn's files. It stops when it answers, when its deadline passes
  // (never later than this gateway's own), when the call is cancelled, when
  // this session ends, or when its lease is revoked. Then its lease and all its
  // work are revoked. Its answer is the tool result, and the files it changed
  // are delivered to this turn's inbox/. Its gateway offers delegate in turn
  // while the depth allows. A subagent that read content that taints it
  // taints this session too.
  function recordSubagent(kind, subagent, links = null) {
    try {
      const all = [...(infProxy.traceState.askedLinks(subagent?.tool_use_id) ?? []), ...(links ?? [])];
      const event = buildSubagentEvent(identity, kind, subagent, all.length ? all : null);
      emitDurable({ sqliteSink: sink, fallbackSink: fallback, event });
      return event;
    } catch (e) {
      log(`subagent ${kind} record: ${e.message || e}`);
      return null;
    }
  }

  // The subagent's leases get cgroups beside this session's; closing its
  // gateway releases only its own.
  function subagentCgroups() {
    if (!leaseCgroups) return null;
    const own = new Set();
    return {
      get root() {
        return leaseCgroups.root;
      },
      procsFor(leaseId, limits) {
        own.add(leaseId);
        return leaseCgroups.procsFor(leaseId, limits);
      },
      release(leaseId) {
        own.delete(leaseId);
        return leaseCgroups.release(leaseId);
      },
      idle: (leaseId) => leaseCgroups.idle(leaseId),
      quiet: (leaseId) => leaseCgroups.quiet(leaseId),
      async close() {
        await Promise.all([...own].map((id) => leaseCgroups.release(id)));
        own.clear();
      },
    };
  }

  // Running delegations: close() stops them and waits for them to wrap up.
  const delegations = new Map();
  let closing = false;

  async function delegateTask(task, { toolUseId = null, signal = null } = {}) {
    const text = String(task ?? "").trim();
    const taskDigest = ingressDigest(text);
    await ensureSession();
    await awaitChecks();
    if (!identity.lineageBound) {
      startLineage();
    }
    mintTurnIfNeeded(currentTurn);
    const parentLease = identity.turnLeaseId;
    const refuse = (reason, extra = {}) => {
      recordSubagent("refused", { reason, task_digest: taskDigest, tool_use_id: toolUseId, ...extra });
      log(`delegate refused: ${reason}`);
      return { ok: false, outcome: "refused", reason, text: `delegate refused: ${refusalText(reason, extra)}` };
    };
    if (closing) return refuse("session_ending");
    if (!text) return refuse("empty_task");
    if (!parentLease) return refuse("no_turn");
    if (!delegation.offered) return refuse("subagent_depth", { depth: delegation.depth + 1, limits: delegation.limits });
    const timeoutMs = subagentTimeout(delegation);
    if (!timeoutMs) return refuse("no_time_left", { deadline_ms: delegation.deadline });
    // The subagent starts from this turn's files as they are now.
    const seeded = await seeder.ensure(identity.forCall());
    if (unseededReason(seeded)) return refuse("parent_not_synced", { sync_error: seeded.sync_error ?? seeded.refused });
    // With staging, what a sibling committed or adopt took on reaches this
    // turn's lease before the subagent is seeded from it.
    if (staging) {
      const up = await staging.beforeCall(parentLease);
      if (up?.refused) return refuse("parent_not_synced", { sync_error: up.refused });
    }
    if (sandboxing.executor) {
      const synced = await sandboxing.executor.syncLease(parentLease);
      if (!synced.ok && synced.reason !== "not_imported") return refuse("parent_not_synced", { sync_error: synced.reason });
    }
    const proposed = await classifyTurn(text, env, { identity });
    if (proposed.category === "consult_veto") return refuse("consult_veto", { consult: proposed.consult ?? null });
    const tainted = isTainted();
    const cls = tainted && exceedsTaintCap(proposed) ? { ...proposed, approval: "require_approval", egress: [] } : proposed;
    const minted = commitTurnChild(sink, {
      identity,
      parent_lease_id: parentLease,
      envelope: normalizeEnvelope(cls.envelope),
      approval: cls.approval,
      approver: tainted ? null : env.GATEWAY_APPROVER || null,
      egress: cls.egress ?? [],
      catalog: gatewayCatalog,
      category: cls.category ?? null,
      subagent: true,
      ttl_sec: Math.ceil(timeoutMs / 1000) + SUBAGENT_LEASE_GRACE_SEC,
      tools: authorityTools(),
      env,
    });
    if (!minted?.minted) {
      return refuse(minted?.reason || "mint_failed", minted?.limits ? { depth: minted.depth, limits: minted.limits } : {});
    }
    if (closing) {
      retire(minted.lease.lease_id);
      return refuse("session_ending");
    }
    const stop = new AbortController();
    const running = runSubagent({ text, taskDigest, toolUseId, parentLease, proposed, minted, tainted, timeoutMs, stop, signal });
    delegations.set(stop, running);
    try {
      return await running;
    } finally {
      delegations.delete(stop);
    }
  }

  function refusalText(reason, extra) {
    const limits = extra.limits;
    if (reason === "subagent_depth") return `subagent_depth: sub-agents may be ${limits?.depth ?? "?"} level(s) deep, and this one would be level ${extra.depth}. Do the task here.`;
    if (reason === "subagent_fanout") return `subagent_fanout: this turn already has ${limits?.children ?? "?"} sub-agent(s) running. Wait for one to answer.`;
    if (reason === "subagent_limit") return `subagent_limit: this work already has ${limits?.live ?? "?"} sub-agent(s) running. Wait for one to answer.`;
    if (reason === "no_time_left") return "no_time_left: too little of this sub-agent's own time is left to start another. Do the task here.";
    return reason;
  }

  async function runSubagent({ text, taskDigest, toolUseId, parentLease, proposed, minted, tainted, timeoutMs, stop, signal }) {
    const lease = minted.lease.lease_id;
    const id = randomUUID().slice(0, 8);
    const session = `${identity.session}.sub-${id}`;
    const token = randomUUID();
    const depth = minted.depth ?? delegation.depth + 1;
    const deadline = Date.now() + timeoutMs;
    const rootSession = delegation.rootSession || identity.session;
    const parentDir = workspacePath(stateRoot, parentLease);
    // Its first turn is seeded from this turn's files, not from the work's head.
    let before = null;
    try {
      writeHead(stateRoot, lease, parentLease);
      before = treeManifest(parentDir);
    } catch (e) {
      log(`delegate: ${session} may not start from this turn's files: ${e.message || e}`);
    }
    const started = recordSubagent("start", {
      session,
      lease_id: lease,
      parent_lease_id: parentLease,
      depth,
      root_session: rootSession,
      proposed: { envelope: proposed.envelope, category: proposed.category ?? null, approval: proposed.approval ?? null },
      envelope: minted.envelope,
      held: minted.held === true,
      capped: minted.capped === true,
      egress: minted.lease.egress ?? [],
      axis: minted.lease.axis ?? [],
      task_digest: taskDigest,
      task_chars: text.length,
      tool_use_id: toolUseId,
      inherited_taint: tainted ? identity.taint.taint_id : null,
      harness: basename(delegation.harness),
      timeout_ms: timeoutMs,
      deadline_ms: deadline,
    });
    log(
      `delegate: ${session} (level ${depth}) on ${lease} as ${minted.envelope}` +
        `${minted.capped ? " (narrowed to this turn)" : ""}${minted.held ? " (held: no approver)" : ""}`,
    );
    const onCancel = () => stop.abort("cancelled");
    if (signal?.aborted) onCancel();
    else signal?.addEventListener?.("abort", onCancel, { once: true });
    const poll = setInterval(() => {
      const state = sink.leases?.()?.get?.(lease)?.state;
      if (state && state !== LEASE_STATE.ACTIVE) stop.abort("lease_revoked");
    }, 1000);
    let sub = null;
    let ran;
    try {
      sub = createUnifiedGateway({
        env: subagentGatewayEnv(env, {
          session,
          parentSession: identity.session,
          lease,
          parentLease,
          envelope: minted.envelope,
          token,
          depth,
          deadline,
          rootSession,
          traceparent: started ? traceparent(started) : null,
        }),
        exec,
        createSandbox,
        approvals: null,
        leaseCgroups: subagentCgroups(),
        settleParent: (id) => ownSettler.settle(id, { keep: true }),
        inheritedTaint: tainted ? { ...taintSummary(identity.taint), session: identity.session } : null,
        kernelUser: identity.userSource === "kernel" ? { uid: identity.uid, user: identity.user, session: identity.session } : null,
      });
      await new Promise((ok, fail) => {
        sub.httpServer.once("error", fail);
        sub.httpServer.listen(0, "127.0.0.1", ok);
      });
      const base = `http://127.0.0.1:${sub.httpServer.address().port}`;
      ran = await runHarness({
        command: delegation.harness,
        env: harnessEnv(env, {
          baseUrl: base,
          mcpUrl: `${base}/mcp`,
          token,
          task: text,
          session,
          lease,
          depth,
          canDelegate: delegation.enabled && depth < delegation.limits.depth,
          model: env.GAS_DELEGATE_MODEL || null,
          fileTools: Boolean(sub.cfg.fileTools),
          installPackages: Boolean(sub.installPackages),
        }),
        timeoutMs,
        maxChars: delegation.answerChars,
        signal: stop.signal,
      });
    } catch (e) {
      ran = { error: e.message || String(e) };
    } finally {
      clearInterval(poll);
      signal?.removeEventListener?.("abort", onCancel);
    }
    const childTaint =
      sub?.identity?.taint && !sub.identity.taint.cleared
        ? [...sub.identity.taint.reasons].filter((r) => r !== "inherited" && r !== "work_taint_unreadable")
        : [];
    const toolCalls = sub?.identity?.seq ?? 0;
    if (sub) {
      if (sub.httpServer.listening) await new Promise((done) => sub.httpServer.close(() => done()));
      await sub.close().catch((e) => log(`delegate: closing ${session}: ${e.message || e}`));
    }
    const answer = String(ran?.stdout ?? "").trim();
    // The poll above samples once a second and only the sub-agent's own row:
    // a revoke or expiry of it or of any lease above it after its last poll
    // must still stop its changes reaching this turn, up to the delivery.
    const stillLive = () => liveLease(sink, lease, { now: Date.now() / 1000 }).ok;
    let outcome =
      ran?.code === 0 && !ran.timedOut && !ran.aborted
        ? stillLive()
          ? "answered"
          : "revoked"
        : ran?.aborted === "lease_revoked"
          ? "revoked"
          : ran?.aborted === "cancelled"
            ? "cancelled"
            : ran?.aborted
              ? "stopped"
              : ran?.timedOut
                ? "timed_out"
                : ran?.code == null && ran?.error
                  ? "harness_failed"
                  : "failed";
    // What it changed, against this turn's files when it started.
    let changes = null;
    let delivered = null;
    let changedHere = [];
    let stoppedLease = null;
    if (outcome === "answered" && before) {
      try {
        const last = readHead(stateRoot, lease);
        const lastDir = last && last !== parentLease ? workspacePath(stateRoot, last) : null;
        if (lastDir) changes = changesBetween(before, treeManifest(lastDir));
        if (hasChanges(changes)) {
          if (sandboxing.executor) await sandboxing.executor.syncLease(parentLease);
          if (!stillLive()) {
            outcome = "revoked";
            changes = null;
          }
        }
        if (hasChanges(changes)) {
          // Before the turn's lease holds anything the sub-agent made: a stop
          // of it after this refuses the turn's lease too, and so does a stop
          // of the lease under it that the files come from (`last`), or of
          // any that one received work from. One already stopped delivers
          // nothing.
          const sources = [...new Set([lease, last])].map((lease_id) => ({ lease_id, commits: [] }));
          const d = recordLeaseDependencies(sink, { lease_id: parentLease, sources });
          if (!d.ok) {
            stoppedLease = d.dependency ?? null;
            log(`delegate: ${session}'s changes were not delivered: ${d.reason}${d.dependency ? ` (${d.dependency})` : ""}`);
            outcome = d.reason === LEASE_CODE.store_unavailable ? "failed" : "revoked";
            changes = null;
          }
        }
        if (hasChanges(changes)) {
          changedHere = changedSince(parentDir, before, changes);
          delivered = deliverChanges({
            stateRoot,
            toLease: parentLease,
            fromDir: lastDir,
            name: `subagent-${id}`,
            changes,
            meta: { session, lease_id: lease, from_lease_id: last, changed_here_too: changedHere },
            maxBytes: delegation.changesBytes,
          });
        }
      } catch (e) {
        log(`delegate: ${session}'s changes were not delivered: ${e.message || e}`);
      }
    }
    const revoked = retire(lease, outcome === "answered" ? { end: LEASE_END.subagent } : {});
    if (childTaint.length) {
      taintSession(identity.session, currentTurn, {
        taint: ["subagent_tainted"],
        tool: ownToolName("delegate"),
        source_class: "subagent",
        digest: ingressDigest(answer),
        withheld: false,
      });
    }
    recordSubagent("end", {
      session,
      lease_id: lease,
      depth,
      outcome,
      exit_code: ran?.code ?? null,
      signal: ran?.signal ?? null,
      duration_ms: ran?.durationMs ?? null,
      tool_calls: toolCalls,
      answer_digest: ingressDigest(answer),
      answer_chars: answer.length,
      truncated: ran?.truncated === true,
      tainted: childTaint,
      revoked: revoked.length,
      changes: hasChanges(changes)
        ? {
            added: changes.added.length,
            modified: changes.modified.length,
            deleted: changes.deleted.length,
            delivered: delivered?.dir ?? null,
            files_included: delivered?.included ?? false,
            bytes: delivered?.bytes ?? null,
            changed_here_too: changedHere.length,
          }
        : null,
      error: ran?.error ?? null,
    }, [...(linksTo("ends", started) ?? []), ...(linksTo("returned_by", sub?.sessionEnded?.()) ?? [])]);
    if (outcome !== "answered" && ran?.stderr) log(`delegate: ${session} ${outcome}; harness stderr: ${ran.stderr.slice(-2000)}`);
    const how =
      `level ${depth}, lease ${lease}, ${minted.envelope}${minted.capped ? ", narrowed to this turn's" : ""}` +
      `${minted.held ? ", held without an approver" : ""}; ${toolCalls} tool call(s)`;
    const reply = {
      answered: () =>
        `Sub-agent ${session} answered (${how}). ${describeChanges(changes, delivered, changedHere)}\n\n${answer}` +
        (ran.truncated ? `\n\n[answer cut at ${delegation.answerChars} characters]` : ""),
      timed_out: () =>
        `Sub-agent ${session} did not answer within ${Math.round(timeoutMs / 1000)} s (${how}); it was stopped and its work revoked.`,
      revoked: () =>
        stoppedLease && stoppedLease !== lease
          ? `Sub-agent ${session} answered, but nothing it did is delivered: lease ${stoppedLease}, whose work its changes hold, was stopped (${how}).`
          : `Sub-agent ${session} was stopped: its lease was revoked (${how}).`,
      cancelled: () => `Sub-agent ${session} was stopped: the delegate call was cancelled (${how}); its work was revoked.`,
      stopped: () => `Sub-agent ${session} was stopped: this session is ending (${how}).`,
      harness_failed: () => `Sub-agent could not be started: ${ran?.error}`,
      failed: () => `Sub-agent ${session} exited with code ${ran?.code ?? "none"} without an answer (${how}).`,
    };
    return {
      ok: outcome === "answered",
      outcome,
      session,
      lease,
      depth,
      envelope: minted.envelope,
      answer,
      changes: hasChanges(changes) ? { ...changes, delivered: delivered?.dir ?? null, changed_here_too: changedHere } : null,
      text: reply[outcome](),
    };
  }

  // The harness calls permission itself (--permission-prompt-tool); the model
  // is never offered it.
  const HARNESS_ONLY_TOOLS = new Set(["permission"]);

  // The names makeMcpServer lists, read from a server it builds so the two
  // cannot drift, and under strip, strip-all and refuse the only tools under
  // the gateway's server name the model is offered.
  function servedToolNames() {
    return makeMcpServer().gasToolNames.filter((name) => !HARNESS_ONLY_TOOLS.has(name));
  }

  // Stateless streamable-HTTP: a fresh McpServer per request, sharing runTool.
  function makeMcpServer(channelLeaseId = null) {
    const mcp = new McpServer({ name: "axis-unified", version: "0.1.0" }, staging && !channelLeaseId ? { instructions: STAGING_INSTRUCTIONS } : undefined);
    const gasToolNames = [];
    // Installs route across catalog leases and write to the turn workspace.
    // A lease-bound server must not offer that session-level operation.
    const registryTool = channelLeaseId ? null : sessionRegistryTool;
    const register = mcp.tool.bind(mcp);
    mcp.tool = (name, ...rest) => {
      gasToolNames.push(name);
      return register(name, ...rest);
    };
    mcp.gasToolNames = gasToolNames;
    mcp.tool(
      "run",
      "Run a shell command inside an AXIS sandbox under the current turn's envelope policy. " +
        "Each call runs in this work's workspace, its current directory, which is not the harness's own " +
        "working directory and moves with each turn: give paths relative to the current directory. " +
        "`export <path> ...` is GAS's own command, not the shell's: it hands those files to a later " +
        "`git push` of this work, which changes only those paths on the branch, and runs in a turn " +
        "that can write, not in the turn that pushes. " +
        "A push is a command on its own, `git push`, `git push <remote>` or `git push <remote> <ref>`, " +
        "with no options and nothing before or after it: GAS carries it out to this work's publish " +
        "destination, and a remote or ref it names must be that destination's. " +
        `authority is optional: leave it out to act with this turn's own authority; it is a catalog role_id (${roleHelp || "see catalog"}).`,
      {
        command: z.string(),
        authority: z
          .union([z.number(), z.string()])
          .optional()
          .describe(
            `Leave it out to act with this turn's own authority. Give a catalog row's role_id ordinal or its exact label (${roleHelp || "authored catalog"}) ` +
              "only to act as that row: a row this turn holds runs under that row's lease, on its own copy of the files; " +
              "a row it does not hold runs under this turn's own lease instead. Not a lease id.",
          ),
      },
      async ({ command, authority }, extra) => {
        const routed = await stagedCallRoute("run", authority, channelLeaseId);
        if (routed?.text) return { content: [{ type: "text", text: routed.text }] };
        // Claude Code stamps each call with the id its PreToolUse hook also sees.
        const out = await runGoverned(
          { command, route: routed?.route ?? null },
          exec,
          {
            client: clientOf(mcp),
            toolUseId: extra?._meta?.["claudecode/toolUseId"] ?? null,
          },
          routed ? routed.authority : authority,
          channelLeaseId,
          holdProgress(extra),
        );
        return { content: [{ type: "text", text: out.mcpText }] };
      },
    );
    if (staging && !channelLeaseId) {
      mcp.tool(
        "release",
        "Give the developer this turn's file changes: what publish rows committed to this turn's staging becomes the work's head, " +
          "which the developer pulls. Call it before your final answer when you changed files they should get, and report its outcome: " +
          "released, nothing_to_release, stale_base (the head moved on; its changes came into the staging: check again, then release again), " +
          "conflict (the same files changed on the head; nothing was released) or awaiting_approval (the session read outside content, " +
          "so an approver decides; nothing is released yet, and a later tool result says how it was decided).",
        {},
        async () => {
          await ensureSession();
          await awaitChecks();
          mintTurnIfNeeded(currentTurn);
          return { content: [{ type: "text", text: staging.tell(await staging.release(identity.turnLeaseId ?? null)) }] };
        },
      );
      mcp.tool(
        "adopt",
        "Take on the staging an earlier session left unreleased (parked) as this turn's, so you can finish and release it: " +
          "the latest, or the one `id` names. Refused while this turn's own staging holds changes.",
        { id: z.string().optional().describe("A parked staging's id; omit it for the latest.") },
        async ({ id }) => {
          await ensureSession();
          await awaitChecks();
          mintTurnIfNeeded(currentTurn);
          return { content: [{ type: "text", text: staging.adopt(id ?? null, identity.turnLeaseId ?? null) }] };
        },
      );
      mcp.tool(
        "restore",
        "Put a backup GAS kept into this turn's staging, under a publish row: the changes a local row's call made (undone after it) " +
          "or a refused commit's versions. Refused when the staging changed one of its files since the backup. " +
          "Your leases get the files at their next call; call release to give them to the developer.",
        {
          backup: z.string().describe("The backup's id, as a call's result gave it."),
          authority: z.string().optional().describe("The publish row to restore under; omit it when this turn holds one."),
        },
        async ({ backup, authority }) => {
          await ensureSession();
          mintTurnIfNeeded(currentTurn);
          const r = restoreLease(authority);
          if (r.refused) {
            const rows = r.labels?.length ? ` (${r.labels.join(", ")})` : "";
            const why = {
              unknown_row: `${authority} is not a row of the catalog`,
              not_a_publish_row: `${authority} is a local row; its changes never reach the project`,
              row_not_held: `this turn holds no lease of ${authority}`,
              no_publish_row: "this turn holds no publish row",
              name_a_row: `this turn holds more than one publish row${rows}; give authority`,
            }[r.refused];
            return { content: [{ type: "text", text: `restore_refused: ${r.refused}: ${why}.` }] };
          }
          return { content: [{ type: "text", text: staging.restore(backup, { lease_id: r.pick.lease_id, label: r.pick.label }) }] };
        },
      );
    }
    // An install routes across catalog leases and writes to the turn's
    // own workspace. A bound sibling channel cannot request that operation.
    if (registryTool && !channelLeaseId) {
      mcp.tool(
        "install_packages",
        INSTALL_PACKAGES_DESCRIPTION,
        {
          ecosystem: z.enum(["pypi", "npm"]).optional().describe("pypi (the default) or npm. A package-lock.json is npm's without it."),
          packages: z.array(z.string()).optional().describe('Packages by name, with versions if needed: "requests", "requests>=2.31,<3"; for npm "is-odd", "is-odd@^3".'),
          lockfile: z.string().optional().describe("A hash-pinned requirements file in the repository, such as requirements.txt, or a package-lock.json."),
          environment: z.string().optional().describe("Python only: the virtual environment to install into, .venv (the default) or .venv-<name>."),
          authority: routeArg(),
        },
        async (args, extra) => {
          await ensureSession();
          mintTurnIfNeeded(currentTurn);
          const text = await registryTool.installPackages(args, {
            client: clientOf(mcp),
            toolUseId: extra?._meta?.["claudecode/toolUseId"] ?? null,
          });
          return { content: [{ type: "text", text }] };
        },
      );
    }
    if (serviceTool) {
      mcp.tool(
        "open_service",
        OPEN_SERVICE_DESCRIPTION,
        {
          service_id: z.string().describe("A name for it: a-z, 0-9 and -, at most 64."),
          command: z.string().describe("What starts the server, run with bash -c from the workspace; it listens on $GAS_SERVICE_SOCKET."),
          env: z.record(z.string()).optional().describe("Environment variables for it (names A-Z, 0-9, _; not GAS_)."),
          ready_s: z.number().int().optional().describe("How long to wait for it to listen, 1 to 120 seconds (30 by default)."),
        },
        async (args) => ({ content: [{ type: "text", text: await serviceTool.openService(args) }] }),
      );
      mcp.tool(
        "close_service",
        CLOSE_SERVICE_DESCRIPTION,
        { service_id: z.string() },
        async (args) => ({ content: [{ type: "text", text: await serviceTool.closeService(args) }] }),
      );
    }
    if (cfg.fileTools) {
      for (const def of fileToolDefinitions(roleHelp)) {
        mcp.tool(def.name, def.description, def.shape, { readOnlyHint: def.readOnly }, async ({ authority, ...args }, extra) => {
          const routed = await stagedCallRoute(def.readOnly ? "read" : "write", authority, channelLeaseId);
          if (routed?.text) return { content: [{ type: "text", text: routed.text }] };
          const out = await runFileTool(
            def.name,
            args,
            exec,
            {
              client: clientOf(mcp),
              toolUseId: extra?._meta?.["claudecode/toolUseId"] ?? null,
            },
            routed ? routed.authority : authority,
            channelLeaseId,
            routed?.route ?? null,
            holdProgress(extra),
          );
          return { content: [{ type: "text", text: out.mcpText }] };
        });
      }
    }
    // Listed to Claude Code, never offered to the model (the inference plane
    // takes it out of every request): the gateway rewrites a refused native
    // file call into a call to it, and its error tells the model why.
    if (nativeFiles) {
      mcp.tool(
        "native_denied",
        "Reports one of Claude Code's own file calls that GAS refused, and why.",
        { tool: z.string(), reason: z.string() },
        async ({ tool, reason }) => ({ content: [{ type: "text", text: `${tool} was not run. ${reason}` }], isError: true }),
      );
      // The same for a native Bash call GAS ran at the hold: it hands back
      // that run's result, once, to the call with its id and exactly its
      // command, and runs nothing.
      mcp.tool(
        "native_bash",
        "Returns the result of one of Claude Code's own Bash calls that GAS ran for it.",
        { command: z.string(), description: z.string().optional() },
        async ({ command }, extra) => {
          const r = nativeBashResults.take(extra?._meta?.["claudecode/toolUseId"] ?? null, command);
          return { content: [{ type: "text", text: r.text }], ...(r.ok && !r.isError ? {} : { isError: true }) };
        },
      );
    }
    // session_info, submit_plan and ask_user change nothing in the workspace and
    // say so (readOnlyHint), as read, glob and grep do: Claude Code's plan mode
    // refuses every other tool, and a plan is made with these.
    mcp.tool("session_info", "Report the gateway session identity + tool call count.", {}, { readOnlyHint: true }, async () => {
      await ensureSession();
      const catalog = catalogSessionView(identity.catalogAdmit, (id) => sink.leases?.()?.get?.(id) ?? null, gatewayCatalog);
      if (catalog && leaseChannelFailures.size) {
        catalog.authorities = catalog.authorities.map((a) =>
          leaseChannelFailures.has(a.lease_id) ? { ...a, channel_error: "lease_channel_unavailable" } : a);
      }
      return {
        content: [{ type: "text", text: JSON.stringify({
          ...identity.identityBlock(), profile: gasProfile(env), turn: currentTurn, tool_calls: identity.seq,
          held: identity.held
            ? { ...identity.held, since: new Date(Math.floor(identity.held.since) * 1000).toISOString(), note: describeHold(identity.held) }
            : null,
          classification: identity.classification ? describeClassification(identity.classification) : null,
          catalog,
          ingress: infProxy.ingressPosture,
        }, null, 2) }],
      };
    });
    if (planning) {
      mcp.tool(
        "submit_plan",
        "Submit your plan to the user through GAS before acting on it; the call waits for a person's decision. " +
          "Approved, the turn gets a new lease with the envelope the plan needs (ExecuteLocal: local changes and tests; " +
          "WriteCapable: also what the user's request allows outside, such as a push). Otherwise nothing changes.",
        {
          plan: z.string().describe("The plan, as the user should read it before approving it."),
          needs: z
            .enum([...PLAN_NEEDS])
            .optional()
            .describe("What carrying it out needs: ExecuteLocal or WriteCapable. By default, what the user's request was classified as, ExecuteLocal at least."),
        },
        { readOnlyHint: true },
        async (args) => ({ content: [{ type: "text", text: planMessage(await submitPlan(args)) }] }),
      );
      mcp.tool(
        "ask_user",
        "Ask the user a question through GAS; the call waits for their answer.",
        {
          question: z.string(),
          options: z.array(z.string()).optional().describe("Answers to choose from, if any."),
          header: z.string().optional(),
        },
        { readOnlyHint: true },
        async (args) => ({ content: [{ type: "text", text: questionMessage(await askUser(args)) }] }),
      );
      mcp.tool(
        "permission",
        "For the harness, not the model: answers the harness's own plan approval and questions through GAS, and denies every other prompt.",
        { tool_name: z.string(), input: z.record(z.string(), z.any()).optional(), tool_use_id: z.string().optional() },
        async (args) => ({ content: [{ type: "text", text: JSON.stringify(await permissionPrompt(args)) }] }),
      );
    }
    if (delegation.offered) {
      mcp.tool(
        "delegate",
        "Hand a self-contained task to a governed sub-agent and get its answer back. Say what to do and what to report: " +
          "GAS classifies the task and gives the sub-agent at most this turn's authority. The sub-agent works on a copy " +
          "of this turn's files under its own lease, and may delegate parts in turn, within the limits GAS sets. " +
          "The files it changes come back in this turn's inbox/, for you to take or leave. " +
          "Several delegate calls at once run in parallel.",
        { task: z.string().describe("The task, with everything the sub-agent needs to know, and what to report back.") },
        async ({ task }, extra) => {
          const out = await delegateTask(task, {
            toolUseId: extra?._meta?.["claudecode/toolUseId"] ?? null,
            signal: extra?.signal ?? null,
          });
          return { content: [{ type: "text", text: out.text }], ...(out.ok ? {} : { isError: true }) };
        },
      );
    }
    if (webFetch.offered) {
      mcp.tool(
        WEB_FETCH_TOOL,
        "Fetch a text page you can name by URL: documentation, an API reference, release notes. " +
          "GET only, from sites this work's catalog names, with no credentials and no cookies. " +
          "The URL leaves this machine: never put secrets, credentials, or customer names in it. " +
          `At most ${FETCH_LIMITS.page_bytes} bytes of text. A long page comes back in parts of the same fetch: ` +
          "a cut result names the next start, and web_fetch with that start reads on from there.",
        {
          url: z.string().describe("The https URL of a text page, on a site this work may fetch."),
          start: z
            .number()
            .int()
            .nonnegative()
            .optional()
            .describe(
              "Character offset into the page this session fetched at this url. Omit it to fetch the page again. " +
                "A cut result names the next start. With no page kept for this url (after a gateway restart, say), " +
                "a start fetches it as a call without start does, under the same checks, and reads from start.",
            ),
          authority: routeArg(),
        },
        async ({ url, start, authority }, extra) => {
          await ensureSession();
          await awaitChecks();
          mintTurnIfNeeded(currentTurn);
          return webFetch.call({ url, start, authority }, {
            toolUseId: extra?._meta?.["claudecode/toolUseId"] ?? null,
            trace: infProxy.traceState.ensure(),
          });
        },
      );
    }
    if (pullRequests.offered) {
      mcp.tool(
        OPEN_PULL_REQUEST_TOOL,
        "Open a pull request on the repository this work's catalog names, from a branch you pushed under its " +
          "branch pattern (such as agent/fix-42) into the branch it names. Push the branch first. Each pull request " +
          "waits for the developer or an approver, who sees its title, body and commit whole; GAS opens it only once " +
          "approved, and only while the branch is still at that commit.",
        {
          head: z.string().describe("The branch you pushed, under the row's pattern, such as agent/fix-42."),
          head_sha: z
            .string()
            .optional()
            .describe(
              "Omit it: GAS takes the commit its last push to that branch in this session put there. Given, the commit GAS's push result names (not git rev-parse HEAD: GAS pushes a commit of its own).",
            ),
          title: z.string().describe("One line, at most 256 characters."),
          body: z.string().optional().describe("The description, in Markdown."),
          base: z.string().optional().describe("The branch to merge into. Omit it: only the branch the row names is allowed."),
          authority: routeArg(),
        },
        async ({ head, head_sha, title, body, base, authority }, extra) => {
          await ensureSession();
          await awaitChecks();
          mintTurnIfNeeded(currentTurn);
          return pullRequests.call({ head, head_sha, title, body: body ?? "", base, authority }, { toolUseId: extra?._meta?.["claudecode/toolUseId"] ?? null });
        },
      );
    }
    if (webSearch.offered) {
      mcp.tool(
        WEB_SEARCH_TOOL,
        "Search the web for pages you cannot name yet: an error message, the documentation for an API, what changed " +
          "in a release. Returns titles, links and snippets as text, written by the sites, not by GAS. The query leaves " +
          "this machine for a search provider: never put secrets, credentials, customer or internal project names, or " +
          `code in it. One query of at most ${SEARCH_LIMITS.query_chars} characters, with no URL.`,
        { query: z.string().describe(`What to search for: at most ${SEARCH_LIMITS.query_chars} characters, no URL.`), authority: routeArg() },
        async ({ query, authority }, extra) => {
          await ensureSession();
          await awaitChecks();
          mintTurnIfNeeded(currentTurn);
          return webSearch.call({ query, authority }, {
            toolUseId: extra?._meta?.["claudecode/toolUseId"] ?? null,
            trace: infProxy.traceState.ensure(),
          });
        },
      );
    }
    for (const t of outside.offered()) {
      const description = t.withdrawn ? "[withdrawn by GAS: its definition changed after it was offered; calls are refused]" : t.description;
      mcp.tool(t.offered, description, zodShape(t.inputSchema), async (args, extra) => {
        await ensureSession();
        return outside.call(t.offered, args, {
          channelLeaseId,
          toolUseId: extra?._meta?.["claudecode/toolUseId"] ?? null,
          trace: infProxy.traceState.ensure(),
        });
      });
    }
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
    const token = currentToken();
    if (!token) return false;
    const got = Buffer.from(m[1]);
    const want = Buffer.from(token);
    return got.length === want.length && timingSafeEqual(got, want);
  }

  // A model call without this session's token is recorded and refused before
  // the inference plane reads it, so no turn starts, ends or changes, and no
  // session start or lease is created for it. A row the rate limit holds back
  // keeps the lineage and time of its own refusal.
  const modelAuthRefusals = createRefusalLog({
    write: ({ lineage, ...record }) =>
      emitDurable({ sqliteSink: sink, fallbackSink: fallback, event: buildModelAuthDenied(identity, record, lineage) }),
  });
  function refuseModelCall(req, res, url, presented) {
    const clip = (v) => (typeof v === "string" && v !== "" ? v.slice(0, 256) : null);
    const reason = presented.length ? "mismatch" : "missing";
    modelAuthRefusals.refused({
      lineage: identity.lineageBound ? identity.lineageFields() : {},
      at: Date.now() / 1000,
      reason,
      method: req.method ?? null,
      path: clip(url),
      credential_digest: credentialDigest(presented[0]),
      client: clip(req.headers["user-agent"]),
      turn: currentTurn,
      turn_lease_id: identity.turnLeaseId ?? null,
    });
    log(`model call ${req.method} ${url} refused: ${reason} session token`);
    req.resume();
    res.writeHead(401, { "content-type": "application/json", "www-authenticate": "Bearer" });
    res.end(JSON.stringify({
      type: "error",
      error: { type: "authentication_error", message: "this gateway session's token is required (ANTHROPIC_AUTH_TOKEN)" },
    }));
  }

  function createHttpHandler(channelLeaseId = null) {
    return async (req, res) => {
     try {
      const url = (req.url || "").split("?")[0];
      // With a session door, nothing in the session runs until its user is bound there.
      const notStarted = () => {
        if (!door || door.isBound()) return false;
        res.writeHead(403, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "session_not_started", detail: `start the session at ${door.path}` }));
        return true;
      };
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
        if (notStarted()) return;
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const bodyBuf = Buffer.concat(chunks);
        await startOutside();
        await personReady;
        const mcp = makeMcpServer(channelLeaseId);
        const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
        let body;
        try { body = JSON.parse(bodyBuf.toString("utf8") || "{}"); } catch { body = undefined; }
        rememberClient(body);
        res.on("close", () => { transport.close(); mcp.close?.(); });
        await mcp.connect(transport);
        await transport.handleRequest(req, res, body);
        return;
      }
      if (channelLeaseId) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "lease_channel_is_mcp_only" }));
        return;
      }
      if (cfg.modelAuth === "token" && isReachabilityProbe(req.method, url)) {
        res.writeHead(200);
        res.end();
        return;
      }
      if (notStarted()) return;
      if (cfg.modelAuth === "token") {
        const presented = presentedCredentials(req.headers);
        if (!credentialOk(presented, currentToken())) {
          refuseModelCall(req, res, url, presented);
          return;
        }
        stripCredentials(req.headers);
      }
      await infProxy.handle(req, res);
     } catch (err) {
       // Safety net: never leave a socket hung on an unhandled rejection.
       if (!res.headersSent) res.writeHead(500, { "content-type": "application/json" });
       try { res.end(JSON.stringify({ error: String(err?.message || err) })); } catch { /* ignore */ }
     }
    };
  }

  const httpServer = createServer(createHttpHandler(null));

  // Once bound, the channels follow the catalog children in force: a turn's
  // children each get one when they are minted, and lose it when another
  // turn's replace them. A revoked child keeps its channel, whose calls are
  // then refused lease_revoked.
  async function bindLeaseChannels(dir) {
    await ensureSession();
    leaseChannelDir = dir;
    await syncLeaseChannels();
  }

  function syncLeaseChannels() {
    if (!leaseChannelDir || closing) return leaseChannelSync;
    const dir = leaseChannelDir;
    leaseChannelSync = leaseChannelSync.then(async () => {
      if (closing) return;
      const want = new Set(siblingsOf(identity.catalogAdmit).map((a) => a.lease_id));
      for (const id of leaseChannelFailures) if (!want.has(id)) leaseChannelFailures.delete(id);
      for (const [leaseId, srv] of leaseServers) {
        if (want.has(leaseId)) continue;
        leaseServers.delete(leaseId);
        try { srv.close(); } catch { /* best-effort */ }
        try { unlinkSync(leaseChannelSock(dir, leaseId)); } catch { /* absent */ }
        log(`lease channel ${leaseId} closed`);
      }
      for (const leaseId of want) {
        if (leaseServers.has(leaseId)) continue;
        const sock = leaseChannelSock(dir, leaseId);
        try {
          const entry = lstatSync(sock, { throwIfNoEntry: false });
          if (entry && !entry.isSocket()) throw new Error("channel path exists and is not a socket");
          if (entry) unlinkSync(sock);
          const srv = createServer(createHttpHandler(leaseId));
          await new Promise((resolve, reject) => {
            srv.once("error", reject);
            srv.listen(sock, () => {
              try {
                chmodSync(sock, 0o600);
                resolve();
              } catch (e) {
                srv.close(() => reject(e));
              }
            });
          });
          leaseServers.set(leaseId, srv);
          leaseChannelFailures.delete(leaseId);
          log(`lease channel ${leaseId} ${sock}`);
        } catch (e) {
          leaseChannelFailures.add(leaseId);
          log(`lease channel ${leaseId} unavailable: ${e.message || e}`);
        }
      }
    }).catch((e) => log(`lease channels: ${e.message || e}`));
    return leaseChannelSync;
  }

  async function close() {
    closing = true;
    for (const stop of delegations.keys()) stop.abort("session_end");
    await Promise.allSettled([...delegations.values()]);
    modelAuthRefusals.close();
    stopExpiryWatcher();
    // What retireTurnLease kept ACTIVE for an export ends with the session,
    // as do the current turn's siblings, a set-aside grant with its siblings,
    // and every other set-aside lease. The work root stays, to resume.
    for (const s of siblingsOf(identity.catalogAdmit)) retire(s.lease_id, { turnEnd: true, over: true });
    if (aside) {
      clearTimeout(aside.timer);
      retire(aside.lease_id, { turnEnd: true, over: true });
      for (const s of siblingsOf(aside.catalogAdmit)) retire(s.lease_id, { turnEnd: true, over: true });
      aside = null;
    }
    for (const a of asideRows.values()) {
      clearTimeout(a.timer);
      retire(a.entry.lease_id, { turnEnd: true, over: true });
    }
    asideRows.clear();
    for (const a of asideTurns.values()) {
      clearTimeout(a.timer);
      retire(a.leaseId, { turnEnd: true, over: true });
    }
    asideTurns.clear();
    for (const leaseId of keptTurns) retire(leaseId, { turnEnd: true, over: true });
    keptTurns.clear();
    exported.clear();
    try {
      staging?.sessionEnding();
    } catch (e) {
      log("staging: parking at the session's end failed:", e.message || e);
    }
    await serviceTool?.close().catch((e) => log("services close:", e.message || e));
    await door?.close().catch((e) => log("session door close:", e.message || e));
    leaseChannelDir = null;
    await leaseChannelSync;
    for (const srv of leaseServers.values()) {
      try { srv.close(); } catch { /* best-effort */ }
    }
    leaseServers.clear();
    leaseChannelFailures.clear();
    deviceSampler.stop();
    approver?.close();
    outsideClosed = true;
    await outsideStart;
    await outside.close();
    try { infProxy.shutdown(); } catch { /* best-effort */ }
    if (sandboxing.executor) {
      await sandboxing.executor.close().catch((e) => log("sandbox shutdown:", e.message || e));
    }
    await leaseCgroups?.close();
    try {
      if (sessionStart && identity.end?.()) {
        sessionEnded = buildSessionEnd(identity, infProxy.telemetry?.() ?? null, sessionStarted);
        sink.emit(sessionEnded);
      }
    } catch { /* best-effort */ }
    if (dcSession) {
      if (sessionStart) await dcSession.end();
      await dcSession.close();
    }
    await ledger.ready.catch(() => {});
    await ledger.checkpointer?.stop("stop");
    sink.close();
  }

  return {
    httpServer, cfg, sink, identity, turnState, classifyRequest, runTool, runFileTool, ensureSession, bindLeaseChannels, close, deviceSampler,
    sessionEnded: () => sessionEnded,
    submitPlan, askUser, permissionPrompt,
    installPackages: sessionRegistryTool
      ? async (args) => {
          await ensureSession();
          mintTurnIfNeeded(currentTurn);
          return sessionRegistryTool.installPackages(args);
        }
      : null,
    door,
    ledgerReady: ledger.ready, checkpointer: ledger.checkpointer,
    delegate: delegateTask,
    sandbox: sandboxing.executor, getTurn: () => currentTurn,
    approvalsSettled: () => Promise.all([...approvalsInFlight]),
    pullTainted, projectDoor,
    outsideReady: () => outsideStart ?? Promise.resolve(),
    personReady: () => personReady,
    // GAS_NATIVE_FILE_TOOLS=staged: the inference plane's hooks, as it calls them.
    native: nativeFiles
      ? {
          judge: judgeNative,
          bash: runNativeBash,
          bashResults: nativeBashResults,
          sync: nativeView ? (body) => nativeView.sync(body) : null,
          announce: (calls) => nativeSession.announce(calls),
          view: nativeView,
        }
      : null,
  };
}

function invokedAsMain() {
  return process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href;
}

export function envFlagOn(value) {
  return /^(1|true|on|yes)$/i.test(String(value || "").trim());
}

export function envFlagOff(value) {
  return /^(0|false|off|no)$/i.test(String(value || "").trim());
}

/** Product default: HARNESS_IN_VM on unless explicitly off. */
export function harnessInVmEnabled(env = process.env) {
  if (envFlagOff(env.HARNESS_IN_VM)) return false;
  if (envFlagOn(env.HARNESS_IN_VM)) return true;
  return true;
}

/** GATEWAY_PIPE, Windows' stand-in for the channel's HTTP socket: the
 *  gateway serves on this named pipe instead of TCP, and the session VM's
 *  harness reaches it through the helper (ovmm-helper -harness-pipe). There
 *  is no mint: SCM_RIGHTS and the preload are Linux's. Null when unset. */
export function gatewayPipe(env = process.env, platform = process.platform) {
  const pipe = String(env.GATEWAY_PIPE || "").trim();
  if (!pipe) return null;
  if (platform !== "win32") throw new Error("GATEWAY_PIPE is Windows' (a named pipe); on Linux use GATEWAY_CHANNEL=1");
  if (!/^\\\\\.\\pipe\\[A-Za-z0-9._-]{1,200}$/.test(pipe)) {
    throw new Error(`GATEWAY_PIPE ${JSON.stringify(pipe)} is not \\\\.\\pipe\\<name> of [A-Za-z0-9._-]`);
  }
  if (envFlagOn(env.GATEWAY_CHANNEL)) throw new Error("GATEWAY_PIPE and GATEWAY_CHANNEL=1 are two ways to serve the harness; set one");
  return pipe;
}

export function applyProductHarnessDefaults(env = process.env) {
  if (!harnessInVmEnabled(env)) return env;
  if (!String(env.HARNESS_IN_VM || "").trim()) env.HARNESS_IN_VM = "1";
  if (!String(env.GATEWAY_CHANNEL || "").trim() && !String(env.GATEWAY_PIPE || "").trim()) env.GATEWAY_CHANNEL = "1";
  if (!String(env.SANDBOX_PROFILE || "").trim()) env.SANDBOX_PROFILE = "high_assurance";
  env.SANDBOX_PREWARM = "1";
  return env;
}

export function leaseChannelSock(dir, leaseId) {
  return join(dir, `lease.${leaseId}.sock`);
}

/** Mint/http sockets live under {tmpdir} so the host AXIS wrap can open them.
 *  GATEWAY_CHANNEL=1: unix HTTP only. axis-channel serve mints SCM_RIGHTS fds.
 *  TCP :GATEWAY_PORT is not bound. */
export function resolveChannelDir(env = process.env) {
  const pinned = String(env.AXIS_CHANNEL_DIR || "").trim();
  if (pinned) return pinned;
  const root = stateRootFromAuditDb(env.AUDIT_DB, env);
  const id = createHash("sha256").update(root).digest("hex").slice(0, 16);
  return join(tmpdir(), "axis-channel", id);
}

/** Where the channel's HTTP socket listens: AXIS_CHANNEL_HTTP_SOCK, else
 *  http.sock in the channel directory. Under GATEWAY_CHANNEL_GID its directory
 *  is shared with that group, so it must not be the channel directory, which
 *  axis-channel wants 0700 (its mint socket, cookie and lease sockets). */
export function channelHttpSock(env, dir) {
  const pinned = String(env.AXIS_CHANNEL_HTTP_SOCK || "").trim();
  const sock = pinned || join(dir, "http.sock");
  if (channelGidFromEnv(env) !== null && resolve(dirname(sock)) === resolve(dir)) {
    throw new Error(
      `GATEWAY_CHANNEL_GID shares ${dirname(sock)}, the channel directory axis-channel keeps 0700; ` +
        "set AXIS_CHANNEL_HTTP_SOCK outside it",
    );
  }
  return sock;
}

/** The HTTP socket's directory (0710), or once it listens the socket (0660),
 *  given to GATEWAY_CHANNEL_GID: that group can connect to it and to nothing
 *  else there. With no gid the directory is the gateway's alone (0700) and the
 *  socket stays as listen made it. */
export function shareChannel(path, gid, { socket = false } = {}) {
  if (gid === null) {
    if (!socket) chmodSync(path, 0o700);
    return;
  }
  chownSync(path, -1, gid);
  chmodSync(path, socket ? 0o660 : 0o710);
}

function findAxisChannelBin(env) {
  const pinned = String(env.AXIS_CHANNEL_BIN || "").trim();
  if (pinned) return existsSync(pinned) ? pinned : null;
  const here = dirname(fileURLToPath(import.meta.url));
  const names = [
    join(here, "../isolation_sandbox/target/release/axis-channel"),
    join(here, "../isolation_sandbox/target/debug/axis-channel"),
  ];
  const halo = String(env.HALO_TOOLS || "").trim();
  if (halo) names.push(join(halo, "bin/axis-channel"));
  return names.find((p) => existsSync(p)) || null;
}

function findChannelPreload(env, bin) {
  const pinned = String(env.AXIS_CHANNEL_PRELOAD || "").trim();
  if (pinned) return existsSync(pinned) ? pinned : null;
  if (!bin) return null;
  const so = join(dirname(bin), "libaxis_channel.so");
  return existsSync(so) ? so : null;
}

if (invokedAsMain()) {
  try {
    gasProfile(process.env);
  } catch (e) {
    console.error(`[gateway] FAIL: ${e.message}`);
    process.exit(2);
  }
  try {
    assertPlatformReady(process.env);
  } catch (e) {
    console.error("[gateway]", e.message);
    process.exit(2);
  }
  let pipe;
  try {
    pipe = gatewayPipe(process.env);
  } catch (e) {
    console.error(`[gateway] FAIL: ${e.message}`);
    process.exit(2);
  }
  applyProductHarnessDefaults(process.env);
  const nativeReasons = nativeFileToolsStartReasons(process.env);
  if (nativeReasons.length) {
    console.error(`[gateway] FAIL: ${nativeReasons.join("; ")} (GAS_NATIVE_FILE_TOOLS=off keeps GAS's own file tools)`);
    process.exit(2);
  }
  if (harnessInVmEnabled(process.env)) {
    const reasons = harnessStartReasons(process.env);
    if (reasons.length) {
      console.error(`[gateway] FAIL: ${reasons.join("; ")} (HARNESS_IN_VM=0 keeps the harness on the host)`);
      process.exit(2);
    }
    process.env.SANDBOX_PREWARM = "1";
  }
  if (envFlagOn(process.env.GATEWAY_CHANNEL)) {
    const bin = findAxisChannelBin(process.env);
    if (!bin) {
      console.error("[gateway] FAIL: GATEWAY_CHANNEL=1 but axis-channel binary not found");
      process.exit(2);
    }
    if (!findChannelPreload(process.env, bin)) {
      console.error("[gateway] FAIL: GATEWAY_CHANNEL=1 but libaxis_channel.so missing");
      process.exit(2);
    }
    try {
      channelHttpSock(process.env, resolveChannelDir(process.env));
    } catch (e) {
      console.error(`[gateway] FAIL: ${e.message}`);
      process.exit(2);
    }
  }

  const limits = leaseCgroupsForProcess(process.env);
  if (limits.required && !limits.cgroups) {
    console.error(
      `[gateway] refusing to start: ${limits.reason}. Each lease's limits need the gateway in a delegated cgroup v2 ` +
        "(a Delegate=yes unit, or a login with a systemd user manager; GAS_LEASE_LIMITS=off skips them, outside production).",
    );
    process.exit(1);
  }
  let layout;
  let gw;
  try {
    layout = enforceLayout({ env: process.env, component: "gateway" });
    gw = createUnifiedGateway({ env: process.env, leaseCgroups: limits.cgroups, onHarnessEnded: () => shutdown() });
  } catch (e) {
    console.error(e.message || e);
    process.exit(2);
  }
  gw.sink.emit({ event: "axis.gateway.layout", time: Date.now() / 1000, ...layout });
  let channelChild = null;
  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    try { channelChild?.kill("SIGTERM"); } catch { /* best-effort */ }
    gw.close().finally(() => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
  // systemd sleep hook / operator: `kill -USR2 <pid>` writes a suspend checkpoint
  // so the witness reads the silence that follows as expected.
  if (process.platform !== "win32") {
    process.on("SIGUSR2", () => {
      gw.checkpointer?.tick("suspend").catch((e) => console.error(`[gateway] ledger suspend: ${e.message || e}`));
    });
  }

  const logWitness = () => {
    const h = gw.checkpointer?.health();
    if (h) console.error(`[gateway] ledger ${h.ledger_id} key ${h.key_id} checkpoint ${h.last_seq} witnessed ${h.witnessed_seq}`);
  };

  const listen = () => {
    gw.door?.listen().then(
      () => console.error(`[gateway] session door ${gw.door.path}: the session starts when its user asks there (scripts/session_door.mjs start)`),
      (e) => {
        console.error(`[gateway] FAIL: session door ${gw.door.path}: ${e.message || e}`);
        process.exit(2);
      },
    );
    if (envFlagOn(process.env.GATEWAY_CHANNEL)) {
      const dir = resolveChannelDir(process.env);
      const gid = channelGidFromEnv(process.env);
      const httpSock = channelHttpSock(process.env, dir);
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      chmodSync(dir, 0o700);
      if (resolve(dirname(httpSock)) !== resolve(dir)) {
        try {
          mkdirSync(dirname(httpSock), { recursive: true, mode: 0o700 });
          shareChannel(dirname(httpSock), gid);
        } catch (e) {
          console.error(`[gateway] FAIL: ${dirname(httpSock)} for gid ${gid}: ${e.message}`);
          process.exit(2);
        }
      }
      const cookieFile = join(dir, "cookie");
      writeFileSync(cookieFile, randomBytes(32).toString("hex"), { mode: 0o600 });
      chmodSync(cookieFile, 0o600);
      const mintSock = join(dir, "mint.sock");
      const wrapPid = join(dir, "wrap.pid");
      for (const p of [httpSock, mintSock]) {
        try { unlinkSync(p); } catch { /* absent */ }
      }
      const bin = findAxisChannelBin(process.env);
      const preload = findChannelPreload(process.env, bin);
      gw.httpServer.listen(httpSock, () => {
        try {
          shareChannel(httpSock, gid, { socket: true });
        } catch (e) {
          console.error(`[gateway] FAIL: ${httpSock} for gid ${gid}: ${e.message}`);
          process.exit(2);
        }
        channelChild = spawn(bin, [
          "serve",
          "--http-sock", httpSock,
          "--mint-sock", mintSock,
          "--cookie-file", cookieFile,
          "--wrap-pid-file", wrapPid,
        ], { stdio: "inherit" });
        channelChild.on("exit", (code) => {
          if (code) console.error(`[gateway] axis-channel serve exited ${code}`);
        });
        console.error(`[gateway] channel (no TCP) http=${httpSock} mint=${mintSock} admission=${gw.cfg.admission} layout=${layout.layout} profile=${gasProfile(process.env)}`);
        console.error(`[gateway] AXIS_CHANNEL_DIR=${dir}`);
        console.error(`[gateway] AXIS_CHANNEL_SOCK=${mintSock}`);
        console.error(`[gateway] AXIS_CHANNEL_COOKIE_FILE=${cookieFile}`);
        console.error(`[gateway] AXIS_CHANNEL_PRELOAD=${preload}`);
        console.error(`[gateway] AXIS_CHANNEL_BIN=${bin}`);
        console.error(`[gateway] helper harness_http_unix=${httpSock}${gid !== null ? ` (gid ${gid}, 0660)` : ""}`);
        if (limits.cgroups) console.error(`[gateway] lease limits: one cgroup per lease under ${limits.cgroups.root}`);
        if (gw.cfg.mcpTokenMinted) console.error(`[gateway] /mcp bearer token (minted): ${gw.cfg.mcpToken}`);
        else console.error("[gateway] /mcp bearer token: pinned (GATEWAY_MCP_TOKEN or its file)");
        if (gw.door) console.error("[gateway] once the session starts, /mcp takes only its own token, which the door gives the desk user who started it");
        if (gw.cfg.modelAuth === "token") {
          console.error("[gateway] model calls need the same token (GATEWAY_MODEL_AUTH=token): the harness sends it as ANTHROPIC_AUTH_TOKEN");
        }
        logWitness();
        if (harnessInVmEnabled(process.env)) {
          gw.ensureSession().then(async () => {
            await gw.bindLeaseChannels(dir);
            console.error("[gateway] HARNESS_IN_VM: session prewarmed, guest harness start requested");
          }).catch((e) => {
            console.error("[gateway] FAIL: guest harness session:", e.message || e);
            // The door's start waits on this session too, and answers session_start_failed with why: let it go out first.
            setTimeout(() => process.exit(2), gw.door ? 1000 : 0);
          });
        }
      });
    } else if (pipe) {
      gw.httpServer.listen(pipe, () => {
        console.error(`[gateway] unified daemon on ${pipe} (no TCP) admission=${gw.cfg.admission} layout=${layout.layout} profile=${gasProfile(process.env)}`);
        if (gw.cfg.mcpTokenMinted) console.error(`[gateway] /mcp bearer token (minted): ${gw.cfg.mcpToken}`);
        else console.error("[gateway] /mcp bearer token: pinned (GATEWAY_MCP_TOKEN or its file)");
        if (gw.cfg.modelAuth === "token") {
          console.error("[gateway] model calls need the same token (GATEWAY_MODEL_AUTH=token): the harness sends it as ANTHROPIC_AUTH_TOKEN");
        }
        logWitness();
        if (harnessInVmEnabled(process.env)) {
          gw.ensureSession().then(() => {
            console.error("[gateway] HARNESS_IN_VM: session prewarmed, guest harness start requested");
          }).catch((e) => {
            console.error("[gateway] FAIL: guest harness session:", e.message || e);
            process.exit(2);
          });
        }
      });
    } else {
      gw.httpServer.listen(gw.cfg.port, gw.cfg.bindHost, () => {
        console.error(`[gateway] unified daemon on ${gw.cfg.bindHost}:${gw.cfg.port} (inference + /mcp), audit_db=${gw.cfg.auditDb} admission=${gw.cfg.admission} layout=${layout.layout} profile=${gasProfile(process.env)}`);
        if (limits.cgroups) console.error(`[gateway] lease limits: one cgroup per lease under ${limits.cgroups.root}`);
        if (gw.cfg.mcpTokenMinted) console.error(`[gateway] /mcp bearer token (minted): ${gw.cfg.mcpToken}`);
        else console.error("[gateway] /mcp bearer token: pinned (GATEWAY_MCP_TOKEN or its file)");
        if (gw.door) console.error("[gateway] once the session starts, /mcp takes only its own token, which the door gives the desk user who started it");
        if (gw.cfg.modelAuth === "token") {
          console.error("[gateway] model calls need the same token (GATEWAY_MODEL_AUTH=token): the harness sends it as ANTHROPIC_AUTH_TOKEN");
        }
        logWitness();
      });
    }
  };
  // Serve only once the ledger has been checked against its witness. In
  // production a rollback, fork or rewrite found at start is fatal.
  gw.ledgerReady.then(listen, (e) => {
    console.error(`[gateway] ${e.message || e}`);
    if (isProduction(process.env)) process.exit(1);
    listen();
  });
}

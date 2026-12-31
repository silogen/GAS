// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Audit event builders for the TOOL plane, plus the shared SQLite sink.
//
// The sink itself lives in stack/shared/sqlite_sink.js (shared with the
// inference plane, WAL + busy_timeout + fail-soft). This module re-exports it as
// SqliteEventSink and provides the tool-plane event builders.
//
// Event schema (stable):
//   axis.session_start  { event, time, identity{session,user,tenant,device_id},
//                         policy{id, source}, D1 lineage when lease_id is bound,
//                         platform? (unprivileged DMI/sysfs snapshot),
//                         gating_attested?, attestation.chokepoint?,
//                         attestation.policy_digest*? (H0 abort; not verified),
//                         attestation.lease_limits_digest?,
//                         harness_launch? { version, tools[], project_memory? }
//                         (shared/harness_launch.js: what the launch opened of
//                         the harness, as its launcher recorded it),
//                         profile? (production | dev) }
//   axis.toolcall       { event, time, identity, policy,
//                         campaign_id, node_id, parent_node_id, lease_id,
//                         lease_epoch, actor, principal,
//                         attributes{"tool.name": run | a file tool},
//                         command{seq, argv_redacted},
//                         decision, outcome, block_reason, sandbox_hint,
//                         admission{decision, reason, policy_digest, approver, evidence[]},
//                         result{exit, duration_ms, timed_out},
//                         envelope?, policy_digest?, policy_digest_reason?,
//                         limits?{tasks, memory_mb, cpus},
//                         sandbox?{id, backend, assurance, reported_by} }
//   axis.sandbox_release { lineage, sandbox{id, backend, assurance}, reason,
//                         synced, sync_error,
//                         sync_back{files, bytes, skipped[], retries[]} | null }
//   axis.sandbox_sync_failed { lineage, sandbox, reason, sync_error } — the
//                         sandbox was kept with the lease's work in it
//   axis.workspace_seed { lineage, source_lease_id, source_synced, files,
//                         bytes, digest, skipped[], refused } — a turn lease
//                         started from its work's files (names and hashes)
//   axis.project_in / axis.project_out { lineage, lease_id, files, bytes,
//                         digest, skipped[] (in only) } — a developer's checkout
//                         into the work-root, or work head files out to it
//   axis.project_landed { lineage, lease_id, reported_by, written, removed, kept,
//                         reasons, *_digest } — what a pull did in the checkout,
//                         as the session door's client reports it
//   axis.harness.conversation { lineage, harness, conversation_id, resumed }
//                         — the harness conversation a work continues (an id)
//   axis.session_end    { event, time, identity, D1 lineage when lease_id is bound,
//                         telemetry? { llm_requests, llm_with_tokens, last_event_time } }
//   axis.lineage.campaign_mismatch { claimed_campaign_id, derived_campaign_id }
//   axis.lineage.resume_offer { candidates[] } — observation, not a grant
//   axis.catalog.admit  { parent_lease_id, authorities[] } — selector did not mint
//   axis.turn_end       { lineage of the ended turn, turn_end{turn, lease_id,
//                         reason, next_turn, revoked[]} } — on the ended turn's trace
//   axis.turn_lease_kept { lineage of the kept lease, kept{turn, from_turn,
//                         lease_id, envelope, category, catalog[]} } — a turn that
//                         asked for the same authority kept the lease
//   axis.model_auth_denied { lineage at the refusal, once bound, model_auth{at,
//                         reason, method, path, credential_digest, client, turn,
//                         turn_lease_id, suppressed} } — a model call without the
//                         session's token
//   axis.publish_grant  { admission{decision, reason}, writer_lease_id,
//                         walked_depth, reached_root } — grant-mint refuse
//                         (liveness). Written and committed in the same
//                         IMMEDIATE as the missing INSERT; never thrown.
//   handle_id on intent/outcome once the broker allocates a run handle
//
// AXIS is the sole syscall enforcement layer (Landlock + seccomp + netns).
// admission.* is the pre-exec policy object (D2). decision is whether AXIS ran.
//
// Privacy note: only the REDACTED argv is persisted. AXIS performs no command-
// string inspection, so a command carrying an inline secret runs — but the audit
// record never stores the raw argv, so the audit DB does not become a secret
// sink. redactCommand() (axis.js) masks known secret shapes before persistence.

import { SqliteSink } from "../../shared/sqlite_sink.js";
import { lineageEventFields } from "../../shared/lineage.js";
import { otelEnvelope } from "./otel.js";
import { newSpanId } from "./trace.js";
import { CHOKEPOINT } from "./chokepoint.js";
import {
  assertJointDisposition,
  buildPolicyAdmission,
} from "./disposition.js";
import { readPlatformSnapshot } from "../../shared/platform_snapshot.js";

// Re-export the shared sink under the tool-plane name.
export { SqliteSink as SqliteEventSink };

function nowEpoch() {
  return Date.now() / 1000;
}

function policyBlock(identity) {
  return { id: identity.policyId, source: identity.policySource };
}

/** Lineage on session bookends. Omitted until the broker has bound a lease_id.
 *  Callers must emit session_start AFTER commitLineageStart so a successful
 *  campaign has a start row on the graph. Probe scripts may omit the bind. */
// Session rows also name the lease the session's lease was minted under, from
// the lease row (bindLease): a subagent's sessions hang off its parent's turn in
// the events alone, which is all a witness copy of the ledger holds.
function sessionLineageFields(identity, lineage = identity?.lineage) {
  if (!lineage?.lease_id) return {};
  return { ...lineageEventFields(lineage), parent_lease_id: lineage.parent_lease_id ?? null };
}

/** The lineage a session's own rows name: the lease the broker bound the
 *  session to (commitLineageStart), not the turn lease bound when the row is
 *  written, so its start and end name the same lease. */
const boundSessionLineage = (identity) => identity?.sessionLineage ?? identity?.lineage;

const CHOKEPOINTS = new Set(Object.values(CHOKEPOINT));

// The request belongs to the session. Effective mode comes from the
// checked binding, never from a request, output string or policy name.
function modeFields(identity, effective) {
  return {
    axis_mode_requested: identity.requestedAxisMode ?? "per_call",
    axis_mode_effective: effective ?? identity.effectiveAxisMode ?? null,
  };
}

/** AXIS's own lines behind a degradation marker (the path Landlock skipped, the
 *  missing network isolation), from the unfiltered output: at most 5, each cut
 *  to 240 chars. */
function degradedLines(...streams) {
  return streams
    .flatMap((s) => String(s ?? "").replace(/\x1B\[[0-9;]*m/g, "").split("\n"))
    .filter((l) => /landlock: skipping|without network isolation/.test(l))
    .slice(0, 5)
    .map((l) => l.trim().slice(0, 240));
}

function executionFields(identity, result, wallMs) {
  const modes = modeFields(identity, result?.effectiveAxisMode);
  const guest = result?.execution;
  // An admitted call can be a non-command operation (e.g. publish).
  // Conversely, a broken channel is not proof that no process started.
  let evidence = { invoked: false, enforced: false, starts: 0 };
  if (modes.axis_mode_requested !== "none") {
    if (result?.executionUnknown) evidence = { invoked: null, enforced: null, starts: null };
    else if (guest) evidence = { invoked: guest.axis_invoked, enforced: guest.axis_enforced, starts: guest.axis_starts };
    else if (result?.hostAxis) evidence = result.hostAxis;
  }
  return {
    ...modes,
    axis_invoked: evidence.invoked,
    axis_enforced: evidence.enforced,
    ...(guest && Array.isArray(result?.degraded) && result.degraded.length ? {
      axis_degraded: result.degraded.map(String),
      axis_degraded_lines: degradedLines(result.stdoutRaw, result.stderrRaw),
    } : {}),
    axis_starts: evidence.starts,
    supervisor_starts: modes.axis_mode_requested === "per_lease" ? evidence.starts : 0,
    sandbox_starts: result?.sandboxStarts ?? 0,
    poison_reason: result?.poisonReason ?? null,
    wall_ms: wallMs ?? result?.durationMs ?? null,
  };
}

/** session_start — emitted once per session.
 *  Optional `gating_attested`: true after a door probe passed;
 *  false when that probe aborted the task (silent false-evidence prevention).
 *  Optional `attestation.chokepoint`: verified | failed | skipped.
 *  Production jobs never omit chokepoint (failed/skipped abort the task).
 *  Omitted when the harness did not run a gating probe (e.g. mcp_probe).
 *  Optional `harness_launch`: what the launch opened of the harness
 *  (harnessLaunchFromEnv); omitted when it opened nothing.
 *  Optional `defenseclaw_session`: "on" when GAS reports the session's
 *  lifecycle to DefenseClaw (shared/admission/session.js); absent otherwise.
 *  Optional `delegated_by` ({ trace_id, span_id }): a subagent's session links
 *  to the delegating session's axis.subagent.start span.
 *  Optional `profile`: "production" or "dev", the GAS_PROFILE in force. */
export function buildSessionStart(identity, {
  gating_attested,
  chokepoint,
  policy_digest,
  expected_policy_digest,
  policy_digest_match,
  policy_digest_reason,
  lease_limits_digest,
  platform,
  harness_launch,
  defenseclaw_session,
  session_door,
  native_file_tools,
  delegated_by,
  profile,
  binding,
  wallMs,
} = {}) {
  const links = delegated_by?.span_id
    ? [{ trace_id: delegated_by.trace_id, span_id: delegated_by.span_id, attributes: { "gas.link.type": "delegated_by" } }]
    : null;
  const ev = {
    event: "axis.session_start",
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: null, spanId: null, parentSpanId: null, links }),
    ...sessionLineageFields(identity, boundSessionLineage(identity)),
    ...modeFields(identity, binding?.axis_mode),
    // A restored template can carry an earlier probe. Do not count that
    // as a new invocation or as enforcement of any tool call.
    axis_probe_enforced: binding?.enforcing ?? null,
    axis_invoked: identity.requestedAxisMode === "none" ? false : null,
    axis_enforced: identity.requestedAxisMode === "none" ? false : null,
    sandbox_starts: binding ? 1 : 0,
    supervisor_starts: 0,
    wall_ms: wallMs ?? null,
    identity: identity.identityBlock(),
    policy: policyBlock(identity),
    platform: platform === undefined ? readPlatformSnapshot() : platform,
  };
  if (!ev.platform) delete ev.platform;
  if (gating_attested === true || gating_attested === false) {
    ev.gating_attested = gating_attested;
  }
  if (chokepoint !== undefined && chokepoint !== null && chokepoint !== "") {
    if (!CHOKEPOINTS.has(chokepoint)) {
      throw new Error(
        `attestation.chokepoint must be verified|failed|skipped, got ${chokepoint}`,
      );
    }
    ev.attestation = { chokepoint };
    if (gating_attested === undefined) {
      if (chokepoint === CHOKEPOINT.verified) ev.gating_attested = true;
      if (chokepoint === CHOKEPOINT.failed) ev.gating_attested = false;
    }
  }
  if (policy_digest || expected_policy_digest || policy_digest_match === true || policy_digest_match === false) {
    ev.attestation = ev.attestation || {};
    if (policy_digest) ev.attestation.policy_digest = policy_digest;
    if (expected_policy_digest) ev.attestation.expected_policy_digest = expected_policy_digest;
    if (policy_digest_match === true || policy_digest_match === false) {
      ev.attestation.policy_digest_match = policy_digest_match;
    }
    if (policy_digest_reason) ev.attestation.policy_digest_reason = policy_digest_reason;
  }
  if (lease_limits_digest) {
    ev.attestation = ev.attestation || {};
    ev.attestation.lease_limits_digest = lease_limits_digest;
  }
  if (harness_launch) ev.harness_launch = harness_launch;
  if (defenseclaw_session === "on") ev.defenseclaw_session = "on";
  // The process that started the session at the session door; its uid is identity.uid.
  if (session_door) ev.session_door = session_door;
  if (native_file_tools) ev.native_file_tools = native_file_tools;
  if (profile) ev.profile = profile;
  return ev;
}

/** axis.session_door: a start the session door refused, and why, with the
 *  caller the kernel named. Lineage only once the session has a lease. */
export function buildSessionDoorRefused(identity, refused) {
  const bound = identity.lineageBound ?? Boolean(identity.lineage?.lease_id);
  const lineage = !bound ? {} : identity.lineageFields ? identity.lineageFields() : lineageEventFields(identity.lineage);
  return {
    event: "axis.session_door",
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null }),
    ...lineage,
    identity: identity.identityBlock(),
    refused,
  };
}

/** session_end — emitted once per session. `telemetry` is proxy coverage for
 *  this session (llm.request counts), not node-level completeness.
 *  `started`: the session's axis.session_start, which this row links to (`ends`). */
export function buildSessionEnd(identity, telemetry = null, started = null) {
  const links = started?.span_id
    ? [{ trace_id: started.trace_id, span_id: started.span_id, attributes: { "gas.link.type": "ends" } }]
    : null;
  const ev = {
    event: "axis.session_end",
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: null, spanId: null, parentSpanId: null, links }),
    ...sessionLineageFields(identity, boundSessionLineage(identity)),
    identity: identity.identityBlock(),
  };
  if (telemetry && typeof telemetry === "object") {
    ev.telemetry = {
      llm_requests: Number(telemetry.llm_requests) || 0,
      llm_with_tokens: Number(telemetry.llm_with_tokens) || 0,
      last_event_time: telemetry.last_event_time ?? null,
    };
  }
  return ev;
}

/** What the MCP client said about itself and this call. Every value is
 *  asserted by the harness, not verified, so it is a correlation key and never
 *  an identity: `tool_use_id` joins this event to the harness's own record of
 *  the call (Claude Code sends it as _meta["claudecode/toolUseId"], the same
 *  value its PreToolUse hook sees). Clipped so a client cannot bloat the
 *  record through it. */
export function harnessBlock(harness) {
  const { client = null, toolUseId = null, agentId = null, conversationId = null } = harness ?? {};
  const clip = (v) => (typeof v === "string" && v !== "" ? v.slice(0, 256) : null);
  return {
    client: clip(client?.name),
    client_version: clip(client?.version),
    tool_use_id: clip(toolUseId),
    agent_id: clip(agentId),
    conversation_id: clip(conversationId),
  };
}

/** toolcall — one per tool call, carrying identity, policy provenance, the
 *  REDACTED command, execution admission (`decision`), policy `admission`,
 *  D1 lineage, `outcome`, and the execution result.
 *
 *  schema_version 1.2 — adds admission.* + outcome + block_reason.
 *    allow   — execution was admitted (see outcome and axis_invoked)
 *    block   — refused before execution
 *  Never emit deny. Never emit decision=error (use outcome=command_error).
 *
 *  Joint invariant: allow ⇒ outcome ≠ not_run ∧ block_reason=null;
 *    block ⇔ outcome=not_run ∧ block_reason ≠ null.
 *
 *  Only `argv_redacted` is persisted — never the raw argv (see module header). */
export function buildToolCall({
  identity,
  seq,
  argvRedacted,
  decision,
  outcome,
  sandboxHint = "none",
  blockReason = null,
  result,
  wallMs,
  trace,
  admission,
  commandId = null,
  handleId = null,
  harness = null,
  toolName = "run",
  publishScan = null,
  publishMismatch = null,
  native = null,
  content = null,
  dependency = null,
}) {
  assertJointDisposition({
    decision,
    outcome,
    block_reason: blockReason,
  });
  const policyAdmission = buildPolicyAdmission(admission);
  const spanId = newSpanId();
  const lineage = identity.lineage?.lease_id
    ? identity.lineageFields
      ? identity.lineageFields()
      : lineageEventFields(identity.lineage)
    : {};
  const ev = {
    event: "axis.toolcall",
    time: nowEpoch(),
    // Under the request that asked for the call when the trace names it
    // (TraceState.forCall), else under the turn's root.
    ...otelEnvelope({
      identity,
      trace,
      spanId,
      parentSpanId: trace?.parent_span_id ?? trace?.root_span_id ?? null,
      links: trace?.links ?? null,
    }),
    ...lineage,
    ...executionFields(identity, result, wallMs),
    attributes: {
      "axis.turn": trace?.turn ?? null,
      "tool.name": toolName,
    },
    identity: identity.identityBlock(),
    policy: policyBlock(identity),
    command: {
      seq,
      argv_redacted: argvRedacted,
    },
    decision,
    outcome,
    block_reason: blockReason,
    sandbox_hint: sandboxHint,
    admission: policyAdmission,
    harness: harnessBlock(harness),
    result: result
      ? {
          exit: result.code,
          duration_ms: result.durationMs,
          timed_out: Boolean(result.timedOut),
        }
      : { exit: null, duration_ms: null, timed_out: false },
  };
  if (commandId) ev.command_id = commandId;
  if (handleId) ev.handle_id = handleId;
  if (native) ev.native = native;
  // Only with GAS_LEDGER_CONTENT=on (ledger_content.js): { stdout, stderr }, redacted.
  if (content) ev.content = content;
  if (dependency && blockReason === "dependency_not_active") ev.dependency = dependency;
  if (identity.route) ev.route = identity.route;
  // A call under another row's lease than the turn's: whether its output went to the model (shared/output_flow.js).
  if (identity.output) ev.output = identity.output;
  // Record the capability class + the AXIS policy digest the call actually ran
  // under. A root / legacy lease has no envelope; its calls carry the digest of
  // the ReadOnly policy they ran under. policy_digest_reason says why a call
  // did not get the policy it was meant to (ReadOnly instead, or none), and
  // limits are what the call's processes ran under.
  const envelope = identity.lineage?.envelope ?? null;
  const policyDigest = result?.execution?.policy_digest ?? identity.lineage?.policy_digest ?? null;
  const policyReason = identity.lineage?.policy_digest_reason ?? null;
  const limits = identity.lineage?.limits ?? null;
  if (envelope) ev.envelope = envelope;
  if (policyDigest) ev.policy_digest = policyDigest;
  if (policyReason) ev.policy_digest_reason = policyReason;
  if (limits) ev.limits = { tasks: limits.tasks, memory_mb: limits.memory_mb, cpus: limits.cpus };
  if (publishScan) {
    ev.publish_scan = {
      version: publishScan.version,
      files: publishScan.files,
      findings: (publishScan.findings || []).map(({ rule, path, line }) => ({ rule, path, line })),
      findings_total: publishScan.findings_total,
    };
  }
  if (publishMismatch) ev.publish_mismatch = publishMismatch;
  if (result?.sandboxId) {
    ev.sandbox = {
      id: result.sandboxId,
      backend: result.sandboxBackend ?? null,
      assurance: result.sandboxAssurance ?? null,
      reported_by: "sandbox",
    };
  }
  return ev;
}

/** sandbox_release — a lease's directory was synced back from the session
 *  sandbox (and, at session end, the sandbox destroyed). `sync_back` is
 *  measured by the host helper, not reported by the guest: `skipped` lists
 *  entries it refused to copy to the host (links, devices, git internals,
 *  .envrc, agent configs, conflicts); `retries` the exports before the one
 *  that held that arrived corrupt, each with the digest the runner sent and
 *  the one the helper read. null when sync-back failed. */
export function buildAuthorityMismatch(identity, {
  seq = null,
  claimed_role_id = null,
  derived_role_id = null,
  derived_lease_id = null,
  reason,
} = {}) {
  return {
    event: "axis.lineage.authority_mismatch",
    time: nowEpoch(),
    ...(identity ? otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null }) : {}),
    identity: identity?.identityBlock?.() ?? null,
    ...sessionLineageFields(identity),
    seq,
    claimed_role_id: claimed_role_id ?? null,
    derived_role_id: derived_role_id ?? null,
    derived_lease_id: derived_lease_id ?? null,
    reason: reason ?? null,
  };
}

function exportRetries(retries) {
  if (!Array.isArray(retries)) return [];
  return retries.map((r) => ({
    runner_sha256: typeof r?.runner_sha256 === "string" ? r.runner_sha256 : null,
    received_sha256: typeof r?.received_sha256 === "string" ? r.received_sha256 : null,
    error: typeof r?.error === "string" ? r.error.slice(0, 512) : null,
  }));
}

export function buildSandboxRelease(identity, { synced, syncError, ...where }) {
  return {
    ...sandboxLeaseEvent("axis.sandbox_release", identity, where),
    synced: Boolean(synced),
    sync_error: synced ? null : syncError || "sync_failed",
    sync_back: synced
      ? { files: synced.files, bytes: synced.bytes, skipped: synced.skipped ?? [], retries: exportRetries(synced.retries) }
      : null,
  };
}

/** sandbox_sync_failed — a lease's directory did not sync back, so the
 *  sandbox was not destroyed (idle close, session end): its work is still
 *  there. `sync_error` is the helper's refusal, never file content. */
export function buildSandboxSyncFailed(identity, { syncError, ...where }) {
  return {
    ...sandboxLeaseEvent("axis.sandbox_sync_failed", identity, where),
    sync_error: syncError || "sync_failed",
  };
}

function sandboxLeaseEvent(event, identity, { leaseId, sandboxId, backend, assurance, reason, effectiveAxisMode, durationMs, poisonReason }) {
  const lineage = identity.lineageFields
    ? identity.lineageFields()
    : lineageEventFields(identity.lineage);
  return {
    event,
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null }),
    ...lineage,
    ...(leaseId ? { lease_id: leaseId } : {}),
    identity: identity.identityBlock(),
    sandbox: { id: sandboxId, backend: backend ?? null, assurance: assurance ?? null },
    ...modeFields(identity, effectiveAxisMode),
    wall_ms: durationMs ?? null,
    poison_reason: poisonReason ?? null,
    release_reason: reason,
    reason,
  };
}

/** workspace_seed — a turn lease's directory started as a copy of its work's
 *  latest one (tool_plane/workspace_seed.js). Names the source lease and
 *  digests what was copied (relative names, sizes, content hashes), never
 *  content. `refused` says why nothing was copied when a source was named. */
export function buildWorkspaceSeed(identity, seed) {
  const lineage = identity.lineageFields
    ? identity.lineageFields()
    : lineageEventFields(identity.lineage);
  return {
    event: "axis.workspace_seed",
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null }),
    ...lineage,
    lease_id: seed.lease_id,
    identity: identity.identityBlock(),
    source_lease_id: seed.source_lease_id ?? null,
    source_synced: seed.source_synced ?? null,
    files: seed.files ?? 0,
    bytes: seed.bytes ?? 0,
    digest: seed.digest ?? null,
    skipped: seed.skipped ?? [],
    refused: seed.refused ?? null,
    head_before: seed.head_before ?? null,
    head_advanced: seed.head_advanced ?? false,
    ...(seed.carried ? { carried: true } : {}),
    ...(seed.stopped_source ? { stopped_source: seed.stopped_source } : {}),
    ...(seed.sync_error ? { sync_error: seed.sync_error } : {}),
  };
}

/** staging.<kind> — GAS_TURN_STAGING=on (gateway/staging_plane.js): the work's
 *  head taken (head), a lease brought up to its turn's staging (bring_up), a
 *  publish lease's call committed or refused (commit, commit_refused), a
 *  local lease's call undone (undo), a backup restored or refused (restore,
 *  restore_refused), a staging released onto the head, held for an approver
 *  or refused (release, release_held, release_refused), parked, adopted,
 *  discarded, or a backup exported (export), and an approver's hold on the
 *  work's releases put or lifted (hold, unhold). Counts, generations, commit
 *  ids and digests of paths, never names or content. */
export const STAGING_EVENTS = Object.freeze([
  "head",
  "bring_up",
  "commit",
  "commit_refused",
  "undo",
  "restore",
  "restore_refused",
  "release",
  "release_held",
  "release_refused",
  "park",
  "adopt",
  "discard",
  "export",
  "hold",
  "unhold",
]);
export function buildStagingEvent(identity, kind, fields) {
  if (!STAGING_EVENTS.includes(kind)) throw new Error(`not a staging event: ${kind}`);
  const lineage = identity.lineageFields ? identity.lineageFields() : lineageEventFields(identity.lineage);
  return {
    event: `axis.staging.${kind}`,
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null }),
    ...lineage,
    identity: identity.identityBlock(),
    ...fields,
  };
}

/** project_in / project_out — a developer's checkout came into the work-root
 *  at the session door, or files of the work head went out to it
 *  (gateway/project_door.js). Counts and a digest of names, sizes and hashes,
 *  never content. */
export function buildProjectTransfer(identity, direction, moved) {
  const lineage = identity.lineageFields ? identity.lineageFields() : lineageEventFields(identity.lineage);
  return {
    event: direction === "in" ? "axis.project_in" : "axis.project_out",
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null }),
    ...lineage,
    lease_id: moved.lease_id,
    identity: identity.identityBlock(),
    files: moved.files ?? 0,
    bytes: moved.bytes ?? 0,
    digest: moved.digest ?? null,
    ...(direction === "in" ? { skipped: moved.skipped ?? [] } : {}),
    ...(direction === "out" && moved.purpose ? { purpose: moved.purpose } : {}),
    ...(direction === "out" && moved.auto_check ? { auto_check: moved.auto_check } : {}),
  };
}

/** project_landed — what one pull did in the developer's checkout, as the
 *  session door's client reports it (gateway/project_door.js landed): counts,
 *  a digest of each list, conflicts by reason. Never names or content.
 *  `links`: `landed_from` the axis.project_out that sent those files. */
export function buildProjectLanded(identity, landed, links = null) {
  const lineage = identity.lineageFields ? identity.lineageFields() : lineageEventFields(identity.lineage);
  return {
    event: "axis.project_landed",
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null, links }),
    ...lineage,
    lease_id: landed.lease_id,
    identity: identity.identityBlock(),
    reported_by: "client",
    written: landed.written,
    removed: landed.removed,
    kept: landed.kept,
    reasons: landed.reasons,
    written_digest: landed.written_digest,
    removed_digest: landed.removed_digest,
    kept_digest: landed.kept_digest,
  };
}

/** The project door's recorder: builds each transfer's row and hands it to
 *  `emit`; a pull's axis.project_landed links to the axis.project_out that
 *  last sent that lease's files. */
export function projectRecorder(identity, emit) {
  const sentOut = new Map();
  return (direction, moved) => {
    let event;
    if (direction === "landed") {
      const out = sentOut.get(moved.lease_id);
      const links = out ? [{ trace_id: out.trace_id, span_id: out.span_id, attributes: { "gas.link.type": "landed_from" } }] : null;
      event = buildProjectLanded(identity, moved, links);
    } else {
      event = buildProjectTransfer(identity, direction, moved);
      if (direction === "out") sentOut.set(moved.lease_id, event);
    }
    return emit(event);
  };
}

/** harness.conversation — the harness conversation this session of the work
 *  continues (resumed) or starts. Only its id: the conversation stays in the
 *  harness's own store, never in the ledger. */
export function buildHarnessConversation(identity, { harness, conversation_id, resumed }) {
  return {
    event: "axis.harness.conversation",
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null }),
    ...sessionLineageFields(identity, boundSessionLineage(identity)),
    identity: identity.identityBlock(),
    harness,
    conversation_id,
    resumed: resumed === true,
  };
}

/** axis.taint: a tool result tainted the session (shared/ingress.js). `taint`
 *  names the result by digest and the tool that returned it, why it taints,
 *  the session's taint so far, and the lease the current turn was narrowed
 *  from and to (null when it was within the cap); never the content. */
export function buildTaintEvent(identity, taint) {
  const lineage = identity.lineageFields
    ? identity.lineageFields()
    : lineageEventFields(identity.lineage);
  return {
    event: "axis.taint",
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null }),
    ...lineage,
    identity: identity.identityBlock(),
    taint,
  };
}

// An outside server's tools are listed at gateway start, before the session
// has a lease: lineage only once one is bound.
// `links`: to the request that asked for the call, which is in the turn's
// trace while this row is in the session's.
function outsideEvent(event, identity, field, record, links = null) {
  const bound = identity.lineageBound ?? Boolean(identity.lineage?.lease_id);
  const lineage = !bound ? {} : identity.lineageFields ? identity.lineageFields() : lineageEventFields(identity.lineage);
  return {
    event,
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null, links }),
    ...lineage,
    identity: identity.identityBlock(),
    [field]: record,
  };
}

/** axis.outside_tools: what an outside MCP server offered, what was refused
 *  and why, or a tool withdrawn later (gateway/outside_mcp.js). Digests of
 *  tool definitions, never the definitions. */
export function buildOutsideToolsEvent(identity, record) {
  return outsideEvent("axis.outside_tools", identity, "outside", record);
}

/** axis.outside_call: one call to an outside tool, sent or refused, and why.
 *  Digests and sizes of the arguments and the result, never either. */
export function buildOutsideCallEvent(identity, record, links = null) {
  return outsideEvent("axis.outside_call", identity, "call", record, links);
}

/** axis.registry_call: one install_packages call (shared/registry/hop.js),
 *  installed or refused, and why: what was requested, resolved (each with its
 *  class and required_by), delivered and installed, and the installer. Names,
 *  versions and sha256s, never a file. A receipt row (stage "receipt") comes
 *  before anything is fetched. */
export function buildRegistryCallEvent(identity, record) {
  return outsideEvent("axis.registry_call", identity, "registry", record);
}

/** axis.plan: a plan the agent submitted for approval (gateway/planning.js):
 *  its digest and size, the turn, the lease it was made under, the envelope
 *  it asks for and how it came (submit_plan or a harness's ExitPlanMode);
 *  never the text, which is kept beside the ledger under its digest. */
export function buildPlanEvent(identity, plan) {
  const lineage = identity.lineageFields
    ? identity.lineageFields()
    : lineageEventFields(identity.lineage);
  return {
    event: "axis.plan",
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null }),
    ...lineage,
    identity: identity.identityBlock(),
    plan,
  };
}

/** axis.outside_stop: a contained outside server stopped, why, and how many
 *  processes were still in its cgroup when the launcher killed it. */
export function buildOutsideStopEvent(identity, record) {
  return outsideEvent("axis.outside_stop", identity, "stop", record);
}

/** axis.outside_egress: one decision of AXIS's proxy for a contained outside
 *  server that names hosts: the host and port it asked for, allowed or not. */
export function buildOutsideEgressEvent(identity, record) {
  return outsideEvent("axis.outside_egress", identity, "egress", record);
}

/** axis.desk_mcp: a desk user added, removed or was refused one of their own
 *  HTTPS MCP servers (gateway/desk_mcp.js), or one was not loaded at the
 *  session's start. Header names, never values. */
export function buildDeskMcpEvent(identity, record) {
  return outsideEvent("axis.desk_mcp", identity, "desk", record);
}

/** axis.fetch.intent, written before a GET leaves, and axis.fetch, how
 *  the call ended, refused ones included (gateway/web_fetch.js). A later
 *  start reads the body already fetched and writes axis.fetch only. The URL
 *  redacted as a command is, with its digest; the page's digest and size,
 *  never the text. */
export function buildFetchEvent(identity, phase, record, links = null) {
  return outsideEvent(phase === "intent" ? "axis.fetch.intent" : "axis.fetch", identity, "fetch", record, links);
}

/** axis.pull_request.intent, written once a pull request is approved and
 *  before the credential proxy is asked to open it, and axis.pull_request,
 *  how the call ended, refused ones included (gateway/pull_request.js).
 *  Repo, base, head, the digest of what it says and the sizes of its title
 *  and body, never their text; the approval; the number and URL opened. */
export function buildPullRequestEvent(identity, phase, record) {
  return outsideEvent(phase === "intent" ? "axis.pull_request.intent" : "axis.pull_request", identity, "pull_request", record);
}

/** axis.search.intent, written before a query leaves, and axis.search, how
 *  the call ended, refused ones included (gateway/web_search.js). The query
 *  redacted as a command is, with its digest; the results' links and the
 *  digest of their text, never the text. */
export function buildSearchEvent(identity, phase, record, links = null) {
  return outsideEvent(phase === "intent" ? "axis.search.intent" : "axis.search", identity, "search", record, links);
}

export const SERVICE_EVENTS = Object.freeze(["open", "traffic", "close"]);

/** axis.service_open, axis.service_traffic and axis.service_close: one
 *  service (gateway/service_tool.js), as opened, as counted (requests,
 *  bytes, status classes) and as ended. The command redacted and the env's
 *  names, never a path, header or body of its traffic. */
export function buildServiceEvent(identity, kind, record) {
  if (!SERVICE_EVENTS.includes(kind)) throw new Error(`unknown service event ${kind}`);
  return outsideEvent(`axis.service_${kind}`, identity, "service", record);
}

export const SUBAGENT_EVENTS = Object.freeze(["start", "end", "refused"]);

/** axis.subagent.{start,end,refused}, on the delegating session at its turn's
 *  lease. `subagent` carries the subagent's session and lease, the envelope
 *  proposed for its task and the one granted, the call's tool_use_id, and on
 *  end the outcome; digests of the task and the answer, never their text.
 *  `links`: to the request that asked for the delegate call. */
export function buildSubagentEvent(identity, kind, subagent, links = null) {
  if (!SUBAGENT_EVENTS.includes(kind)) throw new Error(`unknown subagent event ${kind}`);
  const lineage = identity.lineageFields
    ? identity.lineageFields()
    : lineageEventFields(identity.lineage);
  return {
    event: `axis.subagent.${kind}`,
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null, links }),
    ...lineage,
    identity: identity.identityBlock(),
    subagent,
  };
}

export const APPROVAL_EVENTS = Object.freeze(["pending", "decided", "carried", "stop"]);

/** axis.approval.{pending,decided,carried,stop}. `approval` carries ids, the requested
 *  envelope and labels, the decision, the approver name, and latency; never the prompt.
 *  `links`: `for_turn` the root span of the turn it is about. */
export function buildApprovalEvent(identity, kind, approval, links = null) {
  if (!APPROVAL_EVENTS.includes(kind)) throw new Error(`unknown approval event ${kind}`);
  const lineage = identity.lineageFields
    ? identity.lineageFields()
    : lineageEventFields(identity.lineage);
  return {
    event: `axis.approval.${kind}`,
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null, links }),
    ...lineage,
    identity: identity.identityBlock(),
    approval,
  };
}

/** axis.turn_end: the next turn revoked this turn's lease, or set it aside
 *  (`aside`), and revoked everything under it (subagents and their turns). On the ended turn's trace
 *  and lineage; `turn_end` names the turn, its lease, the next turn, and every
 *  lease the revoke reached. */
export function buildTurnEnd(identity, trace, turnEnd) {
  const lineage = identity.lineageFields
    ? identity.lineageFields()
    : lineageEventFields(identity.lineage);
  return {
    event: "axis.turn_end",
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace, spanId: newSpanId(), parentSpanId: trace?.root_span_id ?? null }),
    ...lineage,
    identity: identity.identityBlock(),
    turn_end: turnEnd,
  };
}

/** axis.turn_lease_kept: a new turn asked for the authority the current
 *  turn's lease, or one set aside, was minted under, and acts on that lease.
 *  On the new turn's trace; `kept` names the turn, the turn that minted the
 *  lease, the lease, its envelope and category, the siblings the new turn
 *  has (`catalog`), those set aside (`aside`) and those that ended
 *  (`revoked`). */
export function buildTurnLeaseKept(identity, trace, kept) {
  const lineage = identity.lineageFields
    ? identity.lineageFields()
    : lineageEventFields(identity.lineage);
  return {
    event: "axis.turn_lease_kept",
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace, spanId: newSpanId(), parentSpanId: trace?.root_span_id ?? null }),
    ...lineage,
    identity: identity.identityBlock(),
    kept,
  };
}

/** axis.model_auth_denied: a model call refused for want of the session's
 *  token, before the inference plane read it (gateway/model_auth.js).
 *  `model_auth` says when and why, the path, a digest of the credential sent
 *  (never the credential), the client's user agent, the turn that stayed
 *  current and its lease, and how many refusals since the last row were not
 *  written. `lineage` is the session's at the refusal, which a row the rate
 *  limit held back is written after; none until the session has a lease, as a
 *  refused call never starts one. */
export function buildModelAuthDenied(identity, modelAuth, lineage = null) {
  const bound = identity.lineageBound ?? Boolean(identity.lineage?.lease_id);
  const fields =
    lineage ?? (!bound ? {} : identity.lineageFields ? identity.lineageFields() : lineageEventFields(identity.lineage));
  return {
    event: "axis.model_auth_denied",
    time: nowEpoch(),
    ...otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null }),
    ...fields,
    identity: identity.identityBlock(),
    model_auth: modelAuth,
  };
}

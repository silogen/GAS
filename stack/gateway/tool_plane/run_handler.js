// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One `run` tool call: admit, maybe exec, emit. Extracted from server.js so
// tests can inject a fake exec and prove AUDIT_REQUIRED never reaches AXIS.
//
// Broker commits STATE + authority chain + EVENTS intent, then returns a
// receipt. No receipt, no AXIS. Outcome axis.toolcall is a second EVENTS row
// joined by command_id. memSink tests without a ledger keep the old skip path.

import { createHash } from "node:crypto";

import { redactCommand, formatToolResult } from "./axis.js";
import { buildToolCall } from "./sqlite_events.js";
import { ledgerContentConfig, toolContent } from "../ledger_content.js";
import {
  auditRequired,
  envFlag,
  planAdmission,
  classifyToolCall,
  citeAdmissionEvidence,
  BLOCK_REASON,
  ADMISSION_DECISION,
  buildPolicyAdmission,
  isPublishLivenessReason,
} from "./disposition.js";
import { resolveChokepoint } from "./chokepoint.js";
import { emitDurable } from "./fallback_sink.js";
import { commitLineageStart, commitRunAdmit, commitPublishGrant, consumePublishGrant, commitPublishExport, freezePublishExport, campaignPublishExport } from "./broker.js";
import { DEPENDENCY_LIMIT_WHY, LEASE_CODE, LEASE_OP } from "../../shared/lease_authority.js";
import { killInFlight, registerInFlight, unregisterInFlight } from "../../shared/in_flight.js";
import { ENVELOPE, normalizeEnvelope } from "../../shared/envelope_policy.js";
import { describeTaint } from "../../shared/ingress.js";
import {
  ENVELOPE_CODE,
  ensureLeaseWorkspace,
} from "../../shared/state_namespace.js";
import {
  decideEgressHop,
  githubFetchRef,
} from "../../shared/egress_inject.js";
import {
  argvMatchesGrant,
  buildPublishCommit,
  canExportFromLease,
  ensurePublishRepo,
  expectedOldFromParent,
  parseWorkspaceExport,
  publishDestFrom,
  pushDestFor,
  publishRepoPath,
  pushGrantedSha,
  readExportFiles,
  scanFrozenManifest,
  writeExportFiles,
} from "../../shared/publish.js";
import { describeFindings } from "../../shared/publish_scan.js";
import { GIT_PUSH_DESCRIPTOR } from "../../shared/effect_grant.js";
import { developerSkillsEvidence, harnessLaunchFromEnv, memoryEvidence, skillsEvidence } from "../../shared/harness_launch.js";
import { credentialProxyUrl, credentialTicketSock, resolveApplyTicket } from "../../shared/credential_proxy.js";

// A refusal on the lease's state names it.
const LEASE_STATE = {
  [BLOCK_REASON.lease_revoked]: "the lease was revoked",
  [BLOCK_REASON.lease_expired]: "the lease expired",
  [BLOCK_REASON.lease_completed]: "the lease is complete",
  [BLOCK_REASON.lease_completing]: "the lease is completing",
  [BLOCK_REASON.unknown_lease]: "unknown lease",
  [BLOCK_REASON.stale_epoch]: "stale lease epoch, retry",
  [BLOCK_REASON.conflicting_intent]: "AXIS_NEW_WORK with AXIS_LEASE_ID or AXIS_COMPLETE",
  [BLOCK_REASON.cross_lease_state]: "another lease's state is not shared with this one",
  [BLOCK_REASON.writer_lease_revoked]: "the writer's lease was revoked",
  [BLOCK_REASON.writer_ancestor_revoked]: "a lease above the writer's was revoked",
  [BLOCK_REASON.writer_walk_truncated]: "the writer's lease chain could not be checked",
  [BLOCK_REASON.writer_lease_stale_epoch]: "stale writer lease epoch, retry",
};

// A push or an export refused for want of the lease's power names the envelope
// as the reason, and a taint, which holds every lease at ExecuteLocal with no
// egress, as its cause. The other refusals say why after the envelope.
const EGRESS_LIMIT = {
  no_egress: "has no network",
  no_push_egress: "has no egress for a git push",
  not_write_capable: "cannot push, only WriteCapable can",
};
const EGRESS_REASON = {
  parse: 'only a plain "git push [remote] [ref]" goes out',
  no_approver: "a push needs an approver, and none is set",
  no_destination: "no publish destination is set",
  cannot_export: "this lease cannot export",
  no_export: 'nothing was exported since the last push (a turn that wrote the files runs "export <files>" first)',
  no_credential: "no credential proxy is set for the destination",
  native: 'an "export" or a "git push" goes through GAS\'s run tool, not Bash',
};

// Which publish_mismatch check refused, as the ledger row's publish_mismatch.
const PUBLISH_MISMATCH = {
  argv_dest: 'the push names another remote or ref than its destination; a plain "git push" goes there',
  multi_writer:
    "files were exported from more than one lease since the last push, and a push carries one lease's export; start a new session to push",
  bad_manifest: "the ledger's export record for this push is unreadable",
  writer_is_publisher: "the files were exported by the lease that is pushing; export in a turn that can write, then push in a later turn",
  frozen_changed: "the exported copy changed after it was exported; export the files again",
  grant_mismatch: "the recorded grant does not match this push",
  dest_not_file:
    "the branch has a symbolic link or a submodule at an exported path, and a push writes only files; export another path, or change that one on the branch first",
};

// Which export check refused, given the path it refused when it names one.
const exportPath = (path) => (path ? JSON.stringify(path) : "a path to export");
const EXPORT_REFUSAL = {
  [BLOCK_REASON.export_escape]: () =>
    "packing the workspace would leave it (an entry outside it, or on another mount), so nothing was exported",
  [BLOCK_REASON.export_symlink]: (path) =>
    `${exportPath(path)} is a symbolic link, lies under one or holds one, and an export carries only regular files; export the files themselves`,
  [BLOCK_REASON.export_too_many]: () =>
    "the workspace has more files and directories than an export packs; remove generated ones, such as build output, and export again",
  not_nameable: (path) =>
    `${exportPath(path)} is the workspace itself, outside it or under .git; export the files inside the workspace by name`,
  missing_path: (path) => `${exportPath(path)} does not exist in the workspace`,
  not_a_file: (path) => `${exportPath(path)} is not a regular file; export the files themselves, not a directory`,
};

const EXPORT_TURN =
  "an export runs only in a turn that changes the project's files and cannot push, not in one that pushes or only reads; " +
  "ask for the export in a turn of its own (the session carries on), then push in a later turn";

// What a command that ran and failed is told it ran under.
const ENVELOPE_LIMIT = {
  [ENVELOPE.ReadOnly]: "read-only workspace, no network",
  [ENVELOPE.ExecuteLocal]: "no network",
  [ENVELOPE.WriteCapable]: "no network",
};

const utc = (at) => (Number.isFinite(at) ? new Date(Math.floor(at) * 1000).toISOString().replace(".000Z", "Z") : null);

// Who decides a pending hold, by the approver's queued answer (self_approvable):
// the user, in their own terminal, or an approver; unknown until it answers.
const DECIDES = {
  user: (id) =>
    `GAS is asking the user in their own terminal to approve it (or with gas ask approve ${id}), so tell them it waits for their answer there`,
  approver: () => "an approver decides it (gas approve), not the user, so tell the user it waits for an approver",
  unknown: () => "the user or an approver decides it",
};
const AFTER = "do not try it another way";

/** The current turn's approval hold as the model is told it, or null when the
 *  turn is not held (identity.held). A held turn acts ReadOnly. Pending is the
 *  only state worth waiting for: after a denial, an expiry, or with no
 *  approver set, the turn stays ReadOnly and nothing of it runs. */
export function describeHold(held) {
  if (!held) return null;
  const asked = `turn ${held.turn} asked for ${held.envelope}${held.category ? ` (${held.category})` : ""}`;
  const id = held.approval_id ? `approval ${held.approval_id}` : "its approval";
  const unconfirmed =
    held.why === "cross_check"
      ? held.failed
        ? `, as the cross-check of ${held.category} failed`
        : `, as the cross-check did not confirm ${held.category} (it picked ${held.other ?? "no row"})`
      : "";
  if (held.state === "pending") {
    const since = utc(held.since);
    const who = held.self_approvable === true ? "user" : held.self_approvable ? "approver" : "unknown";
    return (
      `${asked} and is held for approval${held.approval_id ? ` (${id})` : ""}${since ? ` since ${since}` : ""}${unconfirmed}: ` +
      `${DECIDES[who](held.approval_id)}; once it is approved, make the same call again; ${AFTER}`
    );
  }
  if (held.state === "row_withdrawn") {
    return `${asked}, but an operator withdrew the catalog row ${held.withdrawal?.label ?? held.category} for every session (withdrawal ${held.withdrawal?.withdrawal_id ?? "?"}), so no lease is granted for it: do not retry; tell the user, who can ask an approver to restore the row`;
  }
  const by = held.decided_by ? ` by ${held.decided_by}` : "";
  const why = {
    no_approver: "which needs an approver's decision, and no approver service is set",
    too_many_rows: "which needs more rows approved than an approver is shown at once (ask for them in separate turns)",
    denied: `and ${id} was denied${by}`,
    expired: `and ${id} expired with no decision`,
  }[held.state];
  const next = {
    no_approver: "; nothing of it runs: tell the user",
    denied: `; there is nothing to run for it: tell the user it was denied, and ${AFTER}`,
    expired: `; nothing of it runs: tell the user, who can ask again, and ${AFTER}`,
  }[held.state];
  return `${asked}${unconfirmed}, ${why ?? `and the approval did not widen it (${held.state})`}: the turn stays ReadOnly${next ?? ""}`;
}

const READ_ONLY_WHY = {
  timed_out: "classification did not answer in time",
  unset: "no turn classifier is set (GAS_SELECTOR, AXIS_JEV_REPLAY or JEV_LIVE)",
  empty: "the request had no text to classify",
  failed: "classification failed",
  consult_veto: "the prompt check vetoed what was asked",
  no_row: "no catalog row matched what was asked",
};

/** Why the current turn runs ReadOnly without a hold (identity.classification,
 *  from turn_classify readOnlyWhy). Null when a catalog row made it ReadOnly,
 *  or wider. */
export function describeClassification(classification) {
  if (!classification) return null;
  const { turn, why } = classification;
  return `turn ${turn}: ${READ_ONLY_WHY[why] ?? "classification picked no row"}, so this turn is ReadOnly`;
}

const DENIED = /permission denied|read-only file system|operation not permitted/i;

/** Did this call fail, or was it refused, for want of its lease's power (a
 *  write the sandbox denied, a push the envelope cannot make)? Such a call
 *  can succeed once its held turn is approved; any other failure would not,
 *  nor would one that names a path outside the sandbox (outsidePaths), which
 *  no envelope reaches. */
export function shortOfEnvelope(out) {
  if (!out?.ran) return Object.hasOwn(EGRESS_LIMIT, out?.egressCause ?? "");
  if (out.outside?.length) return false;
  const r = out.result;
  return Boolean(r) && r.code !== 0 && !r.timedOut && DENIED.test(`${r.stderr ?? ""}\n${r.stdout ?? ""}`);
}

// `[blocked] <what> under <envelope>, and <taint>: <why>; <hold>; command was not run`.
// The prefix up to <what> stays fixed: tests and the model key on it.
function refusalText(head, { envelope = null, taint = null, held = null, limit = null, why = null, hint = null } = {}) {
  let text = head;
  if (limit) {
    text += `: ${envelope ?? "the lease"} ${limit}${taint ? `, because ${taint}` : ""}`;
  } else {
    if (envelope) text += ` under ${envelope}`;
    if (taint) text += `, and ${taint}`;
    if (why) text += `: ${why}`;
  }
  return `${text}; ${hint ? `${hint}; ` : ""}${held ? `${held}; ` : ""}command was not run`;
}

function blockedText(blockReason, admissionDecision, engine = null, extra = {}) {
  const say = (head, more = {}) => refusalText(head, { ...extra.context, ...more });
  // An enforcing admission engine says which rule stopped the call, so the
  // agent is told why rather than only that.
  if (blockReason === "policy" && engine?.mode === "enforce" && engine.would_block && engine.reason) {
    return admissionDecision === "require_approval"
      ? say(`[blocked] admission requires approval (${engine.reason})`)
      : say(`[blocked] admission refused (${engine.reason})`);
  }
  if (blockReason === "policy" && admissionDecision === "require_approval") {
    return say("[blocked] admission requires approval");
  }
  if (blockReason === "guard_unavailable") return say("[blocked] admission guard unavailable");
  if (blockReason === BLOCK_REASON.rules_mismatch) {
    return say("[blocked] admission rules out of step", {
      why: "this gateway judges calls by other admission rules than the broker's (ADMISSION_RULES); an operator restarts it with the broker's",
    });
  }
  if (blockReason === BLOCK_REASON.workspace_not_seeded) {
    return say("[blocked] workspace not seeded", { why: extra.unseeded });
  }
  if (blockReason === BLOCK_REASON.ledger_state_mismatch) {
    return say("[blocked] ledger integrity", {
      why: "this lease's record does not match the authority log",
    });
  }
  if (blockReason === BLOCK_REASON.egress_refused) {
    return say("[blocked] egress refused", {
      limit: EGRESS_LIMIT[extra.egressCause] ?? null,
      why: EGRESS_REASON[extra.egressCause] ?? EXPORT_REFUSAL[extra.egressCause]?.(extra.exportPath) ?? null,
    });
  }
  if (blockReason === BLOCK_REASON.publish_mismatch) {
    return say("[blocked] publish mismatch", { why: PUBLISH_MISMATCH[extra.mismatch] ?? null });
  }
  if (blockReason === BLOCK_REASON.publish_content) {
    const where = describeFindings(extra.publishScan);
    return say(`[blocked] publish content${where ? ` (${where})` : ""}`, {
      why: "looks like a credential or a secret file, so nothing was published",
    });
  }
  if (blockReason === BLOCK_REASON.export_escape) return say("[blocked] export escape", { why: EXPORT_REFUSAL[blockReason]() });
  if (blockReason === BLOCK_REASON.export_symlink) {
    return say("[blocked] export symlink", { why: EXPORT_REFUSAL[blockReason](extra.exportPath) });
  }
  if (blockReason === BLOCK_REASON.export_too_many) return say("[blocked] export too many", { why: EXPORT_REFUSAL[blockReason]() });
  if (blockReason === BLOCK_REASON.export_needs_development) {
    return say("[blocked] export needs a development turn", { why: EXPORT_TURN });
  }
  if (blockReason === BLOCK_REASON.receipt_unbound) {
    return say("[blocked] receipt unbound", { why: "the broker gave no receipt bound to this call's id and command" });
  }
  if (blockReason === BLOCK_REASON.resume_unresolved) {
    const ids = (extra.candidates || [])
      .map((c) => c.lease_id)
      .filter(Boolean);
    const named = ids.length ? ` (${ids.join(", ")})` : "";
    return say(`[blocked] resume unresolved${named}`, { hint: "set AXIS_LEASE_ID or AXIS_NEW_WORK=1" });
  }
  if (blockReason === BLOCK_REASON.principal_mismatch) {
    return say("[blocked] this lease is another account's work");
  }
  if (blockReason === BLOCK_REASON.dependency_not_active) {
    return say("[blocked] dependency not active", {
      why: `this lease holds work from a lease that was stopped, or whose catalog row an operator withdrew${extra.dependency ? ` (${extra.dependency})` : ""}, so nothing runs on it again; with staging, the developer discards the staging that holds that work at the session door and then sends the next message, which starts from what was released; without staging an operator can start new work (AXIS_NEW_WORK)`,
    });
  }
  if (blockReason === BLOCK_REASON.dependency_limit) {
    return say("[blocked] dependency limit", { why: DEPENDENCY_LIMIT_WHY });
  }
  if (blockReason === BLOCK_REASON.row_withdrawn) {
    const w = extra.withdrawal;
    return say(`[blocked] row withdrawn${w?.label ? ` (${w.label}, withdrawal ${w.withdrawal_id})` : ""}`, {
      why: "an operator withdrew the catalog row this lease was granted under, for every session; it does not run again and is not admitted again under that row. Do not retry: tell the developer",
    });
  }
  if (blockReason === BLOCK_REASON.authority_changed) {
    return say("[blocked] authority changed", {
      why: "the catalog row this lease was granted under, or the tools offered, changed so that the lease no longer fits, and it was revoked; what still fits carries on, and the gateway admits the rest again under what is in force now (which may ask for approval), retry",
    });
  }
  if (blockReason === "policy" || Object.hasOwn(LEASE_STATE, blockReason)) {
    const state = LEASE_STATE[blockReason];
    return say(`[blocked] admission refused${state ? ` (${state})` : ""}`);
  }
  return say("[blocked] audit sink unavailable (AUDIT_REQUIRED=1)");
}

function failedRunText(text, result, { envelope, taint, held, classification = null, installTool = null }, outside = []) {
  if (result?.code === 0) return text;
  // Whatever the command was: its text says nothing reliable about why it
  // failed. A ReadOnly turn's install_packages is refused, so it is not named.
  const limit = installTool && envelope !== ENVELOPE.ReadOnly ? `${ENVELOPE_LIMIT[envelope]}; ${installTool} installs Python and npm packages` : ENVELOPE_LIMIT[envelope];
  const where = outside.length
    ? `\n[${outside.join(", ")} ${outside.length > 1 ? "are" : "is"} not in this sandbox${held ? ", and no approval changes that" : ""}: ` +
      "each call runs in this work's workspace, its current directory, and not in the harness's own working directory: " +
      "give paths relative to the current directory]"
    : "";
  // Waiting on the hold would not help a call that named such a path.
  if (outside.length) held = null;
  if (!envelope) return `${text}${where}`;
  return `${text}\n[envelope ${envelope}: ${limit}${taint ? `; ${taint}` : ""}${held ? `; ${held}` : ""}${classification ? `; ${classification}` : ""}]${where}`;
}

// The same inside the sandbox as outside it, so naming one is no host path.
const SYSTEM_ROOTS = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/dev", "/proc", "/sys", "/tmp", "/var/tmp", "/run"];
const ABSOLUTE_PATH = /(?<![\w.~$-])\/[^\s'"`;|&<>(){}$*?]+/g;

/**
 * The absolute paths in `command` that its failure names in `stderr` and that
 * are outside the call's workspace (`workspace`, or any directory named for
 * `leaseId`, as the session sandbox names it) and the system directories:
 * most often the harness's own working directory, which the sandbox lacks.
 */
export function outsidePaths(command, stderr, { workspace = null, leaseId = null } = {}) {
  const text = String(stderr || "");
  if (!text) return [];
  const found = [];
  for (const raw of String(command || "").match(ABSOLUTE_PATH) ?? []) {
    const path = raw.replace(/[/.,:]+$/, "");
    if (!path || found.includes(path) || !text.includes(path)) continue;
    if (SYSTEM_ROOTS.some((root) => path === root || path.startsWith(`${root}/`))) continue;
    if (workspace && (path === workspace || path.startsWith(`${workspace}/`))) continue;
    if (leaseId && path.split("/").includes(leaseId)) continue;
    found.push(path);
  }
  return found;
}

function leaseForEgress(sink, identity) {
  const id = identity?.lineage?.lease_id;
  if (id && typeof sink?.leases === "function") {
    return sink.leases()?.get?.(id) || null;
  }
  return null;
}

function applyLease(sink, cmd) {
  if (typeof sink?.applyLeaseCommand !== "function") return null;
  return sink.applyLeaseCommand(cmd);
}

function storeDown(result) {
  return result && result.ok === false && result.code === LEASE_CODE.store_unavailable;
}

function renewOrDie({ sink, identity, seq, env }) {
  const lease_id = identity.lineage.lease_id;
  if (!lease_id) {
    return { authorityStoreOk: true, leaseRevoked: false, unknownLease: true };
  }
  const renew = applyLease(sink, {
    command_id:
      env.AXIS_LEASE_RENEW_COMMAND_ID ||
      `renew:${identity.session}:${identity.runNonce || ""}:${seq}`,
    op: LEASE_OP.renew,
    lease_id,
    expected_epoch: identity.lineage.lease_epoch,
  });
  if (renew === null) {
    return { authorityStoreOk: true, leaseRevoked: false, unknownLease: false };
  }
  if (storeDown(renew)) {
    return { authorityStoreOk: false, leaseRevoked: false, unknownLease: false };
  }
  if (!renew.ok) {
    const missing = renew.code === LEASE_CODE.not_found;
    const expired = renew.code === LEASE_CODE.lease_expired;
    const completed = renew.code === LEASE_CODE.lease_completed;
    const completing = renew.code === LEASE_CODE.lease_completing;
    const stale = renew.code === LEASE_CODE.epoch_mismatch;
    return {
      authorityStoreOk: true,
      leaseRevoked: !missing && !expired && !completed && !completing && !stale,
      unknownLease: missing,
      leaseExpired: expired,
      leaseCompleted: completed,
      leaseCompleting: completing,
      staleEpoch: stale,
    };
  }
  identity.lineage.lease_epoch = renew.lease.lease_epoch;
  return { authorityStoreOk: true, leaseRevoked: false, unknownLease: false };
}

/**
 * @param {{
 *   command: string,
 *   identity: object,
 *   seq: number,
 *   trace?: object | null,
 *   sink: { ok: () => boolean, emit?: Function },
 *   fallback: object,
 *   exec: (command: string, ctx?: { cwd?: string, receipt?: object | null }) => Promise<object>,
 *   env?: NodeJS.ProcessEnv,
 *   policyWouldDeny?: boolean,
 *   guardUnavailable?: boolean,
 *   workspaceNotSeeded?: string | null,
 *   dependencyNotActive?: string | null,
 *   requireApproval?: boolean,
 *   policyDigest?: string | null,
 *   approver?: string | null,
 *   stateRoot?: string | null,
 *   shareRequest?: { name: string, audience: string[], sourceRelPath?: string } | null,
 *   admissionEngine?: object | null,
 *   harness?: { client?: { name?: string, version?: string } | null, toolUseId?: string | null } | null,
 *   egressForward?: (ticket: string, ctx: object) => Promise<object>,
 *   destFetch?: (ticket: string, ctx: object) => Promise<object>,
 *   issueTicket?: (handle: string) => Promise<{ok: boolean, ticket?: string, reason?: string}>,
 *   syncLease?: (leaseId: string) => Promise<object>,
 *   resultBodies?: boolean,
 *   resultNote?: string | null,
 *   argvRedacted?: string[] | null,
 *   toolName?: string,
 *   shell?: string | null,
 *   authorityTools?: string[],
 *   rulesDigest?: string | null,
 *   native?: { tool: string, toolUseId: string, argvSha256: string } | null,
 *   timeoutMs?: number | null,
 *   installTool?: string | null,
 * }} args
 *   resultBodies false returns exit and hashes to the agent, not the output,
 *   and resultNote (axis.js withheldNote), which says why.
 *   A file tool call (file_tools.js) brings the argv the ledger records for it
 *   (its tool and arguments, contents as digests), its tool's name, and its
 *   shell form, where its paths are written out; a run call records its
 *   redacted command as bash -c.
 *   admissionEngine is the admission engine's record of this call
 *   (shared/admission/contract.js engineBlock); in enforce mode its verdict
 *   has already been turned into policyWouldDeny / requireApproval /
 *   guardUnavailable by the caller, so it reaches the broker before any receipt.
 *   workspaceNotSeeded says why the call's lease lacks the work's files
 *   (workspace_seed.js unseededRefusal); the call is then refused.
 *   dependencyNotActive names the stopped lease whose work kept the lease
 *   from being brought up (staging_plane.js): the writer refuses the call
 *   as dependency_not_active once the lease itself is found live.
 *   rulesDigest is the digest of the admission rules file this gateway judged
 *   the call by; the writer compares it with its own (rules_mismatch).
 *   native is one of the harness's own calls GAS runs for it (a native Bash,
 *   GAS_NATIVE_FILE_TOOLS=staged): its receipt binds the call's tool_use_id,
 *   the exact command and the argv the helper will run (argvSha256,
 *   session_sandbox.js sandboxArgvDigest); without such a receipt nothing
 *   runs, and an export or a push is left to the run tool.
 *   installTool is install_packages when the gateway serves it: a command
 *   that fails outside a ReadOnly turn says that it installs Python and npm packages.
 *   leaseEnded: the caller found the call's lease no longer usable (its turn
 *   is over, or it is set aside for a later turn) after the call waited for
 *   an approval; the call is refused as lease_revoked and asks no one.
 */
export async function handleRun({
  command,
  identity,
  seq,
  trace = null,
  sink,
  fallback,
  exec,
  env = process.env,
  policyWouldDeny = false,
  guardUnavailable = false,
  workspaceNotSeeded = null,
  dependencyNotActive = null,
  leaseEnded = false,
  requireApproval = false,
  policyDigest = null,
  approver = null,
  stateRoot = null,
  shareRequest = null,
  admissionEngine = null,
  harness = null,
  egressForward = null,
  destFetch = null,
  issueTicket = null,
  syncLease = null,
  resultBodies = true,
  resultNote = null,
  argvRedacted: recordedArgv = null,
  toolName = "run",
  shell = null,
  authorityTools = [],
  rulesDigest = null,
  native = null,
  timeoutMs = null,
  installTool = null,
}) {
  const enteredAt = Date.now();
  const argvRedacted = recordedArgv ?? ["bash", "-c", redactCommand(command)];
  const capture = ledgerContentConfig(env);
  const launch = harnessLaunchFromEnv(env);
  const binding = native
    ? {
        tool: native.tool,
        tool_use_id: native.toolUseId,
        command_sha256: `sha256:${createHash("sha256").update(command, "utf8").digest("hex")}`,
        argv_sha256: native.argvSha256,
      }
    : null;
  const evidence = citeAdmissionEvidence({
    policyDigest: policyDigest || identity.lineage?.policy_digest || env.EXPECTED_POLICY_DIGEST || null,
    envelope: identity.lineage?.envelope || null,
    chokepoint: resolveChokepoint(env),
    harness,
    memory: memoryEvidence(launch),
    plan: identity.lineage?.plan_digest ?? null,
    skills: skillsEvidence(launch),
    developerSkills: developerSkillsEvidence(launch),
    ingress: identity.taint?.digests ?? [],
  });
  // A lease without an envelope runs ReadOnly (shared/envelope_policy.js).
  const envelopeAndTaint = (lease = null) => ({
    envelope: identity.lineage?.lease_id ? normalizeEnvelope(lease?.envelope ?? identity.lineage.envelope) : null,
    taint: describeTaint(identity.taint),
    held: describeHold(identity.held),
    classification: describeClassification(identity.classification),
  });
  const sinkOk = Boolean(sink?.ok?.());
  let receipt = null;
  let authorityStoreOk;
  let leaseRevoked;
  let unknownLease = false;
  let staleEpoch = false;
  let leaseExpired = false;
  let leaseCompleted = false;
  let leaseCompleting = false;
  let resumeUnresolved = false;
  let conflictingIntent = false;
  let principalMismatch = false;
  let crossLeaseState = false;
  let dependency = null;
  let admission = null;

  const started = sinkOk ? commitLineageStart(sink, { identity, env }) : null;
  if (started && !started.ok) {
    if (started.code === LEASE_CODE.store_unavailable) {
      authorityStoreOk = false;
      leaseRevoked = false;
      admission = planAdmission({
        sinkOk: false,
        auditRequired: auditRequired(env),
        policyWouldDeny: policyWouldDeny || envFlag(env, "AXIS_ADMISSION_REFUSE"),
        guardUnavailable,
        workspaceNotSeeded,
        requireApproval:
          requireApproval || envFlag(env, "AXIS_ADMISSION_REQUIRE_APPROVAL"),
        policyDigest,
        approver,
        evidence,
      });
    } else {
      authorityStoreOk = true;
      leaseRevoked =
        started.code === LEASE_CODE.not_active ||
        started.code === LEASE_CODE.parent_not_active;
      unknownLease =
        started.code === LEASE_CODE.not_found ||
        started.code === LEASE_CODE.invalid_op ||
        started.code === LEASE_CODE.invalid_state;
      leaseExpired = started.code === LEASE_CODE.lease_expired;
      leaseCompleted = started.code === LEASE_CODE.lease_completed;
      leaseCompleting = started.code === LEASE_CODE.lease_completing;
      resumeUnresolved = started.code === LEASE_CODE.resume_unresolved;
      conflictingIntent = started.code === LEASE_CODE.conflicting_intent;
      principalMismatch = started.code === LEASE_CODE.principal_mismatch;
      // A start refusal this list does not name still refuses, including a
      // write transaction that threw (runInWriteTx returns no code).
      if (
        !leaseRevoked &&
        !unknownLease &&
        !leaseExpired &&
        !leaseCompleted &&
        !leaseCompleting &&
        !resumeUnresolved &&
        !conflictingIntent &&
        !principalMismatch
      ) {
        unknownLease = true;
      }
      if (leaseExpired && started.lease?.lease_id) {
        const auth = typeof sink.leases === "function" ? sink.leases() : null;
        const ids =
          typeof auth?.cone === "function"
            ? auth.cone(started.lease.lease_id)
            : [started.lease.lease_id];
        killInFlight(ids);
      }
      admission = planAdmission({
        sinkOk: true,
        auditRequired: auditRequired(env),
        leaseRevoked,
        unknownLease,
        leaseExpired,
        leaseCompleted,
        leaseCompleting,
        resumeUnresolved,
        conflictingIntent,
        principalMismatch,
        policyWouldDeny: policyWouldDeny || envFlag(env, "AXIS_ADMISSION_REFUSE"),
        guardUnavailable,
        workspaceNotSeeded,
        requireApproval:
          requireApproval || envFlag(env, "AXIS_ADMISSION_REQUIRE_APPROVAL"),
        policyDigest,
        approver,
        evidence,
      });
    }
  } else if (started?.ok && started.completed) {
    authorityStoreOk = true;
    leaseCompleted = true;
    admission = planAdmission({
      sinkOk: true,
      auditRequired: auditRequired(env),
      leaseCompleted: true,
      policyWouldDeny: policyWouldDeny || envFlag(env, "AXIS_ADMISSION_REFUSE"),
      guardUnavailable,
      workspaceNotSeeded,
      requireApproval:
        requireApproval || envFlag(env, "AXIS_ADMISSION_REQUIRE_APPROVAL"),
      policyDigest,
      approver,
    });
  } else if (started?.ok && started.completing) {
    authorityStoreOk = true;
    leaseCompleting = true;
    admission = planAdmission({
      sinkOk: true,
      auditRequired: auditRequired(env),
      leaseCompleting: true,
      policyWouldDeny: policyWouldDeny || envFlag(env, "AXIS_ADMISSION_REFUSE"),
      guardUnavailable,
      workspaceNotSeeded,
      requireApproval:
        requireApproval || envFlag(env, "AXIS_ADMISSION_REQUIRE_APPROVAL"),
      policyDigest,
      approver,
    });
  } else if (
    started?.ok &&
    !started.completed &&
    !started.completing &&
    typeof identity.rememberWallet === "function"
  ) {
    identity.rememberWallet({ lease_id: identity.lineage.lease_id });
  }

  if (leaseEnded && !admission) {
    authorityStoreOk = true;
    leaseRevoked = true;
    admission = planAdmission({ sinkOk: true, auditRequired: auditRequired(env), leaseRevoked: true, policyDigest, approver, evidence });
  }

  const brokered =
    !leaseEnded &&
    sinkOk &&
    !unknownLease &&
    !(started && !started.ok) &&
    !started?.completed &&
    !started?.completing
      ? commitRunAdmit(sink, {
        identity,
        seq,
        env,
        argvRedacted,
        trace,
        shareRequest,
        stateRoot,
        policyWouldDeny,
        guardUnavailable,
        workspaceNotSeeded,
        ...(dependencyNotActive ? { dependencyNotActive } : {}),
        requireApproval,
        policyDigest,
        approver,
        evidence,
        tools: authorityTools,
        rulesDigest,
        ...(binding ? { native: binding } : {}),
      })
    : null;

  if (brokered) {
    authorityStoreOk = brokered.authorityStoreOk;
    leaseRevoked = brokered.leaseRevoked;
    unknownLease = brokered.unknownLease === true;
    staleEpoch = brokered.staleEpoch === true;
    leaseExpired = brokered.leaseExpired === true;
    leaseCompleted = brokered.leaseCompleted === true;
    leaseCompleting = brokered.leaseCompleting === true;
    if (leaseExpired && identity?.lineage?.lease_id) {
      const auth = typeof sink.leases === "function" ? sink.leases() : null;
      const ids =
        typeof auth?.cone === "function"
          ? auth.cone(identity.lineage.lease_id)
          : [identity.lineage.lease_id];
      killInFlight(ids);
    }
    crossLeaseState = brokered.crossLeaseState;
    dependency = typeof brokered.dependencyNotActive === "string" ? brokered.dependencyNotActive : null;
    receipt = brokered.receipt;
    admission = brokered.admission;
  } else if (!admission) {
    ({
      authorityStoreOk,
      leaseRevoked,
      unknownLease = false,
      leaseExpired = false,
      leaseCompleted = false,
      leaseCompleting = false,
      staleEpoch = false,
    } = sinkOk
      ? renewOrDie({ sink, identity, seq, env })
      : { authorityStoreOk: false, leaseRevoked: false, unknownLease: false });

    if (shareRequest && sinkOk && authorityStoreOk && !leaseRevoked) {
      if (typeof sink?.declareEnvelope !== "function") {
        authorityStoreOk = false;
      } else {
        const declared = sink.declareEnvelope({
          writer_lease_id: identity.lineage.lease_id,
          name: shareRequest.name,
          audience: shareRequest.audience,
          sourceRelPath: shareRequest.sourceRelPath,
          stateRoot,
        });
        if (declared.code === ENVELOPE_CODE.store_unavailable) {
          authorityStoreOk = false;
        } else if (!declared.ok) {
          crossLeaseState = true;
        }
      }
    }
  }

  const cwd =
    stateRoot && identity?.lineage?.lease_id
      ? ensureLeaseWorkspace(stateRoot, identity.lineage.lease_id)
      : null;

  if (!admission) {
    admission = planAdmission({
      sinkOk: sinkOk && authorityStoreOk,
      auditRequired: auditRequired(env),
      policyWouldDeny: policyWouldDeny || envFlag(env, "AXIS_ADMISSION_REFUSE"),
      guardUnavailable,
      workspaceNotSeeded,
      requireApproval:
        requireApproval || envFlag(env, "AXIS_ADMISSION_REQUIRE_APPROVAL"),
      leaseRevoked,
      unknownLease,
      staleEpoch,
      leaseExpired,
      leaseCompleted,
      leaseCompleting,
      resumeUnresolved,
      conflictingIntent,
      principalMismatch,
      crossLeaseState,
      policyDigest,
      approver,
      evidence,
    });
  }

  if (admissionEngine) {
    admission = { ...admission, policyAdmission: { ...admission.policyAdmission, engine: admissionEngine } };
  }

  const emitBlocked = (classified, { publishScan = null, egressCause = null, mismatch = null, exportPath = null, lease = null } = {}) => {
    const event = buildToolCall({
      identity,
      seq,
      argvRedacted,
      decision: classified.decision,
      outcome: classified.outcome,
      sandboxHint: classified.sandbox_hint,
      blockReason: classified.block_reason,
      result: null,
      wallMs: Date.now() - enteredAt,
      trace,
      admission: admission.policyAdmission,
      // A push or export refused after its receipt has an intent row to join.
      commandId: receipt?.command_id,
      handleId: receipt?.handle_id,
      harness,
      toolName,
      publishScan,
      publishMismatch: mismatch,
      native: binding,
      dependency,
    });
    const durable = emitDurable({
      sqliteSink: sink,
      fallbackSink: fallback,
      event,
    });
    return {
      ran: false,
      admission,
      event,
      durable,
      receipt: null,
      ...(egressCause ? { egressCause } : {}),
      mcpText: blockedText(
        classified.block_reason,
        admission.policyAdmission.decision,
        admission.policyAdmission.engine,
        { candidates: started?.candidates, publishScan, egressCause, mismatch, exportPath, unseeded: workspaceNotSeeded, dependency, context: envelopeAndTaint(lease), withdrawal: admission.policyAdmission.withdrawal },
      ),
    };
  };

  if (!admission.run) {
    const classified = classifyToolCall({
      admitted: false,
      blockReason: admission.block_reason,
      result: null,
    });
    // A presented lease the start refused is not bound: its row says what it held.
    return emitBlocked(classified, { lease: started?.lease });
  }

  if (brokered && !receipt) {
    const classified = classifyToolCall({
      admitted: false,
      blockReason: admission.block_reason || "audit_unavailable",
      result: null,
    });
    return emitBlocked(classified);
  }

  if (receipt && typeof identity.rememberWallet === "function") {
    identity.rememberWallet(receipt);
  }

  const lease = leaseForEgress(sink, identity);
  const refuseEgress = (egressCause = null, exportPath = null) =>
    emitBlocked(
      classifyToolCall({
        admitted: false,
        blockReason: BLOCK_REASON.egress_refused,
        result: null,
      }),
      { egressCause, exportPath, lease },
    );
  const refuseMismatch = (mismatch) =>
    emitBlocked(
      classifyToolCall({
        admitted: false,
        blockReason: BLOCK_REASON.publish_mismatch,
        result: null,
      }),
      { mismatch, lease },
    );
  const refusePack = (reason, exportPath = null) =>
    emitBlocked(
      classifyToolCall({
        admitted: false,
        blockReason: reason,
        result: null,
      }),
      { exportPath, lease },
    );
  const refuseContent = (publishScan) => {
    const reason = BLOCK_REASON.publish_content;
    admission = {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: reason,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.refuse,
        reason,
        policy_digest: admission.policyAdmission?.policy_digest ?? null,
        approver: admission.policyAdmission?.approver ?? null,
        evidence: admission.policyAdmission?.evidence ?? [],
        engine: admission.policyAdmission?.engine,
      }),
    };
    return emitBlocked(
      classifyToolCall({
        admitted: false,
        blockReason: reason,
        result: null,
      }),
      { publishScan, lease },
    );
  };

  if (binding) {
    const held = receipt?.native;
    if (!held || held.tool_use_id !== binding.tool_use_id || held.command_sha256 !== binding.command_sha256 || held.argv_sha256 !== binding.argv_sha256) {
      return refusePack(BLOCK_REASON.receipt_unbound);
    }
    if (parseWorkspaceExport(command) || decideEgressHop(command, lease?.egress || []).action !== "axis") {
      return refuseEgress("native");
    }
  }

  const exportSpec = parseWorkspaceExport(command);
  if (exportSpec) {
    if (!lease?.lease_id) {
      return refuseEgress("cannot_export");
    }
    if (!canExportFromLease(lease)) {
      // Approved, a pending turn that asked for a lease that may export could
      // export: it is told to wait for its approver, not to ask in another turn.
      const held = identity.held;
      const approvalExports =
        held?.state === "pending" &&
        canExportFromLease({ lease_id: held.approval_id ?? "held", envelope: held.envelope, egress: held.egress ?? [] });
      return approvalExports ? refuseEgress("cannot_export") : refusePack(BLOCK_REASON.export_needs_development);
    }
    if (!cwd || !stateRoot || !receipt?.command_id) {
      return refuseEgress();
    }
    if (typeof syncLease !== "function") {
      return refuseEgress();
    }
    const synced = await syncLease(lease.lease_id);
    if (!synced || synced.ok === false) {
      if (
        synced?.reason === BLOCK_REASON.export_escape ||
        synced?.reason === BLOCK_REASON.export_symlink ||
        synced?.reason === BLOCK_REASON.export_too_many
      ) {
        return refusePack(synced.reason);
      }
      return refuseEgress();
    }
    const read = readExportFiles({
      workspace: cwd,
      paths: exportSpec.paths,
      skipped: synced.skipped,
    });
    if (!read.ok) {
      if (read.reason === BLOCK_REASON.export_symlink) {
        return refusePack(BLOCK_REASON.export_symlink, read.path);
      }
      if (read.reason === BLOCK_REASON.publish_content) {
        return refuseContent(read.scan);
      }
      return refuseEgress(Object.hasOwn(EXPORT_REFUSAL, read.reason) ? read.reason : null, read.path);
    }
    const campaign_id = identity.lineage.campaign_id || lease.lease_id;
    const intended = commitPublishExport(sink, {
      command_id: receipt.command_id,
      lease_id: lease.lease_id,
      campaign_id,
      paths: read.files.map((f) => f.path),
    });
    if (!intended.ok) {
      return refuseEgress();
    }
    const repoDir = publishRepoPath(stateRoot, env);
    const repoReady = ensurePublishRepo(repoDir, {});
    const copied = repoReady.ok
      ? writeExportFiles({ repoDir, files: read.files })
      : { ok: false, reason: repoReady.reason, copied: [] };
    if (!copied.ok) {
      return refuseEgress();
    }
    const recorded = freezePublishExport(sink, receipt.command_id, copied.copied);
    if (!recorded.ok) {
      return refuseEgress();
    }
    const listed = copied.copied.map((e) => e.path).join(" ");
    const result = {
      code: 0,
      stdout: `exported ${listed}`,
      stderr: "",
      stdoutRaw: `exported ${listed}`,
      stderrRaw: "",
    };
    const { decision, outcome, sandbox_hint, block_reason } = classifyToolCall({
      admitted: true,
      result,
      stderrRaw: "",
      stdoutRaw: result.stdout,
    });
    const event = buildToolCall({
      identity,
      seq,
      argvRedacted,
      decision,
      outcome,
      sandboxHint: sandbox_hint,
      blockReason: block_reason,
      result,
      trace,
      admission: admission.policyAdmission,
      wallMs: Date.now() - enteredAt,
      commandId: receipt?.command_id,
      handleId: receipt?.handle_id,
      toolName,
      publishScan: read.scan,
      content: toolContent(result, capture),
    });
    const durable = emitDurable({
      sqliteSink: sink,
      fallbackSink: fallback,
      event,
    });
    return {
      ran: true,
      admission,
      event,
      result,
      durable,
      receipt,
      mcpText: formatToolResult(result, { bodies: resultBodies, note: resultNote }),
    };
  }

  const hop = decideEgressHop(command, lease?.egress || []);
  if (hop.action === "refuse") {
    return refuseEgress(hop.reason === "parse" ? "parse" : lease?.egress?.length ? "no_push_egress" : "no_egress");
  }
  if (hop.action === "inject") {
    const dest = pushDestFor(publishDestFrom(lease, env), hop.parsed);
    const commandId = receipt?.command_id || `run:${identity.session}:${seq}`;
    const campaign_id = identity.lineage.campaign_id || lease?.lease_id;
    const repoDir = publishRepoPath(stateRoot, env);
    if (!lease || lease.envelope !== ENVELOPE.WriteCapable) {
      return refuseEgress("not_write_capable");
    }
    if (!dest.ok) {
      return refuseEgress("no_destination");
    }
    if (!approver) {
      // The approver service's decision on this lease, or GATEWAY_APPROVER in
      // dev (production removes it); AXIS_APPROVER is not this
      return refuseEgress("no_approver");
    }
    if (
      typeof sink?.campaignPublishExport !== "function" ||
      typeof sink?.publishGrant !== "function" ||
      !repoDir
    ) {
      return refuseEgress();
    }
    if (!argvMatchesGrant(hop.parsed, dest)) {
      return refuseMismatch("argv_dest");
    }
    const frozen = campaignPublishExport(sink, campaign_id, dest.repo);
    if (!frozen.ok) {
      if (frozen.reason === "multi_writer" || frozen.reason === "bad_manifest") {
        return refuseMismatch(frozen.reason);
      }
      return refuseEgress(frozen.reason === "no_export" ? "no_export" : null);
    }
    if (frozen.writer_lease_id === lease.lease_id) {
      return refuseMismatch("writer_is_publisher");
    }
    const verified = scanFrozenManifest(repoDir, frozen.manifest);
    if (!verified.ok) {
      if (verified.reason === BLOCK_REASON.publish_content) {
        return refuseContent(verified.scan);
      }
      return refuseMismatch("frozen_changed");
    }
    const handle = GIT_PUSH_DESCRIPTOR.credential_handle;
    const testSeam = Boolean(destFetch || egressForward);
    // Fetch only: the broker checks this run's frozen export and live writer.
    const fetchTicket = () =>
      resolveApplyTicket(handle, env, {
        issueTicket,
        testSeam,
        scope: { purpose: "fetch", command_id: commandId, campaign_id },
      });
    const fetchIssued = await fetchTicket();
    if (!fetchIssued.ok) {
      return refuseEgress(fetchIssued.reason === "no_proxy" || fetchIssued.reason === "no_ticket_sock" ? "no_credential" : null);
    }
    const proxyUrl = credentialProxyUrl(env) || undefined;
    const ticketSock = credentialTicketSock(env) || undefined;
    // A ticket ends with its git call; a new branch's base fetch asks for another.
    let unusedTicket = fetchIssued.ticket;
    const built = await buildPublishCommit({
      repoDir,
      dest,
      command_id: commandId,
      paths: frozen.manifest,
      fetchDest: async (ctx) => {
        let ticket = unusedTicket;
        unusedTicket = null;
        if (!ticket) {
          const again = await fetchTicket();
          if (!again.ok) return { code: 1, stdout: "", stderr: "no fetch ticket", stdoutRaw: "", stderrRaw: "no fetch ticket" };
          ticket = again.ticket;
        }
        return (destFetch || githubFetchRef)(ticket, { ...ctx, proxyUrl, ticketSock });
      },
      trailers: {
        "GAS-Command": commandId,
        "GAS-Publish-Lease": lease.lease_id,
        "GAS-Writer-Lease": frozen.writer_lease_id,
        "GAS-Campaign": campaign_id,
      },
    });
    if (!built.ok) {
      if (built.reason === "dest_not_file") return refuseMismatch("dest_not_file");
      return refuseEgress();
    }
    const mintedGrant = commitPublishGrant(sink, {
      command_id: commandId,
      publish_lease_id: lease.lease_id,
      writer_lease_id: frozen.writer_lease_id,
      campaign_id,
      repo: dest.repo,
      remote: dest.remote,
      ref: dest.ref,
      approval: "approved",
      named_approver: approver,
      manifest: frozen.manifest,
      commit_sha: built.sha,
      precondition: built.precondition || expectedOldFromParent(built.parent),
      frozen_at: frozen.frozen_at,
      ...GIT_PUSH_DESCRIPTOR,
      approval_latency_ms:
        frozen.frozen_at > 0
          ? Math.max(0, Math.round(Date.now() - frozen.frozen_at * 1000))
          : 0,
    });
    if (!mintedGrant.ok) {
      if (mintedGrant.withdrawal && (mintedGrant.reason === "row_withdrawn" || mintedGrant.reason === "writer_row_withdrawn")) {
        admission = {
          run: false,
          decision: "block",
          outcome: "not_run",
          block_reason: BLOCK_REASON.row_withdrawn,
          policyAdmission: buildPolicyAdmission({
            decision: ADMISSION_DECISION.refuse,
            reason: mintedGrant.reason,
            policy_digest: admission.policyAdmission?.policy_digest ?? null,
            approver: admission.policyAdmission?.approver ?? null,
            evidence: admission.policyAdmission?.evidence ?? [],
            withdrawal: mintedGrant.withdrawal,
          }),
        };
        return emitBlocked(classifyToolCall({ admitted: false, blockReason: BLOCK_REASON.row_withdrawn, result: null }), { lease });
      }
      if (isPublishLivenessReason(mintedGrant.reason)) {
        const reason = mintedGrant.reason;
        admission = {
          run: false,
          decision: "block",
          outcome: "not_run",
          block_reason: reason,
          policyAdmission: buildPolicyAdmission({
            decision: ADMISSION_DECISION.refuse,
            reason,
            policy_digest: admission.policyAdmission?.policy_digest ?? null,
            approver: admission.policyAdmission?.approver ?? null,
            evidence: admission.policyAdmission?.evidence ?? [],
          }),
        };
        return emitBlocked(
          classifyToolCall({
            admitted: false,
            blockReason: reason,
            result: null,
          }),
          { lease },
        );
      }
      return refuseEgress();
    }
    const grant = mintedGrant.grant || sink.publishGrant(commandId);
    const pushed = await pushGrantedSha({
      grant,
      publishLease: lease,
      dest,
      builtSha: built.sha,
      lease,
      audience: hop.audience,
      request_id: commandId,
      env,
      repoDir,
      egressForward,
      issueTicket,
      testSeam,
      consumeGrant: (id, receipt) => consumePublishGrant(sink, id, receipt),
    });
    if (!pushed.ok) {
      if (pushed.reason === "grant_mismatch") return refuseMismatch("grant_mismatch");
      return refuseEgress();
    }
    const result = pushed.result;
    const { decision, outcome, sandbox_hint, block_reason } = classifyToolCall({
      admitted: true,
      result,
      stderrRaw: result.stderrRaw || result.stderr || "",
      stdoutRaw: result.stdoutRaw || result.stdout || "",
    });
    const event = buildToolCall({
      identity,
      seq,
      argvRedacted,
      decision,
      outcome,
      sandboxHint: sandbox_hint,
      blockReason: block_reason,
      result,
      trace,
      admission: admission.policyAdmission,
      wallMs: Date.now() - enteredAt,
      commandId: receipt?.command_id,
      handleId: receipt?.handle_id,
      toolName,
      publishScan: verified.scan,
      content: toolContent(result, capture),
    });
    const durable = emitDurable({
      sqliteSink: sink,
      fallbackSink: fallback,
      event,
    });
    return {
      ran: true,
      admission,
      event,
      result,
      durable,
      receipt,
      // The commit GAS built and pushed, not the workspace's HEAD: open_pull_request takes this one.
      mcpText:
        formatToolResult(result, { bodies: resultBodies, note: resultNote }) +
        (result.code === 0 ? `\n[GAS pushed commit ${grant.commit_sha} to ${grant.ref} on ${grant.repo}.]` : ""),
    };
  }

  // Another call may taint the session, or an approver clear it, while this one runs.
  const ranUnder = envelopeAndTaint(lease);
  // The session sandbox's helper redeems the receipt with the broker before it execs.
  const ac = new AbortController();
  const tracked = identity?.lineage?.lease_id
    ? registerInFlight({
        lease_id: identity.lineage.lease_id,
        campaign_id: identity.lineage.campaign_id,
        kill: () => {
          try {
            ac.abort();
          } catch {
            /* already aborted */
          }
        },
      })
    : null;
  let result;
  try {
    result = await exec(command, { ...(cwd ? { cwd } : {}), receipt, signal: ac.signal, ...(timeoutMs ? { timeoutMs } : {}) });
  } finally {
    unregisterInFlight(tracked);
  }
  // Killed on expiry: host AXIS reports a plain non-zero exit for an abort.
  if (ac.signal.aborted && result && !result.timedOut) result = { ...result, timedOut: true };
  const { decision, outcome, sandbox_hint, block_reason } = classifyToolCall({
    admitted: true,
    result,
    stderrRaw: result.stderrRaw,
    stdoutRaw: result.stdoutRaw,
  });
  const event = buildToolCall({
    identity,
    seq,
    argvRedacted,
    decision,
    outcome,
    sandboxHint: sandbox_hint,
    blockReason: block_reason,
    result,
    trace,
    admission: admission.policyAdmission,
    wallMs: Date.now() - enteredAt,
    commandId: receipt?.command_id,
    handleId: receipt?.handle_id,
    harness,
    toolName,
    native: receipt?.native ?? null,
    content: toolContent(result, capture),
  });
  const durable = emitDurable({
    sqliteSink: sink,
    fallbackSink: fallback,
    event,
  });
  const outside =
    result?.code === 0 ? [] : outsidePaths(shell ?? command, result?.stderr, { workspace: cwd, leaseId: identity?.lineage?.lease_id });
  return {
    ran: true,
    admission,
    event,
    result,
    durable,
    receipt,
    outside,
    mcpText: failedRunText(formatToolResult(result, { bodies: resultBodies, note: resultNote }), result, { ...ranUnder, installTool }, outside),
  };
}

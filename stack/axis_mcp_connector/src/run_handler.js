// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One `run` tool call: admit, maybe exec, emit. Extracted from server.js so
// tests can inject a fake exec and prove AUDIT_REQUIRED never reaches AXIS.
//
// Broker commits STATE + authority chain + EVENTS intent, then returns a
// receipt. No receipt, no AXIS. Outcome axis.toolcall is a second EVENTS row
// joined by command_id. memSink tests without a ledger keep the old skip path.

import { redactCommand, formatToolResult } from "./axis.js";
import { buildToolCall } from "./sqlite_events.js";
import {
  auditRequired,
  envFlag,
  planAdmission,
  classifyToolCall,
} from "./disposition.js";
import { emitDurable } from "./fallback_sink.js";
import { commitRunAdmit } from "./broker.js";
import { LEASE_CODE, LEASE_OP } from "../../shared/lease_authority.js";
import {
  ENVELOPE_CODE,
  ensureLeaseWorkspace,
} from "../../shared/state_namespace.js";

const BLOCKED_AUDIT =
  "[blocked] audit sink unavailable (AUDIT_REQUIRED=1); command was not run";
const BLOCKED_POLICY = "[blocked] admission refused; command was not run";
const BLOCKED_APPROVAL =
  "[blocked] admission requires approval; command was not run";

function blockedText(blockReason, admissionDecision) {
  if (blockReason === "policy" && admissionDecision === "require_approval") {
    return BLOCKED_APPROVAL;
  }
  if (
    blockReason === "policy" ||
    blockReason === "lease_revoked" ||
    blockReason === "stale_epoch" ||
    blockReason === "cross_lease_state"
  ) {
    return BLOCKED_POLICY;
  }
  return BLOCKED_AUDIT;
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
  const parent_lease_id = identity.lineage.parent_lease_id ?? null;
  const mint = applyLease(sink, {
    command_id: env.AXIS_LEASE_MINT_COMMAND_ID || `mint:${lease_id}`,
    op: LEASE_OP.mint,
    lease_id,
    parent_lease_id,
  });
  if (mint === null) {
    return { authorityStoreOk: true, leaseRevoked: false };
  }
  if (storeDown(mint)) {
    return { authorityStoreOk: false, leaseRevoked: false };
  }
  if (!mint.ok) {
    return { authorityStoreOk: true, leaseRevoked: true };
  }
  const renew = applyLease(sink, {
    command_id: env.AXIS_LEASE_RENEW_COMMAND_ID || `renew:${identity.session}:${seq}`,
    op: LEASE_OP.renew,
    lease_id,
    expected_epoch: identity.lineage.lease_epoch,
  });
  if (storeDown(renew)) {
    return { authorityStoreOk: false, leaseRevoked: false };
  }
  if (!renew.ok) {
    return { authorityStoreOk: true, leaseRevoked: true };
  }
  identity.lineage.lease_epoch = renew.lease.lease_epoch;
  return { authorityStoreOk: true, leaseRevoked: false };
}

/**
 * @param {{
 *   command: string,
 *   identity: object,
 *   seq: number,
 *   trace?: object | null,
 *   sink: { ok: () => boolean, emit?: Function },
 *   fallback: object,
 *   exec: (command: string, ctx?: { cwd?: string }) => Promise<object>,
 *   env?: NodeJS.ProcessEnv,
 *   policyWouldDeny?: boolean,
 *   guardUnavailable?: boolean,
 *   requireApproval?: boolean,
 *   policyDigest?: string | null,
 *   approver?: string | null,
 *   stateRoot?: string | null,
 *   shareRequest?: { name: string, audience: string[], sourceRelPath?: string } | null,
 * }} args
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
  requireApproval = false,
  policyDigest = null,
  approver = null,
  stateRoot = null,
  shareRequest = null,
}) {
  const argvRedacted = ["bash", "-c", redactCommand(command)];
  const sinkOk = Boolean(sink?.ok?.());
  let receipt = null;
  let authorityStoreOk;
  let leaseRevoked;
  let staleEpoch = false;
  let crossLeaseState = false;
  let admission = null;

  const brokered = sinkOk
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
        requireApproval,
        policyDigest,
        approver,
      })
    : null;

  if (brokered) {
    authorityStoreOk = brokered.authorityStoreOk;
    leaseRevoked = brokered.leaseRevoked;
    staleEpoch = brokered.staleEpoch === true;
    crossLeaseState = brokered.crossLeaseState;
    receipt = brokered.receipt;
    admission = brokered.admission;
  } else {
    ({ authorityStoreOk, leaseRevoked } = sinkOk
      ? renewOrDie({ sink, identity, seq, env })
      : { authorityStoreOk: false, leaseRevoked: false });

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
      requireApproval:
        requireApproval || envFlag(env, "AXIS_ADMISSION_REQUIRE_APPROVAL"),
      leaseRevoked,
      staleEpoch,
      crossLeaseState,
      policyDigest,
      approver,
    });
  }

  const emitBlocked = (classified) => {
    const event = buildToolCall({
      identity,
      seq,
      argvRedacted,
      decision: classified.decision,
      outcome: classified.outcome,
      sandboxHint: classified.sandbox_hint,
      blockReason: classified.block_reason,
      result: null,
      trace,
      admission: admission.policyAdmission,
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
      mcpText: blockedText(
        classified.block_reason,
        admission.policyAdmission.decision,
      ),
    };
  };

  if (!admission.run) {
    const classified = classifyToolCall({
      admitted: false,
      blockReason: admission.block_reason,
      result: null,
    });
    return emitBlocked(classified);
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

  const result = await exec(command, cwd ? { cwd } : {});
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
    commandId: receipt?.command_id,
    handleId: receipt?.handle_id,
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
    mcpText: formatToolResult(result),
  };
}

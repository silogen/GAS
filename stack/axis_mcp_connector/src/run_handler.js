// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One `run` tool call: admit, maybe exec, emit. Extracted from server.js so
// tests can inject a fake exec and prove AUDIT_REQUIRED never reaches AXIS.
//
// D2 classification only. No lease mint/renew/REVOKED (that is D3). Lineage
// ids come from SessionIdentity (D1).

import { redactCommand, formatToolResult } from "./axis.js";
import { buildToolCall } from "./sqlite_events.js";
import {
  auditRequired,
  envFlag,
  planAdmission,
  classifyToolCall,
} from "./disposition.js";
import { emitDurable } from "./fallback_sink.js";

const BLOCKED_AUDIT =
  "[blocked] audit sink unavailable (AUDIT_REQUIRED=1); command was not run";
const BLOCKED_POLICY = "[blocked] admission refused; command was not run";
const BLOCKED_APPROVAL =
  "[blocked] admission requires approval; command was not run";

function blockedText(blockReason, admissionDecision) {
  if (blockReason === "policy" && admissionDecision === "require_approval") {
    return BLOCKED_APPROVAL;
  }
  if (blockReason === "policy" || blockReason === "lease_revoked") {
    return BLOCKED_POLICY;
  }
  return BLOCKED_AUDIT;
}

/**
 * @param {{
 *   command: string,
 *   identity: object,
 *   seq: number,
 *   trace?: object | null,
 *   sink: { ok: () => boolean, emit?: Function },
 *   fallback: object,
 *   exec: (command: string) => Promise<object>,
 *   env?: NodeJS.ProcessEnv,
 *   policyWouldDeny?: boolean,
 *   guardUnavailable?: boolean,
 *   requireApproval?: boolean,
 *   policyDigest?: string | null,
 *   approver?: string | null,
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
}) {
  const argvRedacted = ["bash", "-c", redactCommand(command)];
  const admission = planAdmission({
    sinkOk: Boolean(sink?.ok?.()),
    auditRequired: auditRequired(env),
    policyWouldDeny: policyWouldDeny || envFlag(env, "AXIS_ADMISSION_REFUSE"),
    guardUnavailable,
    requireApproval:
      requireApproval || envFlag(env, "AXIS_ADMISSION_REQUIRE_APPROVAL"),
    policyDigest,
    approver,
  });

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

  const result = await exec(command);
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
    mcpText: formatToolResult(result),
  };
}

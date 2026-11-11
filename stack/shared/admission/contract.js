// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The admission engine contract.
//
// An admission engine judges one tool call before it runs. It does not run
// anything and it does not enforce anything: the connector decides what a
// verdict does, through planAdmission() in disposition.js, and AXIS remains
// the only thing that constrains what an admitted command can touch.
//
// REQUIRED BEHAVIOUR
//
//   evaluate(call) -> Promise<Verdict>
//       NEVER rejects, for any input. Bounded by the engine's own timeout: a
//       slow or dead backend yields a verdict with reachable=false, not a
//       hanging tool call.
//
//   health() -> { ok, target, lastError }
//       ok=false once the engine has failed to produce a real verdict.
//
//   close() -> Promise    Idempotent.
//
//   call    = { tool, input, command, argvRedacted, cwd, identity, trace, toolUseId, lineage }
//             `tool` is "run", or for one of the gateway's file tools the
//             Claude Code tool it stands for (Read, Write, Edit, Glob, Grep),
//             with `input` its arguments in that tool's shape (null for run).
//             `command` is the raw command, for a file tool the shell command
//             that does the same: an engine has to see what it judges. It
//             must not echo it back. `toolUseId` is the harness's id for the
//             call, or null. `lineage` is { campaign_id, lease_id,
//             parent_session } of the lease the call runs under, with the
//             session that started a subagent's session (null on a top-level
//             session), or null: attribution, as the trace is.
//   Verdict = { decision: admit | refuse | require_approval,
//               reachable: boolean,
//               reason: string | null,
//               policyDigest: string | null,
//               engine: { name, version, mode, severity, ruleIds, latencyMs,
//                         evaluationId?, agentIdentityId?, agentInstanceId? },
//               engines? }
//             evaluationId is the engine's own id for the judgement, for an
//             engine that keeps an audit record of its own; agentIdentityId
//             and agentInstanceId are the ids it derived for the agent and its
//             session instance (DefenseClaw's agt- and ais-), for one that
//             derives them. `engines` is each engine's own verdict, on the
//             verdict of several engines judging together (combined.js).
//
// A verdict is the engine's judgement, independent of enforcement: an engine
// running in observe mode still says "refuse" when it would refuse. Whether
// that stops the call is the caller's decision (admissionPlanInputs below).
//
// PRIVACY. A verdict is persisted in the audit record. It carries rule ids and
// severities, never the matched text: the command may hold a secret, and only
// the redacted argv is ever recorded.

export const ADMISSION_DECISIONS = Object.freeze(["admit", "refuse", "require_approval"]);
export const ADMISSION_MODES = Object.freeze(["observe", "enforce"]);
export const SEVERITIES = Object.freeze(["NONE", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]);

/** The call handed to an engine. */
export function buildAdmissionCall({ tool = "run", input = null, command, argvRedacted, cwd, identity, trace, toolUseId, lineage }) {
  return {
    tool,
    input: input ?? null,
    command,
    argvRedacted,
    cwd: cwd ?? null,
    identity: identity ?? null,
    trace: trace ?? null,
    toolUseId: toolUseId ?? null,
    lineage: lineage ?? null,
  };
}

/** A verdict for an engine that could not judge the call. The decision is
 *  admit because the engine has no opinion; the caller turns reachable=false
 *  into guard_unavailable when it enforces. */
export function unreachableVerdict({ name, version = null, mode, reason, latencyMs = 0 }) {
  return {
    decision: "admit",
    reachable: false,
    reason: reason || "admission engine unavailable",
    policyDigest: null,
    engine: { name, version, mode, severity: "NONE", ruleIds: [], latencyMs },
  };
}

/** Validate a verdict against the contract. Returns problems; empty is valid. */
export function validateVerdict(v) {
  const problems = [];
  if (!v || typeof v !== "object") return ["verdict is not an object"];
  if (!ADMISSION_DECISIONS.includes(v.decision)) {
    problems.push(`decision must be one of ${ADMISSION_DECISIONS.join("|")}, got ${v.decision}`);
  }
  if (typeof v.reachable !== "boolean") problems.push("reachable must be a boolean");
  if (v.reason !== null && typeof v.reason !== "string") problems.push("reason must be a string or null");
  if (v.policyDigest !== null && typeof v.policyDigest !== "string") {
    problems.push("policyDigest must be a string or null");
  }
  if (v.reachable === false && !v.reason) problems.push("an unreachable verdict must say why");
  const e = v.engine;
  if (!e || typeof e !== "object") {
    problems.push("engine block is required");
    return problems;
  }
  if (typeof e.name !== "string" || !e.name) problems.push("engine.name must be a non-empty string");
  if (!ADMISSION_MODES.includes(e.mode)) problems.push(`engine.mode must be observe|enforce, got ${e.mode}`);
  if (!SEVERITIES.includes(e.severity)) problems.push(`engine.severity must be one of ${SEVERITIES.join("|")}`);
  if (!Array.isArray(e.ruleIds) || !e.ruleIds.every((r) => typeof r === "string")) {
    problems.push("engine.ruleIds must be an array of strings");
  }
  if (typeof e.latencyMs !== "number" || !Number.isFinite(e.latencyMs) || e.latencyMs < 0) {
    problems.push("engine.latencyMs must be a finite non-negative number");
  }
  for (const key of ["evaluationId", "agentIdentityId", "agentInstanceId"]) {
    if (e[key] !== undefined && e[key] !== null && typeof e[key] !== "string") {
      problems.push(`engine.${key} must be a string when present`);
    }
  }
  if (v.engines !== undefined && (!Array.isArray(v.engines) || v.engines.some((m) => validateVerdict(m).length))) {
    problems.push("engines must be an array of valid verdicts when present");
  }
  return problems;
}

/** Turn a verdict into planAdmission()'s inputs under an enforcement mode.
 *
 *  enforce: refuse -> policyWouldDeny, require_approval -> requireApproval,
 *           unreachable -> guardUnavailable. planAdmission applies precedence.
 *  observe: nothing blocks; the verdict is only recorded. */
export function admissionPlanInputs(verdict, { mode }) {
  const inputs = {
    policyWouldDeny: false,
    requireApproval: false,
    guardUnavailable: false,
    policyDigest: null,
  };
  if (mode !== "enforce" || !verdict) return inputs;
  if (verdict.reachable === false) inputs.guardUnavailable = true;
  else if (verdict.decision === "refuse") inputs.policyWouldDeny = true;
  else if (verdict.decision === "require_approval") inputs.requireApproval = true;
  // admission.policy_digest names what a refusal was keyed on; it is null on admit.
  if (inputs.policyWouldDeny || inputs.requireApproval) inputs.policyDigest = verdict.policyDigest ?? null;
  return inputs;
}

/** Ask an engine about one call, as the connector's handleRun takes it: the
 *  planAdmission inputs the verdict implies under `mode`, and the engine's
 *  record of the call. */
export async function judgeCall(engine, mode, call) {
  const verdict = await engine.evaluate(call);
  return { ...admissionPlanInputs(verdict, { mode }), admissionEngine: engineBlock(verdict, { mode }) };
}

/** The `admission.engine` block recorded on axis.toolcall, in the event's
 *  snake_case. `name` is the engine that judged, or the engines joined with
 *  "+"; `verdict` is what it judged; `would_block` is whether enforcing it
 *  would have stopped the call; `mode` is whether it did; `policy_digest` is
 *  the policy that judged, on every verdict, admit included; `engines` is
 *  each engine's own block when several judged together. */
export function engineBlock(verdict, { mode }) {
  const e = verdict.engine;
  return {
    name: e.name,
    version: e.version ?? null,
    policy_digest: verdict.policyDigest ?? null,
    mode,
    verdict: verdict.decision,
    reason: verdict.reason,
    reachable: verdict.reachable,
    severity: e.severity,
    rule_ids: [...e.ruleIds],
    would_block: !verdict.reachable || verdict.decision !== "admit",
    latency_ms: Math.round(e.latencyMs * 1000) / 1000,
    ...(e.evaluationId ? { evaluation_id: e.evaluationId } : {}),
    ...(e.agentIdentityId ? { agent_identity_id: e.agentIdentityId } : {}),
    ...(e.agentInstanceId ? { agent_instance_id: e.agentInstanceId } : {}),
    ...(verdict.engines ? { engines: verdict.engines.map((v) => engineBlock(v, { mode })) } : {}),
  };
}

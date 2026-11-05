// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Several admission engines as one: the connector's policy check when
// GAS_POLICY_ENGINES names more than one engine, as its default does
// (DefenseClaw and the AMD rules).
//
// Every engine judges every call, at the same time, and the strictest answer
// decides: a refusal from any engine refuses the call, a hold from any holds
// it, and the call is admitted only when every engine admits it. The engines
// read a command differently (the AMD rules match its text, DefenseClaw proves
// its rules over its own parse of it), so each refuses commands the other
// admits, and no engine's admit can overrule another's refusal.
//
// An engine that gives no verdict fails the check closed, unless another
// engine refused the call: a refusal stands on its own, but an admit or a hold
// means nothing without every engine's answer.
//
// What is recorded. engine.name joins the engines' names with "+". The rule
// ids, the severity, the evaluation id and the agent and instance ids
// (DefenseClaw's agt- and ais-) are every engine's together, and each
// engine's own verdict is kept in `engines`, in the order the setting lists
// them. The policy digest is the SHA-256 of every engine's digest, so it
// changes when either policy does; it is null when an engine cannot name its
// policy, whose own digest each engine's verdict still carries.

import { createHash } from "node:crypto";

import { ADMISSION_MODES, SEVERITIES } from "./contract.js";

const rank = (severity) => SEVERITIES.indexOf(severity);

/** One digest for the policies that judged together, or null when an engine
 *  could not name its own. */
function combinedDigest(verdicts) {
  if (verdicts.some((v) => !v.policyDigest)) return null;
  const h = createHash("sha256");
  for (const v of verdicts) h.update(`${v.engine.name}\0${v.policyDigest}\n`);
  return `sha256:${h.digest("hex")}`;
}

/** The verdict of several engines' verdicts on one call: the strictest, and
 *  unreachable when an engine gave no answer and none refused. */
export function combineVerdicts(verdicts, { mode, latencyMs }) {
  const refused = verdicts.find((v) => v.reachable && v.decision === "refuse");
  const silent = verdicts.find((v) => !v.reachable);
  const held = verdicts.find((v) => v.reachable && v.decision === "require_approval");
  const deciding = refused ?? silent ?? held ?? null;
  const evaluationId = verdicts.find((v) => v.engine.evaluationId)?.engine.evaluationId;
  const agentIdentityId = verdicts.find((v) => v.engine.agentIdentityId)?.engine.agentIdentityId;
  const agentInstanceId = verdicts.find((v) => v.engine.agentInstanceId)?.engine.agentInstanceId;
  return {
    decision: refused ? "refuse" : !silent && held ? "require_approval" : "admit",
    reachable: Boolean(refused) || !silent,
    reason: deciding?.reason ?? null,
    policyDigest: combinedDigest(verdicts),
    engine: {
      name: verdicts.map((v) => v.engine.name).join("+"),
      version: null,
      mode,
      severity: verdicts.reduce((s, v) => (rank(v.engine.severity) > rank(s) ? v.engine.severity : s), "NONE"),
      ruleIds: [...new Set(verdicts.flatMap((v) => v.engine.ruleIds))],
      latencyMs,
      ...(evaluationId ? { evaluationId } : {}),
      ...(agentIdentityId ? { agentIdentityId } : {}),
      ...(agentInstanceId ? { agentInstanceId } : {}),
    },
    engines: verdicts,
  };
}

export class CombinedAdmission {
  #engines;
  #mode;

  /**
   * @param {{ engines: object[], mode: "observe"|"enforce" }} opts
   *   `engines`, at least two, in the order their verdicts are recorded.
   */
  constructor({ engines, mode }) {
    if (!ADMISSION_MODES.includes(mode)) throw new Error(`admission mode must be observe|enforce, got ${mode}`);
    if (!Array.isArray(engines) || engines.length < 2) throw new Error("a combined check needs at least two engines");
    this.#engines = [...engines];
    this.#mode = mode;
  }

  async evaluate(call) {
    const started = performance.now();
    const verdicts = await Promise.all(this.#engines.map((e) => e.evaluate(call)));
    return combineVerdicts(verdicts, { mode: this.#mode, latencyMs: performance.now() - started });
  }

  health() {
    const all = this.#engines.map((e) => e.health());
    return {
      ok: all.every((h) => h.ok),
      target: all.map((h) => h.target).join(" + "),
      lastError: all.map((h) => h.lastError).filter(Boolean).join("; ") || null,
    };
  }

  async close() {
    await Promise.all(this.#engines.map((e) => e.close()));
  }
}

// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { createHash } from "node:crypto";

// Admission vs outcome for axis.toolcall (schema_version 1.2).
//
// axis.toolcall.decision  = admitted to execution (allow | block)
// admission.decision      = pre-exec policy object (admit | refuse | require_approval)
//                           a NEW field — never decision=deny on the execution record
// block_reason            = null on allow; on block one of:
//                           policy | audit_unavailable | ledger_state_mismatch |
//                           guard_unavailable | rules_mismatch | workspace_not_seeded |
//                           conflicting_intent | principal_mismatch | row_withdrawn |
//                           lease_revoked | dependency_not_active |
//                           dependency_limit | authority_changed | lease_expired |
//                           lease_completed | lease_completing | unknown_lease |
//                           resume_unresolved |
//                           stale_epoch | cross_lease_state | writer_lease_revoked |
//                           writer_ancestor_revoked | writer_walk_truncated |
//                           writer_lease_stale_epoch | egress_refused |
//                           publish_mismatch | export_escape | export_symlink |
//                           export_too_many | export_needs_development |
//                           receipt_unbound
// outcome                 = what happened in the box (not_run iff it never ran)
//
// Joint invariant (normative; asserted in tests):
//   allow  ⇒  outcome ≠ not_run  ∧  block_reason = null
//   block  ⇔  outcome = not_run  ∧  block_reason ≠ null
//
// Precedence when more than one block cause is true:
//   audit_unavailable > ledger_state_mismatch > guard_unavailable > rules_mismatch >
//   conflicting_intent > principal_mismatch > row_withdrawn > authority_changed > lease_revoked > dependency_not_active >
//   dependency_limit > lease_expired > lease_completed > lease_completing >
//   unknown_lease >
//   resume_unresolved > stale_epoch > cross_lease_state > workspace_not_seeded >
//   require_approval > policy
//   If the audit sink is down, any in-memory policy/guard/lease opinion is
//   untrustworthy — label the bail, not the would-have-denied. admission.decision
//   is then admit (not refuse): a Judge must not treat infra failure as a policy stop.
// ledger_state_mismatch is the same class: the lease row this call would act
// on disagrees with the authority log (authority_log.js), so nothing it says
// about revoked, epoch or envelope can be believed.
//
// Never emit decision=deny. Never emit decision=error (1.1 mixed field).
// Skill load/promote (E8, not emitted) reuses admission.decision and
// admission.reason skill_unsigned | skill_quarantined | skill_tombstoned.
// lease_revoked is D3: next renew refused. Server passes it when the lease
// graph says so. Store down is never lease_revoked.
// dependency_not_active: the lease itself is live, but a lease whose work it
// received (a staging bring-up, broker/checks.js dependencyStanding) was
// stopped, not ended with its turn. Not retryable within the turn.
// dependency_limit: none was found stopped, but its work reaches more leases
// than a check walks (lease_authority.js MAX_DEPENDENCIES).
// row_withdrawn: an operator withdrew the catalog row the lease, or one above
// it, was minted under (gas-approve withdraw-row), for every session at once.
// admission.withdrawal names the row, the withdrawal and the lease it ended.
// Terminal: the lease never runs again, and is not admitted again under the
// row while the withdrawal is in force.
// principal_mismatch is a presented lease of work this session may not take up:
// its root's owner the kernel named, and the session does not act as that uid,
// or (a session the kernel named) an asserted owner of another name.
// unknown_lease is start/lookup miss: presented id is not in STATE. Not a mint.
// Never upsert. Never honor a caller UUID as new work.
// stale_epoch is G2 fencing: last-granted expected_epoch ≠ this node's ledger
// epoch. Parent revoke is lease_revoked, not stale_epoch.
// cross_lease_state is M1: gateway-mediated undeclared share. AXIS Landlock
// making a path unopenable stays allow + command_error/sandbox_error.
// egress_refused is a git-push hop that is not eligible (parse, audience,
// WriteCapable, dest, approver, named export, ledger). AXIS never sees it.
// publish_mismatch is the grant path: argv dest, frozen manifest, writer vs
// Publish lease, or SHA does not match. Durable event; never a silent deny.
// export_escape is the pack walk: the walk itself would leave the lease
// (`..`, absolute, mount EXDEV). export_symlink is freeze: a named export
// path is a symlink or crosses a recorded pack skip. The packer skips links
// (never follows) so session-end still gets the rest of the tree.
// workspace_not_seeded is the turn's lease without the work's latest files:
// they are behind a sandbox that has not handed them back (workspace_seed.js).
// An approval would be asked for a call that cannot run, so it comes first.
// export_too_many is the inode cap. These are not a generic tar failure.
// export_needs_development is an export from a lease that may not export: one
// that can push (Publish) or only reads. Only a turn that writes and cannot
// push exports, so an approval of this turn would not let it. A pending turn
// whose approved lease could export is egress_refused instead, and is told
// to wait for its approver.
// receipt_unbound is a native Bash call (GAS_NATIVE_FILE_TOOLS=staged) whose
// admission came back without a receipt bound to its tool_use_id and argv:
// no ledger, or a broker that does not bind. AXIS never ran.
// writer_lease_revoked / writer_ancestor_revoked / writer_walk_truncated are
// grant-mint liveness: the authority behind the freeze bytes, not the caller.
// writer_lease_stale_epoch is reserved (retryable); freeze does not yet carry
// epoch so it is not produced in this patch. Unmapped reasons are terminal.
// admission.evidence[] cites harness/skill/policy/retrieve/… digests the gate
// used. Filled kinds today: policy, envelope, chokepoint, harness when those
// sources exist, memory on every admission (the project memory in force), and
// ingress for each tool result that tainted the session
// (shared/ingress.js). skill / retrieve / parent_skill / attach / base_model
// stay unused until a skill store exists. Not a third identity namespace. Not ground truth.

export const BLOCK_REASON = {
  policy: "policy",
  audit_unavailable: "audit_unavailable",
  ledger_state_mismatch: "ledger_state_mismatch",
  guard_unavailable: "guard_unavailable",
  rules_mismatch: "rules_mismatch",
  workspace_not_seeded: "workspace_not_seeded",
  conflicting_intent: "conflicting_intent",
  principal_mismatch: "principal_mismatch",
  row_withdrawn: "row_withdrawn",
  lease_revoked: "lease_revoked",
  dependency_not_active: "dependency_not_active",
  dependency_limit: "dependency_limit",
  authority_changed: "authority_changed",
  lease_expired: "lease_expired",
  lease_completed: "lease_completed",
  lease_completing: "lease_completing",
  unknown_lease: "unknown_lease",
  resume_unresolved: "resume_unresolved",
  stale_epoch: "stale_epoch",
  cross_lease_state: "cross_lease_state",
  writer_lease_revoked: "writer_lease_revoked",
  writer_ancestor_revoked: "writer_ancestor_revoked",
  writer_walk_truncated: "writer_walk_truncated",
  writer_lease_stale_epoch: "writer_lease_stale_epoch",
  egress_refused: "egress_refused",
  publish_mismatch: "publish_mismatch",
  publish_content: "publish_content",
  export_escape: "export_escape",
  export_symlink: "export_symlink",
  export_too_many: "export_too_many",
  export_needs_development: "export_needs_development",
  receipt_unbound: "receipt_unbound",
};

/** Retryability is a partition over reasons. Unmapped ⇒ terminal. */
const RETRYABLE_REASONS = new Set([
  BLOCK_REASON.stale_epoch,
  BLOCK_REASON.writer_lease_stale_epoch,
]);

export function reasonIsRetryable(reason) {
  return RETRYABLE_REASONS.has(reason);
}

export function isPublishLivenessReason(reason) {
  return (
    reason === BLOCK_REASON.lease_revoked ||
    reason === BLOCK_REASON.dependency_not_active ||
    reason === BLOCK_REASON.dependency_limit ||
    reason === BLOCK_REASON.lease_expired ||
    reason === BLOCK_REASON.writer_lease_revoked ||
    reason === BLOCK_REASON.writer_ancestor_revoked ||
    reason === BLOCK_REASON.writer_walk_truncated ||
    reason === BLOCK_REASON.writer_lease_stale_epoch
  );
}

export const STANDING_INTENT_KEYS = ["AXIS_NEW_WORK", "AXIS_COMPLETE"];

/** Strip per-invocation intent flags from standing connector env. Mutates `env`. */
export function stripStandingIntentFlags(env) {
  if (!env) return [];
  const stripped = [];
  for (const k of STANDING_INTENT_KEYS) {
    if (envFlag(env, k)) {
      stripped.push(k);
      delete env[k];
    }
  }
  return stripped;
}

export const ADMISSION_DECISION = {
  admit: "admit",
  refuse: "refuse",
  require_approval: "require_approval",
};

/** Citations the gate actually used. Open set — add kinds, do not overload.
 *  Filling a kind does not bump schema. Not "ground truth". */
export const EVIDENCE_KIND = {
  harness: "harness",
  skill: "skill",
  policy: "policy",
  retrieve: "retrieve",
  envelope: "envelope",
  chokepoint: "chokepoint",
  parent_skill: "parent_skill",
  attach: "attach",
  base_model: "base_model",
  ingress: "ingress",
  memory: "memory",
  plan: "plan",
  developer_skill: "developer_skill",
};

export function digestOf(value) {
  if (value == null || value === "") return null;
  const s = typeof value === "string" ? value : JSON.stringify(value);
  return `sha256:${createHash("sha256").update(s).digest("hex")}`;
}

/** Citations we can back from the live admit path. Omit kinds with no source,
 *  except `memory`, which every admission cites (shared/harness_launch.js
 *  memoryEvidence): a digest, or null with the reason, so a record without it
 *  is one written before the field existed. `ingress` is the digests of the
 *  tool results that tainted the session; the newest 16 are cited. `skill` is
 *  GAS's skill set, only when the launch had GAS_SKILLS on; `developer_skill`
 *  the developer's own, only when it had GAS_DEVELOPER_SKILLS on. Do not
 *  invent retrieve / attach / base_model. */
export function citeAdmissionEvidence({
  policyDigest = null,
  envelope = null,
  chokepoint = null,
  harness = null,
  memory = { digest: null, reason: "no_launch_record" },
  plan = null,
  skills = null,
  developerSkills = null,
  ingress = [],
} = {}) {
  const out = [];
  const policy = typeof policyDigest === "string" && policyDigest.trim() ? policyDigest.trim() : null;
  if (policy) out.push({ kind: EVIDENCE_KIND.policy, digest: policy });
  if (envelope) out.push({ kind: EVIDENCE_KIND.envelope, digest: digestOf(String(envelope)) });
  if (chokepoint) out.push({ kind: EVIDENCE_KIND.chokepoint, digest: digestOf(String(chokepoint)) });
  const client = harness?.client;
  const name = typeof client === "string" ? client : client?.name;
  const version =
    (typeof client === "object" && client ? client.version : null) || harness?.client_version || null;
  if (name) {
    out.push({
      kind: EVIDENCE_KIND.harness,
      digest: digestOf(version ? `${name}@${version}` : String(name)),
    });
  }
  const cited = { kind: EVIDENCE_KIND.memory, digest: typeof memory?.digest === "string" ? memory.digest : null };
  if (memory?.reason) cited.reason = String(memory.reason);
  out.push(cited);
  // The approved plan the acting lease was minted for (an execution lease only).
  if (typeof plan === "string" && plan) out.push({ kind: EVIDENCE_KIND.plan, digest: plan });
  // GAS's skill set, when the launch had GAS_SKILLS on (shared/harness_launch.js skillsEvidence).
  if (skills) {
    const skill = { kind: EVIDENCE_KIND.skill, digest: typeof skills.digest === "string" ? skills.digest : null };
    if (skills.reason) skill.reason = String(skills.reason);
    out.push(skill);
  }
  if (developerSkills) {
    const own = { kind: EVIDENCE_KIND.developer_skill, digest: typeof developerSkills.digest === "string" ? developerSkills.digest : null };
    if (developerSkills.reason) own.reason = String(developerSkills.reason);
    out.push(own);
  }
  for (const digest of Array.isArray(ingress) ? ingress.slice(-16) : []) {
    if (typeof digest === "string" && digest) out.push({ kind: EVIDENCE_KIND.ingress, digest });
  }
  return out;
}

const BLOCK_REASONS = new Set(Object.values(BLOCK_REASON));
const ADMISSION_DECISIONS = new Set(Object.values(ADMISSION_DECISION));
const EVIDENCE_KINDS = new Set(Object.values(EVIDENCE_KIND));
const ALLOW_OUTCOMES = new Set([
  "ok",
  "command_error",
  "sandbox_error",
  "timeout",
]);

export function auditRequired(env = process.env) {
  const v = env.AUDIT_REQUIRED;
  return v === "1" || v === "true";
}

export function envFlag(env, key) {
  const v = env?.[key];
  return v === "1" || v === "true";
}

function normalizeEvidence(evidence) {
  if (evidence == null) return [];
  if (!Array.isArray(evidence)) {
    throw new Error("admission.evidence must be an array");
  }
  return evidence.map((item, i) => {
    if (!item || typeof item !== "object") {
      throw new Error(`admission.evidence[${i}] must be {kind, digest}`);
    }
    const kind = item.kind;
    const digest = item.digest ?? null;
    if (!EVIDENCE_KINDS.has(kind)) {
      throw new Error(`admission.evidence.kind must be ${[...EVIDENCE_KINDS].join("|")}, got ${kind}`);
    }
    if (digest != null && typeof digest !== "string") {
      throw new Error(`admission.evidence[${i}].digest must be string or null`);
    }
    // Why a citation has no digest, or what its digest stands for (memory: the state when none was passed).
    return typeof item.reason === "string" && item.reason ? { kind, digest, reason: item.reason.slice(0, 64) } : { kind, digest };
  });
}

/**
 * Pre-execution policy object. Written once, before AXIS runs, by the admitting
 * component — not inferred from exit codes.
 * `evidence` is the citation list for this gate (admit and refuse).
 * `engine` is the admission engine's own record when one judged the call
 * (shared/admission/contract.js engineBlock); absent when none is configured.
 * `withdrawal`, on a row_withdrawn refusal only, names the withdrawn row.
 */
export function buildPolicyAdmission({
  decision,
  reason = null,
  policy_digest = null,
  approver = null,
  evidence = [],
  engine,
  withdrawal = null,
}) {
  if (!ADMISSION_DECISIONS.has(decision)) {
    throw new Error(
      `admission.decision must be admit|refuse|require_approval, got ${decision}`,
    );
  }
  const admission = {
    decision,
    reason,
    policy_digest,
    approver,
    evidence: normalizeEvidence(evidence),
  };
  if (engine !== undefined) {
    if (!engine || typeof engine !== "object" || typeof engine.name !== "string") {
      throw new Error("admission.engine must be an object naming the engine");
    }
    if (!ADMISSION_DECISIONS.has(engine.verdict)) {
      throw new Error(`admission.engine.verdict must be admit|refuse|require_approval, got ${engine.verdict}`);
    }
    admission.engine = engine;
  }
  if (withdrawal && typeof withdrawal === "object") {
    const { label = null, withdrawal_id = null, withdrawn_lease_id = null, withdrawn_at = null } = withdrawal;
    admission.withdrawal = { label, withdrawal_id, withdrawn_lease_id, withdrawn_at };
  }
  return admission;
}

function infraAdmission(reason, evidence = []) {
  return buildPolicyAdmission({
    decision: ADMISSION_DECISION.admit,
    reason,
    policy_digest: null,
    approver: null,
    evidence,
  });
}

/**
 * Pre-exec execution admission (allow | block) plus the policy `admission` object.
 * @param {{
 *   sinkOk: boolean,
 *   auditRequired: boolean,
 *   policyWouldDeny?: boolean,
 *   guardUnavailable?: boolean,
 *   rulesMismatch?: boolean,
 *   workspaceNotSeeded?: boolean,
 *   requireApproval?: boolean,
 *   leaseRevoked?: boolean,
 *   dependencyNotActive?: boolean,
 *   dependencyLimit?: boolean,
 *   rowWithdrawn?: {label: string, withdrawal_id: string, withdrawn_lease_id: string, withdrawn_at: number|null} | null,
 *   authorityChanged?: boolean,
 *   leaseExpired?: boolean,
 *   leaseCompleted?: boolean,
 *   leaseCompleting?: boolean,
 *   unknownLease?: boolean,
 *   resumeUnresolved?: boolean,
 *   conflictingIntent?: boolean,
 *   principalMismatch?: boolean,
 *   staleEpoch?: boolean,
 *   crossLeaseState?: boolean,
 *   ledgerStateMismatch?: boolean,
 *   policyDigest?: string | null,
 *   approver?: string | null,
 *   evidence?: Array<{kind: string, digest: string|null}>,
 * }} args
 */
export function planAdmission({
  sinkOk,
  auditRequired: required,
  policyWouldDeny = false,
  guardUnavailable = false,
  rulesMismatch = false,
  workspaceNotSeeded = false,
  requireApproval = false,
  leaseRevoked = false,
  dependencyNotActive = false,
  dependencyLimit = false,
  rowWithdrawn = null,
  authorityChanged = false,
  leaseExpired = false,
  leaseCompleted = false,
  leaseCompleting = false,
  unknownLease = false,
  resumeUnresolved = false,
  conflictingIntent = false,
  principalMismatch = false,
  staleEpoch = false,
  crossLeaseState = false,
  ledgerStateMismatch = false,
  policyDigest = null,
  approver = null,
  evidence = [],
}) {
  // audit_unavailable dominates: nothing runs unrecorded, and a policy claim
  // would not be durably witnessed. Do not stamp refuse.
  if (required && !sinkOk) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.audit_unavailable,
      policyAdmission: infraAdmission("audit_unavailable", evidence),
    };
  }
  if (ledgerStateMismatch) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.ledger_state_mismatch,
      policyAdmission: infraAdmission("ledger_state_mismatch", evidence),
    };
  }
  if (guardUnavailable) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.guard_unavailable,
      policyAdmission: infraAdmission("guard_unavailable", evidence),
    };
  }
  // The gateway judged the call by other admission rules than the writer's:
  // a deployment out of step, not a policy verdict.
  if (rulesMismatch) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.rules_mismatch,
      policyAdmission: infraAdmission("rules_mismatch", evidence),
    };
  }
  if (conflictingIntent) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.conflicting_intent,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.refuse,
        reason: "conflicting_intent",
        policy_digest: policyDigest,
        approver: null,
      }),
    };
  }
  if (principalMismatch) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.principal_mismatch,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.refuse,
        reason: "principal_mismatch",
        policy_digest: policyDigest,
        approver: null,
      }),
    };
  }
  if (rowWithdrawn) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.row_withdrawn,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.refuse,
        reason: "row_withdrawn",
        policy_digest: policyDigest,
        approver: null,
        evidence,
        withdrawal: rowWithdrawn,
      }),
    };
  }
  if (authorityChanged) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.authority_changed,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.refuse,
        reason: "authority_changed",
        policy_digest: policyDigest,
        approver: null,
        evidence,
      }),
    };
  }
  if (leaseRevoked) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.lease_revoked,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.refuse,
        reason: "lease_revoked",
        policy_digest: policyDigest,
        approver: null,
        evidence,
      }),
    };
  }
  if (dependencyNotActive || dependencyLimit) {
    const reason = dependencyNotActive ? BLOCK_REASON.dependency_not_active : BLOCK_REASON.dependency_limit;
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: reason,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.refuse,
        reason,
        policy_digest: policyDigest,
        approver: null,
        evidence,
      }),
    };
  }
  if (leaseExpired) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.lease_expired,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.refuse,
        reason: "lease_expired",
        policy_digest: policyDigest,
        approver: null,
      }),
    };
  }
  if (leaseCompleted) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.lease_completed,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.refuse,
        reason: "lease_completed",
        policy_digest: policyDigest,
        approver: null,
      }),
    };
  }
  if (leaseCompleting) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.lease_completing,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.refuse,
        reason: "lease_completing",
        policy_digest: policyDigest,
        approver: null,
      }),
    };
  }
  if (unknownLease) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.unknown_lease,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.refuse,
        reason: "unknown_lease",
        policy_digest: policyDigest,
        approver: null,
        evidence,
      }),
    };
  }
  if (resumeUnresolved) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.resume_unresolved,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.refuse,
        reason: "resume_unresolved",
        policy_digest: policyDigest,
        approver: null,
      }),
    };
  }
  if (staleEpoch) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.stale_epoch,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.refuse,
        reason: "stale_epoch",
        policy_digest: policyDigest,
        approver: null,
        evidence,
      }),
    };
  }
  if (crossLeaseState) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.cross_lease_state,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.refuse,
        reason: "cross_lease_state",
        policy_digest: policyDigest,
        approver: null,
        evidence,
      }),
    };
  }
  if (workspaceNotSeeded) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.workspace_not_seeded,
      policyAdmission: infraAdmission("workspace_not_seeded", evidence),
    };
  }
  if (requireApproval) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.policy,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.require_approval,
        reason: "require_approval",
        policy_digest: policyDigest,
        approver,
        evidence,
      }),
    };
  }
  if (policyWouldDeny) {
    return {
      run: false,
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.policy,
      policyAdmission: buildPolicyAdmission({
        decision: ADMISSION_DECISION.refuse,
        reason: "policy",
        policy_digest: policyDigest,
        approver: null,
        evidence,
      }),
    };
  }
  return {
    run: true,
    decision: "allow",
    block_reason: null,
    policyAdmission: buildPolicyAdmission({
      decision: ADMISSION_DECISION.admit,
      reason: null,
      policy_digest: policyDigest,
      approver: null,
      evidence,
    }),
  };
}

/**
 * Hint from AXIS *denial* lines on unstripped stdout and stderr.
 *
 * Setup banners (`landlock: ABI version 8`, `seccomp: prepared default-deny
 * mode`) print on every run and are not denials. A line counts only when it
 * is AXIS-identified (`axis_sandbox::` / `axis_proxy::` / `AXIS:`) *and*
 * carries denial wording. Use `denied`, not `deny` — otherwise
 * `default-deny` re-opens the false positive.
 *
 * Generic `Permission denied` / EACCES without an AXIS stamp stays `none`.
 */
export function classifySandboxHint(stderrRaw = "", stdoutRaw = "") {
  const denials = `${String(stderrRaw)}\n${String(stdoutRaw)}`
    .split("\n")
    .filter(
      (l) =>
        /axis_sandbox::|axis_proxy::|^AXIS:/.test(l) &&
        /denied|denying|blocked|refus|rejected|violation|EPERM|EACCES/i.test(l),
    )
    .join("\n");
  if (!denials) return "none";
  if (/\blandlock\b/i.test(denials)) return "landlock";
  if (/\bseccomp\b/i.test(denials)) return "seccomp";
  if (/\bnetns\b|network/i.test(denials)) return "netns";
  return "axis";
}

/**
 * @param {{ decision: string, result: { code?: number, timedOut?: boolean } | null, sandboxHint?: string }} args
 */
export function classifyOutcome({ decision, result, sandboxHint = "none" }) {
  if (decision === "block" || result == null) return "not_run";
  if (result.timedOut) return "timeout";
  if (result.code === 0) return "ok";
  if (sandboxHint !== "none") return "sandbox_error";
  return "command_error";
}

/**
 * Throw if decision / outcome / block_reason cannot occur together.
 * decision is authoritative for "did it run"; the pairing is fixed.
 */
export function assertJointDisposition({ decision, outcome, block_reason }) {
  const reason = block_reason ?? null;
  if (decision === "allow") {
    if (outcome === "not_run" || !ALLOW_OUTCOMES.has(outcome)) {
      throw new Error(`invariant: allow ⇒ outcome ≠ not_run, got ${outcome}`);
    }
    if (reason !== null) {
      throw new Error(`invariant: allow ⇒ block_reason=null, got ${reason}`);
    }
    return;
  }
  if (decision === "block") {
    if (outcome !== "not_run") {
      throw new Error(`invariant: block ⇔ outcome=not_run, got ${outcome}`);
    }
    if (reason === null || !BLOCK_REASONS.has(reason)) {
      throw new Error(
        `invariant: block ⇔ block_reason ≠ null (open enum), got ${reason}`,
      );
    }
    return;
  }
  throw new Error(
    `invariant: decision must be allow|block, got ${decision}`,
  );
}

/** Combine admission + tool result into the audit pair. */
export function classifyToolCall({
  admitted,
  blockReason,
  result,
  stderrRaw = "",
  stdoutRaw = "",
}) {
  if (!admitted) {
    if (blockReason == null || !BLOCK_REASONS.has(blockReason)) {
      throw new Error("block requires an explicit block_reason from planAdmission");
    }
    const d = {
      decision: "block",
      outcome: "not_run",
      sandbox_hint: "none",
      block_reason: blockReason,
    };
    assertJointDisposition(d);
    return d;
  }
  // Only per_call mixes AXIS diagnostics with the command's own streams.
  const sandbox_hint = result?.effectiveAxisMode && result.effectiveAxisMode !== "per_call"
    ? "none" : classifySandboxHint(stderrRaw, stdoutRaw);
  const decision = "allow";
  const outcome = classifyOutcome({ decision, result, sandboxHint: sandbox_hint });
  const d = {
    decision,
    outcome,
    sandbox_hint,
    block_reason: null,
  };
  assertJointDisposition(d);
  return d;
}

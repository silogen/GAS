// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Desk broker: the only authority writer for AUDIT_DB.
// Gateway presents identity + command_id. This module commits STATE +
// authority-chain extend + EVENTS intent, then returns a receipt.
// No receipt → handleRun must not call AXIS.
//
// Wallet is a gateway disk pointer, not this writer. Catalog + Jev select
// labels; commitCatalogChildren is the only mint of those child leases.
// Broker allocates the root (commitLineageStart) and handle_id. Caller does
// not mint the root. Resume is explicit: presented id is lookup, not mint.
// Omitted id with a live root this identity can see in the ledger (or wallet
// last-N) is resume_unresolved.
// Missing presented id is unknown_lease — never upsert. A presented lease of
// work whose owner the kernel named binds only to a session acting as that uid
// (principalRefusal); otherwise principal_mismatch, recorded. expected_epoch is
// last granted, not a GET echo. Gateway-chosen AXIS_HANDLE_ID is ignored.
// Not in this module: L3 quote.
//
// With GAS_BROKER_SOCKET the broker is its own process (stack/broker/) and
// these functions run there, on the ledger it owns. The gateway's sink is
// then a RemoteLedger, and each function forwards to its brokerRemote.

import { createHash, randomUUID } from "node:crypto";
import {
  asideEndId,
  authorityRevokeId,
  coneEndId,
  endCommandId,
  isResumable,
  LEASE_CODE,
  LEASE_END,
  LEASE_OP,
  LEASE_STATE,
  MAX_DEPENDENCIES,
} from "../../shared/lease_authority.js";
import {
  HARNESS_RECEIPT_PREFIX,
  SERVICE_RECEIPT_PREFIX,
  SERVICES_AUDIENCE,
  attachTerminal as attachTerminalChecked,
  authorityAt,
  checkTerminal as checkTerminalChecked,
  dependencyStanding,
  detachTerminal as detachTerminalChecked,
  liveLease,
} from "../../broker/checks.js";
import {
  capMintToEnvelope,
  capMintToLease,
  childGrantsFromCatalog,
  envelopeWithin,
  grantsWithin,
  turnGrantFromCatalog,
} from "../../shared/catalog_admit.js";
import { approverRuleFor, catalogScopesTools, egressHasAudience, normalizeAxis, normalizeEgress, stagingCatalogRefusal } from "../../shared/catalog.js";
import { rowsInForce, sessionPolicy, startCeiling } from "../../shared/session_ceiling.js";
import { subagentLimits } from "../../shared/subagent_limits.js";
import { ENVELOPE_CODE, safeLeaseId } from "../../shared/state_namespace.js";
import { ENVELOPE, normalizeEnvelope, selectPolicyForLease } from "../../shared/envelope_policy.js";
import { rowCapabilities } from "../../shared/axis_capabilities.js";
import { STAMP_KIND, authorityId, fitsNow, leaseRows, narrowerDestinations, parseStamp, rowDigest, rowsGrantTool, stampText, toolsAdded } from "../../shared/authority_epoch.js";
import {
  auditRequired,
  envFlag,
  planAdmission,
} from "./disposition.js";

/** Why a work could not start with the rows it asked for (shared/session_ceiling.js). */
export const CEILING_CODE = Object.freeze({
  outside: "ceiling_outside",
  not_chosen: "ceiling_not_chosen",
  invalid: "ceiling_invalid",
  mismatch: "ceiling_mismatch",
  no_catalog: "ceiling_no_catalog",
});

/** Whether a start was refused for the rows it asked for. */
export const ceilingRefused = (started) => started?.ok === false && Object.values(CEILING_CODE).includes(started.code);

export function runCommandId(session, seq, nonce = "") {
  return nonce ? `run:${session}:${nonce}:${seq}` : `run:${session}:${seq}`;
}

/** The depth of the nearest subagent lease at or above `id`; 0 when none. */
function subagentDepthAt(store, id) {
  const seen = new Set();
  let row = id ? store?.get(id) : null;
  while (row && !seen.has(row.lease_id)) {
    seen.add(row.lease_id);
    if (row.subagent_depth) return row.subagent_depth;
    row = row.parent_lease_id ? store.get(row.parent_lease_id) : null;
  }
  return 0;
}

function storeDown(result) {
  return (
    result && result.ok === false && result.code === LEASE_CODE.store_unavailable
  );
}

/**
 * Overwrite identity.campaign_id from the lease row (root id). The env/wallet
 * value is a claim: divergence is recorded, never stored as the join key.
 * Dedup is (lease_id, claimed_value) so a changing claim still shows up.
 */
function bindDerivedCampaign(identity, lease, sink) {
  if (!identity || !lease?.lease_id) return;
  const claimed = identity.lineage?.claimed_campaign_id ?? null;
  identity.bindLease(lease);
  const derived = identity.lineage.campaign_id;
  if (!claimed || !derived || claimed === derived) return;
  if (typeof sink?.insertEvent !== "function") return;
  const seen = identity.campaignMismatchKeys ?? (identity.lineage.campaign_mismatch_keys ||= new Set());
  const key = `${lease.lease_id}\0${claimed}`;
  if (seen.has(key)) return;
  seen.add(key);
  sink.insertEvent({
    event: "axis.lineage.campaign_mismatch",
    time: Date.now() / 1000,
    identity: identity.identityBlock?.() ?? null,
    lease_id: lease.lease_id,
    campaign_id: derived,
    claimed_campaign_id: claimed,
    derived_campaign_id: derived,
  });
}

function blockedAdmit(env, extra = {}) {
  return planAdmission({
    sinkOk: extra.sinkOk !== false,
    auditRequired: auditRequired(env),
    policyWouldDeny: extra.policyWouldDeny || envFlag(env, "AXIS_ADMISSION_REFUSE"),
    guardUnavailable: extra.guardUnavailable === true,
    workspaceNotSeeded: Boolean(extra.workspaceNotSeeded),
    requireApproval:
      extra.requireApproval || envFlag(env, "AXIS_ADMISSION_REQUIRE_APPROVAL"),
    leaseRevoked: extra.leaseRevoked === true,
    dependencyNotActive: extra.dependencyNotActive === true,
    dependencyLimit: extra.dependencyLimit === true,
    authorityChanged: extra.authorityChanged === true,
    leaseExpired: extra.leaseExpired === true,
    leaseCompleted: extra.leaseCompleted === true,
    leaseCompleting: extra.leaseCompleting === true,
    unknownLease: extra.unknownLease === true,
    resumeUnresolved: extra.resumeUnresolved === true,
    conflictingIntent: extra.conflictingIntent === true,
    principalMismatch: extra.principalMismatch === true,
    staleEpoch: extra.staleEpoch === true,
    crossLeaseState: extra.crossLeaseState === true,
    ledgerStateMismatch: extra.ledgerStateMismatch === true,
    policyDigest: extra.policyDigest ?? null,
    approver: extra.approver ?? null,
    evidence: extra.evidence ?? [],
  });
}

function startFail(code, extra = {}) {
  return {
    ok: false,
    minted: false,
    lookup: extra.lookup === true,
    lease: extra.lease ?? null,
    code,
    candidates: extra.candidates ?? null,
  };
}

/**
 * The uid a session acts as, as the kernel names it: whoever started it at the
 * session door, else the uid its own process runs as. null when neither is known.
 */
export function actingUid(identity) {
  if (identity?.userSource === "kernel" && Number.isInteger(identity.uid)) return identity.uid;
  return Number.isInteger(identity?.processUid) ? identity.processUid : null;
}

/**
 * Whether this session may take up a lease of this work: resume it, complete
 * it, or mint under it. A lease carries its root's owner. An owner the kernel
 * named (principal_source kernel) admits only a session acting as that uid; an
 * owner only asserted admits a session the kernel named only under the same
 * account name, and any other session as before. Returns null, or the code.
 */
export function principalRefusal(identity, row) {
  if (!row) return null;
  if (row.principal_source === "kernel") {
    const acting = actingUid(identity);
    return acting !== null && acting === row.principal_uid ? null : LEASE_CODE.principal_mismatch;
  }
  if (identity?.userSource === "kernel" && row.principal_user && row.principal_user !== identity.user) {
    return LEASE_CODE.principal_mismatch;
  }
  return null;
}

function emitPrincipalMismatch(sink, identity, presented, row) {
  if (typeof sink.insertEvent !== "function") return;
  sink.insertEvent({
    event: "axis.lineage.principal_mismatch",
    time: Date.now() / 1000,
    identity: identity?.identityBlock?.() ?? null,
    lease_id: presented,
    campaign_id: row.campaign_id ?? null,
    owner: {
      user: row.principal_user ?? null,
      uid: row.principal_uid ?? null,
      source: row.principal_source ?? null,
    },
    acting_uid: actingUid(identity),
  });
}

function discoverResumable(identity, sink) {
  const auth = sink.leases();
  if (!auth) return [];
  const out = [];
  const seen = new Set();
  const fromLedger =
    typeof auth.listResumableRoots === "function"
      ? auth.listResumableRoots({
          user: identity?.user,
          tenant: identity?.tenant,
          workspace: identity?.workspace,
        })
      : [];
  for (const c of fromLedger) {
    const id = c?.lease_id;
    if (!id || seen.has(id)) continue;
    seen.add(id);
    // Offered only what this session could resume.
    if (principalRefusal(identity, auth.get(id))) continue;
    out.push({
      lease_id: c.lease_id,
      campaign_id: c.campaign_id,
      updated_at: c.updated_at ?? 0,
      started_at: c.started_at ?? null,
      last_active: c.last_active ?? null,
      expires_at: c.expires_at ?? null,
    });
  }
  const listed =
    typeof identity?.walletCandidates === "function"
      ? identity.walletCandidates()
      : [];
  for (const c of listed) {
    const id = c?.lease_id;
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const row =
      typeof auth.evaluateExpiry === "function"
        ? auth.evaluateExpiry(id)
        : auth.get(id);
    if (!isResumable(row) || principalRefusal(identity, row)) continue;
    out.push({
      lease_id: row.lease_id,
      campaign_id: row.campaign_id,
      updated_at: c.updated_at ?? 0,
      started_at: null,
      last_active: null,
      expires_at: Number.isFinite(row.expiry) ? row.expiry : null,
    });
  }
  return out;
}

/**
 * The work `identity` could resume, as a start would offer it, for its owner
 * to choose from. A read: no resume offer is recorded and nothing binds.
 * Null without a ledger.
 */
export function listResumableWork(sink, { identity } = {}) {
  if (sink?.brokerRemote) return sink.brokerRemote.listResumableWork({ identity });
  if (!sink?.ok?.() || typeof sink.leases !== "function" || !identity) return null;
  return discoverResumable(identity, sink);
}

function emitResumeOffer(sink, identity, candidates) {
  if (typeof sink.insertEvent !== "function" || !candidates?.length) return;
  sink.insertEvent({
    event: "axis.lineage.resume_offer",
    time: Date.now() / 1000,
    identity: identity.identityBlock?.() ?? null,
    candidates,
  });
}

/** The root's principal uid, when the kernel named the session's user (the session door). */
function kernelPrincipal(identity) {
  if (identity?.userSource !== "kernel" || !Number.isInteger(identity.uid)) return {};
  return { principal_uid: identity.uid, principal_source: "kernel" };
}

/** The rows a new work starts with ({ ok, ceiling|null } or a refusal):
 *  null without a catalog, else what its session policy allows the start. */
function rootCeiling(catalog, env, requested) {
  if (!catalog) return requested == null ? { ok: true, ceiling: null } : startFail(CEILING_CODE.no_catalog);
  let policy;
  try {
    policy = sessionPolicy(catalog, env);
  } catch {
    return startFail(CEILING_CODE.invalid);
  }
  const chosen = startCeiling(policy, requested);
  return chosen.ok ? chosen : startFail(chosen.code);
}

function mintRoot(sink, identity, env, { catalog = null, ceiling = null, work_ceiling = null } = {}) {
  const rows = rootCeiling(catalog, env, ceiling ?? work_ceiling);
  if (!rows.ok) return rows;
  const lease_id = randomUUID();
  const mint = sink.applyLeaseNested({
    command_id: env.AXIS_LEASE_MINT_COMMAND_ID || `mint:${lease_id}`,
    op: LEASE_OP.mint,
    lease_id,
    parent_lease_id: null,
    principal_user: identity?.user ?? null,
    principal_tenant: identity?.tenant ?? null,
    principal_workspace: identity?.workspace ?? null,
    ...kernelPrincipal(identity),
    ...(rows.ceiling ? { ceiling: rows.ceiling } : {}),
  });
  if (storeDown(mint)) {
    return startFail(LEASE_CODE.store_unavailable);
  }
  if (!mint?.ok) {
    return startFail(mint?.code || LEASE_CODE.invalid_op, { lease: mint?.lease ?? null });
  }
  bindDerivedCampaign(identity, mint.lease, sink);
  return {
    ok: true,
    minted: true,
    lookup: false,
    lease: mint.lease,
    code: "ok",
    candidates: null,
  };
}

/** Only writer path for COMPLETED. Harness AXIS_COMPLETE + presented id. Not session_end. */
export function commitLineageComplete(sink, { identity, lease_id, command_id } = {}) {
  if (sink?.brokerRemote) return sink.brokerRemote.commitLineageComplete({ identity, lease_id, command_id });
  if (!sink?.ok?.() || typeof sink.runInWriteTx !== "function") {
    return null;
  }
  const presented = lease_id || identity?.lineage?.lease_id;
  if (!presented) return startFail(LEASE_CODE.invalid_op);
  return sink.runInWriteTx(() => {
    const row = sink.leases()?.get(presented) ?? null;
    const refused = principalRefusal(identity, row);
    if (refused) {
      emitPrincipalMismatch(sink, identity, presented, row);
      return startFail(refused, { lookup: true });
    }
    return completePresented(sink, identity, presented, command_id);
  });
}

function completePresented(sink, identity, presented, command_id) {
  const done = sink.applyLeaseNested({
    command_id: command_id || `complete:${presented}`,
    op: LEASE_OP.complete,
    lease_id: presented,
  });
  if (storeDown(done)) return startFail(LEASE_CODE.store_unavailable);
  if (!done?.ok) {
    return startFail(done.code || LEASE_CODE.invalid_op, { lease: done?.lease ?? null });
  }
  if (identity) bindDerivedCampaign(identity, done.lease, sink);
  const completing = done.lease?.state === LEASE_STATE.COMPLETING;
  return {
    ok: true,
    minted: false,
    lookup: true,
    lease: done.lease,
    code: "ok",
    candidates: null,
    completed: !completing,
    completing,
  };
}

function lookupPresented(sink, identity, presented, { complete = false, ceiling = null } = {}) {
  const auth = sink.leases();
  let row =
    typeof auth?.evaluateExpiry === "function"
      ? auth.evaluateExpiry(presented)
      : auth?.get(presented) ?? null;
  if (!row) {
    identity.lineage.campaign_id = null;
    return startFail(LEASE_CODE.not_found);
  }
  const refused = principalRefusal(identity, row);
  if (refused) {
    identity.lineage.campaign_id = null;
    emitPrincipalMismatch(sink, identity, presented, row);
    return startFail(refused, { lookup: true });
  }
  if (complete) {
    return completePresented(sink, identity, presented);
  }
  if (row.state === LEASE_STATE.EXPIRED) {
    return startFail(LEASE_CODE.lease_expired, { lease: row, lookup: true });
  }
  if (row.state === LEASE_STATE.COMPLETED) {
    return startFail(LEASE_CODE.lease_completed, { lease: row, lookup: true });
  }
  if (row.state === LEASE_STATE.COMPLETING) {
    return startFail(LEASE_CODE.lease_completing, { lease: row, lookup: true });
  }
  if (row.state !== LEASE_STATE.ACTIVE) {
    return startFail(LEASE_CODE.not_active, { lease: row, lookup: true });
  }
  // A work keeps the rows it started with: a resume that names others is refused.
  if (ceiling != null) {
    const root = row.campaign_id && row.campaign_id !== row.lease_id ? auth.get(row.campaign_id) : row;
    if (JSON.stringify(root?.ceiling ?? null) !== JSON.stringify([...ceiling].sort())) {
      return startFail(CEILING_CODE.mismatch, { lease: row, lookup: true });
    }
  }
  if (typeof auth.touchRootExpiry === "function") {
    auth.touchRootExpiry(presented);
    row = auth.get(presented) || row;
  }
  bindDerivedCampaign(identity, row, sink);
  return {
    ok: true,
    minted: false,
    lookup: true,
    lease: row,
    code: "ok",
    candidates: null,
  };
}

/**
 * Session start: resume is explicit. Omit lease_id mints only when there is
 * no resumable root for this identity in the ledger (or wallet last-N), or
 * AXIS_NEW_WORK is set on this invocation. Presented id → lookup. Missing
 * presented id → refuse, not mint.
 * Already bound → no GET-echo of epoch.
 * Returns null when the sink is not a ledger (unit-test memSink).
 * The first start that binds keeps the session's lineage on
 * identity.sessionLineage, for its bookends: each turn's lease rebinds
 * identity.lineage afterwards.
 * `ceiling` is the rows whoever starts the work asks it to have
 * (shared/session_ceiling.js startCeiling), null for the catalog's default;
 * a resume must name what the work started with, or nothing. `work_ceiling`
 * (GAS_WORK_CEILING) is what a new work asks for when `ceiling` names none; a
 * resume does not read it. `catalog` is the writer's own; the broker process
 * passes its catalog in force.
 */
export function commitLineageStart(sink, { identity, env = {}, ceiling = null, work_ceiling = null, catalog = null } = {}) {
  const started = startLineage(sink, { identity, env, ceiling, work_ceiling, catalog });
  if (started?.ok && identity && !identity.sessionLineage) identity.sessionLineage = { ...identity.lineage };
  return started;
}

function startLineage(sink, { identity, env, ceiling = null, work_ceiling = null, catalog = null }) {
  if (sink?.brokerRemote) return sink.brokerRemote.commitLineageStart({ identity, env, ceiling, work_ceiling });
  if (!sink?.ok?.() || typeof sink.runInWriteTx !== "function") {
    return null;
  }
  if (!identity) {
    return startFail(LEASE_CODE.invalid_op);
  }
  if (identity.lineageBound) {
    return {
      ok: true,
      minted: false,
      lookup: true,
      lease: {
        lease_id: identity.lineage.lease_id,
        parent_lease_id: identity.lineage.parent_lease_id ?? null,
        lease_epoch: identity.lineage.lease_epoch,
        state: null,
      },
      code: "ok",
      candidates: null,
    };
  }
  const presented = identity.lineage.lease_id;
  const parent_lease_id = identity.lineage.parent_lease_id ?? null;
  const newWork = envFlag(env, "AXIS_NEW_WORK");
  const complete = envFlag(env, "AXIS_COMPLETE");

  return sink.runInWriteTx(() => {
    if ((presented && newWork) || (complete && newWork)) {
      return startFail(LEASE_CODE.conflicting_intent);
    }
    if (complete && !presented) {
      return startFail(LEASE_CODE.invalid_op);
    }
    if (presented) {
      return lookupPresented(sink, identity, presented, { complete, ceiling });
    }
    if (parent_lease_id) {
      return startFail(LEASE_CODE.invalid_op);
    }
    if (newWork) {
      return mintRoot(sink, identity, env, { catalog, ceiling, work_ceiling });
    }
    const candidates = discoverResumable(identity, sink);
    if (candidates.length) {
      emitResumeOffer(sink, identity, candidates);
      return startFail(LEASE_CODE.resume_unresolved, { candidates });
    }
    return mintRoot(sink, identity, env, { catalog, ceiling, work_ceiling });
  });
}

const SHA256 = /^sha256:[0-9a-f]{64}$/;

/** A native call's binding as the intent and the receipt carry it: the
 *  harness's tool and tool_use_id, the digest of the exact command, and of
 *  the argv the helper will run. Null unless every field is well formed. */
export function nativeBinding(native) {
  if (!native || typeof native !== "object") return null;
  const { tool, tool_use_id, command_sha256, argv_sha256 } = native;
  if (typeof tool !== "string" || !tool || typeof tool_use_id !== "string" || !tool_use_id) return null;
  if (!SHA256.test(String(command_sha256)) || !SHA256.test(String(argv_sha256))) return null;
  return { tool, tool_use_id, command_sha256, argv_sha256 };
}

/**
 * One SQLite write: renew (STATE + authority_history + lease_commands),
 * optional M1 envelope, then EVENTS intent when the call may run.
 * Does not mint the root. Returns null when the sink is not a ledger.
 * `native` (nativeBinding) binds the receipt to one command.
 */
export function commitRunAdmit(sink, args) {
  if (sink?.brokerRemote) return sink.brokerRemote.commitRunAdmit(args);
  if (!sink?.ok?.() || typeof sink.runInWriteTx !== "function") {
    return null;
  }
  const {
    identity,
    seq,
    env = {},
    argvRedacted,
    trace = null,
    shareRequest = null,
    stateRoot = null,
    policyWouldDeny = false,
    guardUnavailable = false,
    workspaceNotSeeded = null,
    dependencyNotActive = null,
    requireApproval = false,
    policyDigest = null,
    approver = null,
    evidence = [],
    tools = [],
    rulesDigest = null,
    native = null,
  } = args;
  const bound = nativeBinding(native);
  const command_id = runCommandId(identity.session, seq, identity.runNonce);
  const lease_id = identity.lineage.lease_id;
  const flags = {
    policyWouldDeny,
    guardUnavailable,
    workspaceNotSeeded,
    requireApproval,
    policyDigest,
    approver,
    evidence,
  };

  sweepAuthority(sink, env);
  // A broker compares the admission rules the gateway judged the call by with
  // the file its own env names; the gateway as its own writer is the same process.
  const versions = notePolicyVersions(sink);
  const rules =
    sink.rulesAgreement && typeof rulesDigest === "string" && versions?.admission_rules
      ? { gateway: rulesDigest, writer: versions.admission_rules, match: rulesDigest === versions.admission_rules }
      : null;
  const rulesMismatch = rules?.match === false && sink.rulesAgreement === "refuse";
  return sink.runInWriteTx(() => {
    if (!lease_id) {
      return {
        authorityStoreOk: true,
        leaseRevoked: false,
        unknownLease: true,
        staleEpoch: false,
        crossLeaseState: false,
        receipt: null,
        admission: blockedAdmit(env, { ...flags, unknownLease: true }),
      };
    }
    const row = sink.leases()?.get(lease_id) ?? null;
    if (!row) {
      return {
        authorityStoreOk: true,
        leaseRevoked: false,
        unknownLease: true,
        staleEpoch: false,
        crossLeaseState: false,
        receipt: null,
        admission: blockedAdmit(env, { ...flags, unknownLease: true }),
      };
    }
    const renew = sink.applyLeaseNested({
      command_id:
        env.AXIS_LEASE_RENEW_COMMAND_ID ||
        `renew:${identity.session}:${identity.runNonce || ""}:${seq}`,
      op: LEASE_OP.renew,
      lease_id,
      expected_epoch: identity.lineage.lease_epoch,
    });
    if (storeDown(renew)) {
      return {
        authorityStoreOk: false,
        leaseRevoked: false,
        crossLeaseState: false,
        receipt: null,
        admission: blockedAdmit(env, { ...flags, sinkOk: false }),
      };
    }
    if (!renew.ok) {
      const stale = renew.code === LEASE_CODE.epoch_mismatch;
      const missing = renew.code === LEASE_CODE.not_found;
      const expired = renew.code === LEASE_CODE.lease_expired;
      const completed = renew.code === LEASE_CODE.lease_completed;
      const completing = renew.code === LEASE_CODE.lease_completing;
      const mismatch = renew.code === LEASE_CODE.state_mismatch;
      const revoked = !stale && !missing && !expired && !completed && !completing && !mismatch;
      // Revoked because it, or the lease above it, no longer fit: the
      // gateway may admit the turn again under what is in force now.
      const byAuthority = revoked ? authorityRevoked(sink.leases(), lease_id) : null;
      if (byAuthority) {
        return {
          authorityStoreOk: true,
          leaseRevoked: false,
          authorityChanged: "revoked",
          authorityRevoked: byAuthority,
          staleEpoch: false,
          crossLeaseState: false,
          receipt: null,
          admission: blockedAdmit(env, { ...flags, authorityChanged: true }),
        };
      }
      return {
        authorityStoreOk: true,
        leaseRevoked: revoked,
        unknownLease: missing,
        staleEpoch: stale,
        leaseExpired: expired,
        leaseCompleted: completed,
        leaseCompleting: completing,
        ledgerStateMismatch: mismatch,
        crossLeaseState: false,
        receipt: null,
        admission: blockedAdmit(env, {
          ...flags,
          leaseRevoked: revoked,
          unknownLease: missing,
          staleEpoch: stale,
          leaseExpired: expired,
          leaseCompleted: completed,
          leaseCompleting: completing,
          ledgerStateMismatch: mismatch,
        }),
      };
    }
    bindDerivedCampaign(identity, renew.lease, sink);
    identity.lineage.lease_epoch = renew.lease.lease_epoch;

    // Work this lease received from a lease that was stopped since does not
    // run, nor does a lease staging could not bring up because of one.
    const standing =
      typeof dependencyNotActive === "string" && safeLeaseId(dependencyNotActive) === dependencyNotActive
        ? { ok: false, reason: "dependency_not_active", dependency: dependencyNotActive }
        : dependencyStanding(sink, lease_id, { now: Date.now() / 1000 });
    if (!standing.ok) {
      return {
        authorityStoreOk: standing.reason !== LEASE_CODE.store_unavailable,
        leaseRevoked: false,
        dependencyNotActive: standing.dependency,
        staleEpoch: false,
        crossLeaseState: false,
        receipt: null,
        admission: blockedAdmit(env, standing.reason === LEASE_CODE.store_unavailable ? { ...flags, sinkOk: false } : { ...flags, [standing.reason === "dependency_limit" ? "dependencyLimit" : "dependencyNotActive"]: true }),
      };
    }

    // A turn's lease covers the outside tools offered when it was granted. One
    // offered since is not under it: the lease is revoked here, so nothing
    // else (a receipt, a child) runs on it either.
    const stamp = parseStamp(renew.lease.authority_epoch);
    const added = toolsAdded(stamp, tools);
    if (added.length) {
      const revoked = revokeForAuthority(sink, renew.lease, stamp, "tools_added", { seq, added });
      return {
        authorityStoreOk: true,
        leaseRevoked: false,
        authorityChanged: "tools_added",
        authorityRevoked: revoked ? lease_id : null,
        staleEpoch: false,
        crossLeaseState: false,
        receipt: null,
        admission: blockedAdmit(env, { ...flags, authorityChanged: true }),
      };
    }

    let crossLeaseState = false;
    if (shareRequest) {
      if (typeof sink.declareEnvelope !== "function") {
        return {
          authorityStoreOk: false,
          leaseRevoked: false,
          crossLeaseState: false,
          receipt: null,
          admission: blockedAdmit(env, { ...flags, sinkOk: false }),
        };
      }
      const declared = sink.declareEnvelope({
        writer_lease_id: identity.lineage.lease_id,
        name: shareRequest.name,
        audience: shareRequest.audience,
        sourceRelPath: shareRequest.sourceRelPath,
        stateRoot,
      });
      if (declared.code === ENVELOPE_CODE.store_unavailable) {
        return {
          authorityStoreOk: false,
          leaseRevoked: false,
          crossLeaseState: false,
          receipt: null,
          admission: blockedAdmit(env, { ...flags, sinkOk: false }),
        };
      }
      if (!declared.ok) crossLeaseState = true;
    }

    const planned = planAdmission({
      sinkOk: true,
      auditRequired: auditRequired(env),
      policyWouldDeny:
        policyWouldDeny || envFlag(env, "AXIS_ADMISSION_REFUSE"),
      guardUnavailable,
      rulesMismatch,
      workspaceNotSeeded,
      requireApproval:
        requireApproval || envFlag(env, "AXIS_ADMISSION_REQUIRE_APPROVAL"),
      leaseRevoked: false,
      crossLeaseState,
      policyDigest,
      approver,
      evidence,
    });
    const admission = {
      ...planned,
      policyAdmission: { ...planned.policyAdmission, authority: admittedUnder(sink, renew.lease, { versions, rules }) },
    };

    if (!admission.run) {
      return {
        authorityStoreOk: true,
        leaseRevoked: false,
        staleEpoch: false,
        crossLeaseState,
        receipt: null,
        admission,
      };
    }

    if (typeof sink.insertHandleNested !== "function") {
      throw new Error("handle store unavailable");
    }
    // Only an admitted call slides the lease's expiry; its intent carries the
    // result, which is what explains that expiry to the ledger check.
    const expiry = sink.leases()?.slideExpiry?.(lease_id) ?? null;
    // Where in the authority log this admit was decided: a revoke at a lower
    // seq was seen by it, one at a higher seq came after (verify_revocation.mjs).
    const authority = sink.leases()?.authorityTip?.() ?? null;
    const handle_id = sink.insertHandleNested({
      handle_id: randomUUID(),
      lease_id,
      tenant: identity.tenant,
      // A bound receipt redeems only for this argv (broker/checks.js redeemReceipt).
      fingerprint: bound?.argv_sha256 ?? command_id,
      harness_id:
        String(env.AXIS_HARNESS_ID || "").trim() || identity.policyId || null,
      command_id,
      lease_epoch: identity.lineage.lease_epoch,
      session: identity.session,
    });

    sink.insertEvent({
      event: "axis.toolcall.intent",
      time: Date.now() / 1000,
      command_id,
      handle_id,
      seq,
      lease_id,
      campaign_id: identity.lineage.campaign_id,
      lease_epoch: identity.lineage.lease_epoch,
      identity: identity.identityBlock(),
      command: { seq, argv_redacted: argvRedacted },
      ...(bound ? { native: bound } : {}),
      admission: admission.policyAdmission,
      trace_id: trace?.trace_id ?? null,
      ...(expiry ? { expiry } : {}),
      ...(authority ? { authority } : {}),
    });

    return {
      authorityStoreOk: true,
      leaseRevoked: false,
      staleEpoch: false,
      crossLeaseState,
      receipt: {
        command_id,
        handle_id,
        lease_id,
        lease_epoch: identity.lineage.lease_epoch,
        seq,
        ...(bound ? { native: bound } : {}),
        ...(authority ? { authority } : {}),
      },
      admission,
    };
  });
}

const HARNESS_DIGEST = /^sha256:[0-9a-f]{64}$/;

/**
 * A receipt to start the session's harness in its sandbox. The lease the
 * session is bound to must be ACTIVE with its whole chain, at the epoch the
 * gateway holds. The receipt names that lease and the digest of exactly what
 * will start (client harnessDigest); the helper redeems it, once, right before
 * start_harness.
 *
 * @returns {{ok:boolean, reason:string|null, command_id:string|null}}
 */
export function commitHarnessStart(sink, { identity, harness_sha256 } = {}) {
  if (sink?.brokerRemote) return sink.brokerRemote.commitHarnessStart({ identity, harness_sha256 });
  const refused = (reason) => ({ ok: false, reason, command_id: null });
  if (!sink?.ok?.() || typeof sink.runInWriteTx !== "function") return refused(LEASE_CODE.store_unavailable);
  const lease_id = identity?.lineage?.lease_id;
  const digest = String(harness_sha256 || "").toLowerCase();
  if (!identity?.session || !lease_id || !HARNESS_DIGEST.test(digest)) return refused(LEASE_CODE.invalid_op);
  return sink.runInWriteTx(() => {
    const live = liveLease(sink, lease_id);
    if (!live.ok) return refused(live.reason);
    const lease_epoch = Number(live.row.lease_epoch);
    if (Number(identity.lineage.lease_epoch) !== lease_epoch) return refused("stale_epoch");
    const command_id = `${HARNESS_RECEIPT_PREFIX}${identity.session}:${randomUUID()}`;
    const handle_id = sink.insertHandleNested({
      handle_id: randomUUID(),
      lease_id,
      tenant: identity.tenant,
      fingerprint: digest,
      command_id,
      lease_epoch,
      session: identity.session,
    });
    sink.insertEvent({
      event: "axis.harness.intent",
      time: Date.now() / 1000,
      command_id,
      handle_id,
      lease_id,
      campaign_id: identity.lineage.campaign_id,
      lease_epoch,
      identity: identity.identityBlock(),
      harness_sha256: digest,
      ...authorityAt(sink),
    });
    return { ok: true, reason: null, command_id };
  });
}

/**
 * A receipt to start one service in the session's sandbox, from the lease
 * the session is bound to. That lease must be ACTIVE with its whole chain, at
 * the epoch the gateway holds, and hold the catalog's `services` egress. The
 * receipt names that lease and the digest of exactly what will start (client
 * serviceDigest); the helper redeems it, once, right before start_service,
 * with the policy the service runs under.
 *
 * @returns {{ok:boolean, reason:string|null, command_id:string|null}}
 */
export function commitServiceStart(sink, { identity, service_sha256 } = {}) {
  if (sink?.brokerRemote) return sink.brokerRemote.commitServiceStart({ identity, service_sha256 });
  const refused = (reason) => ({ ok: false, reason, command_id: null });
  if (!sink?.ok?.() || typeof sink.runInWriteTx !== "function") return refused(LEASE_CODE.store_unavailable);
  const lease_id = identity?.lineage?.lease_id;
  const digest = String(service_sha256 || "").toLowerCase();
  if (!identity?.session || !lease_id || !HARNESS_DIGEST.test(digest)) return refused(LEASE_CODE.invalid_op);
  return sink.runInWriteTx(() => {
    const live = liveLease(sink, lease_id);
    if (!live.ok) return refused(live.reason);
    const lease_epoch = Number(live.row.lease_epoch);
    if (Number(identity.lineage.lease_epoch) !== lease_epoch) return refused("stale_epoch");
    if (!egressHasAudience(live.row.egress, SERVICES_AUDIENCE)) return refused("no_services_egress");
    const command_id = `${SERVICE_RECEIPT_PREFIX}${identity.session}:${randomUUID()}`;
    const handle_id = sink.insertHandleNested({
      handle_id: randomUUID(),
      lease_id,
      tenant: identity.tenant,
      fingerprint: digest,
      command_id,
      lease_epoch,
      session: identity.session,
    });
    sink.insertEvent({
      event: "axis.service.intent",
      time: Date.now() / 1000,
      command_id,
      handle_id,
      lease_id,
      campaign_id: identity.lineage.campaign_id,
      lease_epoch,
      identity: identity.identityBlock(),
      service_sha256: digest,
      ...authorityAt(sink),
    });
    return { ok: true, reason: null, command_id };
  });
}

/** The lease a terminal is attached under: the work's root, which every turn's lease is under. */
function terminalLease(identity) {
  return identity?.lineage?.campaign_id || identity?.lineage?.lease_id || null;
}

/**
 * A person's terminal onto the session's harness, through the session door:
 * the broker checks the work's root lease is live and that `uid` is the owner
 * the kernel named when the session started, and records axis.terminal.attach
 * (broker/checks.js). Without a broker process the same check runs here.
 *
 * @returns {{ok:boolean, reason:string|null, lease_id?:string, lease_epoch?:number}}
 */
export function attachTerminal(sink, { identity, uid, sandbox_id, rows, cols } = {}) {
  const args = { session: identity?.session, lease_id: terminalLease(identity), uid, sandbox_id, rows, cols };
  if (sink?.brokerRemote) return sink.brokerRemote.attachTerminal(args);
  if (!sink?.ok?.() || typeof sink.runInWriteTx !== "function") return { ok: false, reason: LEASE_CODE.store_unavailable };
  return attachTerminalChecked(sink, args);
}

/** Whether an attached terminal may stay: its lease still lives at the epoch it was attached at. */
export function checkTerminal(sink, { lease_id, lease_epoch } = {}) {
  if (sink?.brokerRemote) return sink.brokerRemote.checkTerminal({ lease_id, lease_epoch });
  if (!sink?.ok?.()) return { ok: false, reason: LEASE_CODE.store_unavailable };
  return checkTerminalChecked(sink, { lease_id, lease_epoch });
}

/** The end of an attach, recorded: bytes each way, the filter's drops by kind, and why. */
export function detachTerminal(sink, { identity, lease_id, uid, sandbox_id, bytes_out, bytes_in, dropped, reason } = {}) {
  const args = { session: identity?.session, lease_id, uid, sandbox_id, bytes_out, bytes_in, dropped, reason };
  if (sink?.brokerRemote) return sink.brokerRemote.detachTerminal(args);
  if (!sink?.ok?.() || typeof sink.runInWriteTx !== "function") return { ok: false, reason: LEASE_CODE.store_unavailable };
  return detachTerminalChecked(sink, args);
}

/**
 * Mint the per-turn child lease under `parent_lease_id` (the lease the session
 * presented, a subagent's own) or else the durable work-root. The proxy PROPOSES
 * the envelope (an EVENTS-plane row); this is the only place it becomes STATE —
 * the broker GRANTS, and it derives the approval requirement from the ENVELOPE
 * itself (it does NOT trust the proposal plane's `approval` field): WriteCapable
 * requires an explicit `approver`; without one the turn is DOWNGRADED to ReadOnly
 * (fail-closed) and minted without its egress claim, so every turn has its own
 * attributable lease at the GRANTED envelope. The policy digest is computed (and
 * H0-verified) for the effective envelope here — a stale/forged caller digest is
 * never trusted. A
 * revoked/draining root makes the mint fail parent_not_active (the cascade),
 * which holds the turn. A child of a lease that has an envelope (a subagent
 * under its turn, a subagent's turn under the subagent) gets at most that
 * envelope, only the egress and AXIS capabilities that lease holds, and none
 * when it is narrowed (`capped`).
 *
 * `subagent` mints a subagent's lease: one level below the nearest subagent
 * above it, refused (subagent_depth, subagent_fanout, subagent_limit) beyond
 * GAS_DELEGATE_DEPTH levels or GAS_DELEGATE_MAX_CHILDREN running under the
 * parent or GAS_DELEGATE_MAX_LIVE running in the work (shared/subagent_limits.js).
 * `plan_digest` stamps an execution lease minted for an approved plan
 * (gateway/planning.js); catalog children inherit it from the parent.
 * `ttl_sec` shortens the lease's expiry, so a subagent whose gateway died
 * stops counting and its work expires.
 *
 * @returns {{minted:boolean, held:boolean, capped?:boolean, depth?:number|null, envelope?:string, policyDigest?:string|null, lease:object|null, reason?:string}|null}
 *   null when the sink is not a ledger (unit-test memSink).
 */
export function commitTurnChild(sink, {
  identity,
  envelope,
  approval = null,
  approver = null,
  approval_id = null,
  parent_lease_id = null,
  egress = [],
  catalog = null,
  category = null,
  plan_digest = null,
  subagent = false,
  ttl_sec = null,
  tools = [],
  succeeds = null,
  env = process.env,
} = {}) {
  if (sink?.brokerRemote) {
    // The broker process mints from its own catalog, not this one, and
    // against its own record of approval_id.
    return sink.brokerRemote.commitTurnChild({
      identity,
      envelope,
      approval,
      approver,
      approval_id,
      parent_lease_id,
      egress,
      category,
      plan_digest,
      subagent,
      ttl_sec,
      tools,
      succeeds,
      env,
    });
  }
  sweepAuthority(sink, env);
  // What is in force now. After an edit narrowed the catalog, the turn gets
  // no more than the narrowed row, so it fits from its first call.
  const now = sink?.authorityCatalog?.current?.() ?? null;
  if (now) catalog = now.catalog;
  if (now?.changed && category) {
    ({ envelope, egress, approval } = turnGrantFromCatalog(catalog, { envelope, egress, category, approval, subagent }));
  }
  // Derive the hold from the envelope, not the proposal plane. WriteCapable (and
  // any require_approval proposal) needs an explicit approver; else downgrade.
  let effective = envelope ?? ENVELOPE.ReadOnly;
  let held = false;
  if ((effective === ENVELOPE.WriteCapable || approval === "require_approval") && !approver) {
    effective = ENVELOPE.ReadOnly;
    held = true;
  }
  if (!sink?.ok?.() || typeof sink.applyLeaseCommand !== "function") return null;
  const parent =
    parent_lease_id ||
    identity?.lineage?.campaign_id ||
    identity?.lineage?.lease_id ||
    null;
  if (!parent) {
    return { minted: false, held: true, lease: null, reason: "no_root" };
  }
  const store = sink.leases?.() ?? null;
  const above = store?.get(parent) ?? null;
  // A row outside the rows the work started with grants nothing, and no
  // approval lifts that: the turn is ReadOnly and not held.
  const rows = rowsInForce(store, parent, catalog, env);
  const outside = rows && category && catalogRow(catalog, category) && !rows.has(category) ? category : null;
  if (outside) {
    effective = ENVELOPE.ReadOnly;
    held = false;
  }
  let depth = null;
  if (subagent) {
    depth = subagentDepthAt(store, parent) + 1;
    const limits = subagentLimits(env);
    const refused =
      depth > limits.depth
        ? "subagent_depth"
        : (store?.liveSubagentChildren?.(parent) ?? 0) >= limits.children
          ? "subagent_fanout"
          : (store?.liveSubagents?.(above?.campaign_id ?? parent) ?? 0) >= limits.live
            ? "subagent_limit"
            : null;
    if (refused) return { minted: false, held: true, lease: null, reason: refused, depth, limits };
  }
  // Never wider than the lease it is minted under. A work-root has no envelope
  // of its own, so a turn under it keeps the one it was granted.
  const ceiling = above?.envelope ?? null;
  const capped = !envelopeWithin(ceiling, effective);
  if (capped) effective = normalizeEnvelope(ceiling);
  const within = (grants, parentGrants, normalize) => (ceiling ? grantsWithin(parentGrants, grants, normalize) : grants);
  // The AXIS capabilities come from the broker's own catalog row for the turn's
  // category, not from the proposal, and only when the turn got the row's envelope.
  const axis = held || capped || outside ? [] : within(rowCapabilities(catalog, category, effective), above?.axis, normalizeAxis);
  // Fail-closed policy selection for the EFFECTIVE envelope (don't trust a caller digest).
  const sel = selectPolicyForLease({ envelope: effective, axis }, env);
  // What this lease is granted under; the writer revokes it once it no longer fits.
  // A held turn is ReadOnly with nothing of its row until the approval is given.
  const label = !held && !outside && category && catalogRow(catalog, category) ? category : null;
  const stamp = stampText({
    kind: subagent ? STAMP_KIND.subagent : STAMP_KIND.turn,
    label,
    row: rowDigest(catalog, label),
    approved: Boolean(approver) && !held,
    tools,
  });
  const lease_id = randomUUID();
  const mint = sink.applyLeaseCommand({
    command_id: `mint:${lease_id}`,
    op: LEASE_OP.mint,
    lease_id,
    parent_lease_id: parent,
    envelope: sel.envelope,
    policy_digest: sel.policyDigest,
    egress: held || capped || outside ? [] : within(egress, above?.egress, normalizeEgress),
    axis: sel.axis ?? [],
    // An execution lease is minted for the approved plan with this digest.
    ...(typeof plan_digest === "string" && plan_digest ? { plan_digest } : {}),
    authority_epoch: stamp,
    ...(depth ? { subagent_depth: depth } : {}),
    ...(Number.isInteger(ttl_sec) && ttl_sec > 0 ? { ttl_sec } : {}),
    ...(replacesForAuthority(sink, succeeds, parent, { tools, env }) ? { succeeds } : {}),
  });
  if (!mint?.ok) {
    return {
      minted: false,
      held: true,
      lease: mint?.lease ?? null,
      reason: mint?.code || "mint_failed",
    };
  }
  if (outside) emitOutsideCeiling(sink, identity, mint.lease, outside, rows);
  // policyReason: why the child is ReadOnly when the effective envelope's policy did not verify.
  return {
    minted: true,
    held,
    capped,
    depth,
    envelope: sel.envelope,
    policyDigest: sel.policyDigest,
    policyReason: sel.verified ? null : sel.reason,
    lease: mint.lease,
    ...(outside ? { outside_ceiling: outside, ceiling: [...rows].sort() } : {}),
  };
}

function emitOutsideCeiling(sink, identity, lease, label, rows) {
  sink.insertEvent?.({
    event: "axis.ceiling.outside",
    time: Date.now() / 1000,
    identity: identity?.identityBlock?.() ?? null,
    lease_id: lease?.lease_id ?? null,
    campaign_id: lease?.campaign_id ?? null,
    label,
    rows: [...rows].sort(),
  });
}

function catalogRow(catalog, label) {
  return (Array.isArray(catalog?.rows) ? catalog.rows : []).find((r) => r.label === label) ?? null;
}

// Inside a write transaction: revoke a lease that no longer fits, and say
// what changed: the row version it was granted under and the one in force
// now, and the field (leaseFits `changed`) as the lease held it and as the
// row grants it now.
function revokeForAuthority(sink, lease, stamp, reason, { catalog = null, changed = null, ...extra } = {}) {
  const revoke = sink.applyLeaseNested({ command_id: authorityRevokeId(lease.lease_id), op: LEASE_OP.revoke, lease_id: lease.lease_id });
  const now = catalog ?? sink.authorityCatalog?.current?.() ?? null;
  sink.insertEvent({
    event: "axis.authority.changed",
    time: Date.now() / 1000,
    lease_id: lease.lease_id,
    campaign_id: lease.campaign_id ?? null,
    lease_epoch: lease.lease_epoch ?? null,
    reason,
    kind: stamp?.kind ?? null,
    label: stamp?.label ?? null,
    granted: stamp?.row ?? null,
    current: stamp?.label ? rowDigest(now?.catalog ?? null, stamp.label) : null,
    catalog: now?.digest ?? null,
    changed,
    ...extra,
    revoked: revoke.ok === true,
  });
  return revoke.ok === true;
}

/**
 * Revoke every lease in force that no longer fits the catalog in force
 * or the rows its work may reach now (fitsNow), once per change of the catalog file
 * and once at the writer's start, so a lease minted before a restart is
 * checked against what the writer loaded. Leases that still fit carry on.
 * Returns the ids revoked.
 */
export function sweepAuthority(sink, env = process.env) {
  if (sink?.brokerRemote) return [];
  notePolicyVersions(sink);
  const holder = sink?.authorityCatalog;
  if (!holder || typeof sink.runInWriteTx !== "function" || !sink.ok?.()) return [];
  const now = holder.current();
  if (sink.authoritySwept === now.digest) return [];
  const out = sink.runInWriteTx(() => {
    const revoked = [];
    const store = sink.leases();
    for (const lease of store?.stampedLive?.() ?? []) {
      const stamp = parseStamp(lease.authority_epoch);
      const fit = fitsNow(store, lease, stamp, now.catalog, env);
      if (!fit.ok && revokeForAuthority(sink, lease, stamp, fit.reason, { catalog: now, changed: fit.changed })) revoked.push(lease.lease_id);
    }
    return { revoked };
  });
  if (!Array.isArray(out?.revoked)) return [];
  sink.authoritySwept = now.digest;
  return out.revoked;
}

/**
 * The policy files' versions now, as this writer's tracker reads them
 * (shared/policy_versions.js), after recording any change since the last
 * one it recorded (axis.policy.changed). Null without a tracker.
 */
export function notePolicyVersions(sink) {
  const tracker = sink?.brokerRemote ? null : sink?.policyVersions;
  if (!tracker) return null;
  const { versions, changed } = tracker.check();
  if (!changed.length) return versions;
  if (typeof sink.runInWriteTx !== "function" || !sink.ok?.()) return versions;
  const written = sink.runInWriteTx(() => {
    sink.insertEvent({ event: "axis.policy.changed", time: Date.now() / 1000, changed, versions });
    return true;
  });
  if (written === true) tracker.accept(versions);
  return versions;
}

// What a call's admission record says it ran under besides its policy: the
// lease's row and the catalog in force, and the admission rules the gateway
// judged it by against the writer's.
function admittedUnder(sink, lease, { versions = null, rules = null } = {}) {
  const stamp = parseStamp(lease?.authority_epoch);
  return {
    label: stamp?.label ?? null,
    row: stamp?.row ?? null,
    catalog: sink.authorityCatalog?.current?.().digest ?? null,
    ...(versions?.admission_rules ? { admission_rules: versions.admission_rules } : {}),
    ...(rules ? { rules } : {}),
  };
}

// Whether a new lease under `parent` replaces `lease_id` because its authority
// changed, and so continues its lease_epoch (lease_authority.js `succeeds`).
// A caller's claim is only taken for a sibling the writer revoked, or would
// revoke, for authority.
function replacesForAuthority(sink, lease_id, parent, { tools = [], env = process.env } = {}) {
  if (typeof lease_id !== "string" || !lease_id) return false;
  const store = sink?.leases?.() ?? null;
  const row = store?.get?.(lease_id) ?? null;
  if (!row || row.parent_lease_id !== parent) return false;
  return Boolean(store.applied?.(authorityRevokeId(lease_id))) || !authorityStatus(sink, { lease_id, tools, env }).ok;
}

// The lease, or the nearest one above it, that is no longer in force because
// the writer revoked it for authority; null when none was.
function authorityRevoked(store, lease_id) {
  let row = store?.get?.(lease_id) ?? null;
  for (let hops = 0; row && hops < 64; hops += 1) {
    if (row.state !== LEASE_STATE.ACTIVE && row.state !== LEASE_STATE.COMPLETING) {
      return store.applied?.(authorityRevokeId(row.lease_id)) ? row.lease_id : null;
    }
    row = row.parent_lease_id ? store.get(row.parent_lease_id) : null;
  }
  return null;
}

/**
 * Is `lease_id` still within what it was granted under, as this ledger's
 * writer sees it now? Not ok only for authority: the lease or one above it
 * was revoked because it no longer fit (`revoked`), it does not fit now, or
 * a turn's lease is offered `tools` its stamp lacks (`tools_added`). A lease
 * revoked for any other reason, or unknown, is ok here.
 * @returns {{ ok: boolean, reason: string|null, revoked_lease_id?: string, added?: string[] }}
 */
export function authorityStatus(sink, { lease_id, tools = [], env = process.env } = {}) {
  if (sink?.brokerRemote) return sink.brokerRemote.authorityStatus({ lease_id, tools });
  if (!lease_id) return { ok: true, reason: null };
  sweepAuthority(sink, env);
  const store = sink?.leases?.() ?? null;
  const revoked = authorityRevoked(store, lease_id);
  if (revoked) return { ok: false, reason: "revoked", revoked_lease_id: revoked };
  const row = store?.get?.(lease_id) ?? null;
  const stamp = parseStamp(row?.authority_epoch);
  if (!row || !stamp) return { ok: true, reason: null };
  const fit = fitsNow(store, row, stamp, sink.authorityCatalog?.current?.().catalog ?? null, env);
  if (!fit.ok) return fit;
  const added = toolsAdded(stamp, tools);
  return added.length ? { ok: false, reason: "tools_added", added } : { ok: true, reason: null };
}

/** One catalog snapshot for the complete request (including tools) and the
 *  subset of grants the approver can release, checked again by the broker. */
export function currentAuthority(sink, { label = null, labels = [], selected = labels, tools = [] } = {}) {
  if (sink?.brokerRemote) return sink.brokerRemote.currentAuthority({ label, labels, selected, tools });
  const catalog = sink?.authorityCatalog?.current?.()?.catalog ?? null;
  return { id: authorityId(catalog, { label, labels: selected, tools }), grant_id: authorityId(catalog, { label, labels }) };
}

/** The gateway holds the work lock from reading the staging through making
 *  the head visible. The writer orders its exact version digest against
 *  revocation in the same IMMEDIATE transaction as the authority checks.
 *  Without a fence this only checks recovery / obtains the rule for review. */
export function stagingAuthority(sink, args, { env = process.env } = {}) {
  if (sink?.brokerRemote) return sink.brokerRemote.stagingAuthority(args);
  const refuse = (not_live) => ({ ok: false, not_live });
  const { work, asking, sources = [], writers = [], rows = [], fence = null } = args ?? {};
  if (!sink?.ok?.() || !sink.runInWriteTx || !work || safeLeaseId(work) !== work) return refuse("work");
  if (!Array.isArray(sources) || !Array.isArray(writers) || !Array.isArray(rows)) return refuse("source");
  const result = sink.runInWriteTx(() => {
    const store = sink.leases();
    const catalog = sink.authorityCatalog?.current?.()?.catalog;
    const now = Date.now() / 1000;
    const live = (id) => liveLease(sink, id, { now });
    const root = live(work);
    if (!root.ok || root.row.parent_lease_id || stagingCatalogRefusal(catalog)) return refuse("work");
    if (asking !== undefined) {
      const turn = live(asking);
      if (!turn.ok || turn.row.campaign_id !== work || !fitsNow(store, turn.row, parseStamp(turn.row.authority_epoch), catalog, env).ok) return refuse("turn");
    }
    const labels = new Set(rows);
    const publishers = new Set(writers);
    const checked = new Set();
    for (const source of sources) {
      if (!source?.lease_id || safeLeaseId(source.lease_id) !== source.lease_id) return refuse("source");
      const { ok, row } = live(source.lease_id);
      const stamp = parseStamp(row?.authority_epoch);
      if (!row || row.campaign_id !== work || !stamp?.label || stamp.label !== source.row || !fitsNow(store, row, stamp, catalog, env).ok) return refuse("source");
      // A normal turn may leave versions for recovery under its live
      // minter. An explicit stop, expiry or unverified ancestor may not,
      // nor work built on what a stopped lease made.
      if (!ok && !(store.endedWithTurn(row.lease_id) && live(row.parent_lease_id).ok && dependencyStanding(sink, row.lease_id, { now }).ok)) {
        return refuse("source");
      }
      if (publishers.has(row.lease_id)) {
        const grant = catalog.rows.find((r) => r.label === stamp.label);
        if (grant?.project !== "publish" || !row.envelope || row.envelope === ENVELOPE.ReadOnly) return refuse("source");
      }
      checked.add(row.lease_id);
      labels.add(stamp.label);
    }
    if (writers.some((id) => !checked.has(id))) return refuse("source");
    const rule = approverRuleFor(catalog, [...labels]);
    if (!fence) return { ok: true, rule };
    const { staging_id, generation, digest, approved_rule } = fence;
    if (!writers.length || !staging_id || safeLeaseId(staging_id) !== staging_id || !Number.isSafeInteger(generation) || generation < 1 ||
        typeof digest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(digest)) return refuse("source");
    if (approved_rule !== undefined && approved_rule !== rule) return { ok: false, changed: "approver_rule" };
    const authority = store?.authorityTip?.() ?? null;
    sink.insertEvent({
      event: "axis.staging.fence", time: now, lease_id: work, staging_id, generation, digest,
      asking: asking ?? null, sources: [...checked], writers: [...publishers], rule,
      ...(authority ? { authority } : {}),
    });
    return { ok: true, rule, digest };
  });
  return typeof result?.ok === "boolean" ? result : refuse("work");
}

/**
 * Before a lease receives other leases' work (a staging bring-up, a
 * sub-agent's changes delivered to its turn): one write that records, for
 * each of `sources` ({ lease_id, commits }), that `lease_id` depends on that
 * lease's work (LeaseAuthority.recordDependencyNested). Not ok means the work
 * must not reach the lease, and nothing was recorded: the lease is not live,
 * a source's work no longer stands (dependency_not_active, naming it in
 * `dependency`), a source is outside the work, or the ledger could not
 * record. A source that is the lease itself is skipped.
 */
export function recordLeaseDependencies(sink, { lease_id, sources = [] } = {}) {
  if (sink?.brokerRemote) return sink.brokerRemote.recordLeaseDependencies({ lease_id, sources });
  const refused = (reason, dependency = null) => ({ ok: false, reason, dependency, recorded: [] });
  if (!sink?.ok?.() || typeof sink.runInWriteTx !== "function") return refused(LEASE_CODE.store_unavailable);
  if (!lease_id || safeLeaseId(lease_id) !== lease_id || !Array.isArray(sources) || sources.length > MAX_DEPENDENCIES) {
    return refused(LEASE_CODE.invalid_op);
  }
  const ids = [];
  for (const s of sources) {
    const source = typeof s?.lease_id === "string" && safeLeaseId(s.lease_id) === s.lease_id ? s.lease_id : null;
    if (!source) return refused(LEASE_CODE.invalid_op);
    if (source !== lease_id && !ids.includes(source)) ids.push(source);
  }
  const out = sink.runInWriteTx(() => {
    const store = sink.leases();
    if (typeof store?.recordDependencyNested !== "function") return refused(LEASE_CODE.store_unavailable);
    const now = Date.now() / 1000;
    const live = liveLease(sink, lease_id, { now });
    if (!live.ok) return refused(live.reason, live.dependency ?? null);
    for (const id of ids) {
      const row = store.getVerified(id);
      if (!row) return refused(LEASE_CODE.not_found, id);
      if (row.campaign_id !== live.row.campaign_id) return refused("dependency_outside_work", id);
    }
    const standing = dependencyStanding(sink, lease_id, { now, sources: ids });
    if (!standing.ok) return refused(standing.reason, standing.dependency);
    const recorded = [];
    for (const id of ids) {
      const r = store.recordDependencyNested(lease_id, id, { commits: sources.find((s) => s.lease_id === id).commits });
      if (!r.ok) throw new Error(`recording ${lease_id}'s dependency on ${id}: ${r.code}`);
      if (r.recorded) recorded.push(id);
    }
    return { ok: true, reason: null, dependency: null, recorded };
  });
  return typeof out?.ok === "boolean" ? out : refused(LEASE_CODE.store_unavailable);
}

/** The leases a built-in web request may route over, from one writer
 *  snapshot. A sibling never suffices without its live turn. A turn whose
 *  own lease only holds work that was stopped since is still going on: that
 *  lease grants nothing, and a sibling that received none of the work keeps
 *  its web item. Use the lease's actual (possibly narrowed) egress, never the
 *  row's full list. */
export function webAuthority(sink, { turn_id, siblings = [], tools = [], env = process.env }) {
  if (sink?.brokerRemote) return sink.brokerRemote.webAuthority({ turn_id, siblings, tools });
  if (!turn_id || !sink?.ok?.() || !sink.runInWriteTx) return null;
  sweepAuthority(sink, env);
  const result = sink.runInWriteTx(() => {
    const catalog = sink.authorityCatalog?.current?.()?.catalog;
    if (!catalog) return null;
    const now = Date.now() / 1000;
    // liveLease judges the received work last: refused for it, the lease and
    // every one above it are ACTIVE and within their deadlines.
    const fitting = (id, kind) => {
      const { ok, reason, row } = liveLease(sink, id, { now });
      const stands = ok || reason === "dependency_not_active" || reason === "dependency_limit";
      const stamp = parseStamp(row?.authority_epoch);
      if (!stands || stamp?.kind !== kind || !fitsNow(sink.leases(), row, stamp, catalog, env).ok) return null;
      return { row, stamp, ok };
    };
    const primary = fitting(turn_id, STAMP_KIND.turn);
    if (!primary || toolsAdded(primary.stamp, tools).length) return null;
    const grants = [];
    for (const id of [turn_id, ...siblings]) {
      const turn = id === turn_id;
      const candidate = turn ? primary : fitting(id, STAMP_KIND.child);
      if (!candidate?.ok || candidate.row.parent_lease_id !== primary.row.parent_lease_id) continue;
      const { row, stamp: { label } } = candidate;
      const policy = catalogRow(catalog, label);
      if (!policy) continue;
      const authority_id = authorityId(catalog, { label: primary.stamp.label, labels: [label], tools });
      if (!authority_id) continue;
      grants.push({
        lease_id: id, turn, label, authority_id,
        grant: { envelope: row.envelope, project: policy.project ?? "publish", egress: row.egress ?? [], axis: row.axis ?? [] },
      });
    }
    return grants;
  });
  return Array.isArray(result) ? result : null;
}

/** One writer-side read for an outside send. Repeated at dispatch, after any
 *  approval or consult. The caller supplies candidate lease ids, never their
 *  rows, their liveness, or a copy of the catalog. A proposed extension is
 *  not a grant: only the approver's record of it, on its own socket, makes
 *  the tool a grant (`approved_row`) for the rest of `session`, and under
 *  `taint_ref` (null when untainted) only if the approver was shown that
 *  taint. Unlike a
 *  web request, it also needs the work the turn's own lease received to
 *  stand: the model may have read that work, and a send can carry it out. */
export function outsideAuthority(sink, { turn_id, siblings = [], offered, tool, tools = [], session = null, taint_ref = null, env = process.env }) {
  if (sink?.brokerRemote) return sink.brokerRemote.outsideAuthority({ turn_id, siblings, offered, tool, tools, session, taint_ref });
  if (!sink?.ok?.() || !turn_id || !offered || !tool?.startsWith(`${offered}@`)) return null;
  sweepAuthority(sink, env);
  const now = sink.authorityCatalog?.current?.();
  const catalog = now?.catalog;
  const scoped = catalogScopesTools(catalog);
  const store = sink.leases();
  const live = (id, kind) => {
    const { ok, row } = liveLease(sink, id, { now: Date.now() / 1000 });
    const stamp = parseStamp(row?.authority_epoch);
    if (!ok || stamp?.kind !== kind || !fitsNow(store, row, stamp, catalog, env).ok) return null;
    return { row, stamp };
  };
  const primary = live(turn_id, STAMP_KIND.turn);
  if (!primary || !primary.stamp.tools.includes(tool) || toolsAdded(primary.stamp, tools).length) return null;
  const turn = { lease_id: turn_id, envelope: primary.row.envelope };
  const digest = `sha256:${createHash("sha256").update(JSON.stringify([now?.digest, catalog])).digest("hex")}`;
  const grants = [];
  for (const id of [turn_id, ...siblings]) {
    const candidate = id === turn_id ? primary : live(id, STAMP_KIND.child);
    if (!candidate || candidate.row.parent_lease_id !== primary.row.parent_lease_id) continue;
    const chain = leaseRows(store, catalog, id);
    if (scoped && (!candidate.stamp.label || chain[0]?.label !== candidate.stamp.label || !rowsGrantTool(catalog, chain, offered))) continue;
    const row = chain[0] && { ...chain[0] };
    for (const parent of chain.slice(1)) row.destinations = narrowerDestinations(row.destinations, parent.destinations);
    grants.push({ lease_id: id, label: candidate.stamp.label, row, by: id === turn_id ? "turn" : "sibling" });
  }
  // A tool-specific exception on this turn never widens a named ancestor. A
  // row that needs approval is never an extension: only the turn's approval,
  // which the approver records here, mints it.
  const extend = scoped && primary.stamp.label && !leaseRows(store, catalog, primary.row.parent_lease_id).length;
  // Nor does an approver add a row outside those the work may reach now, or
  // one they added before the work's rows were narrowed still grant.
  const rows = extend ? rowsInForce(store, turn_id, catalog, env) : null;
  const extensions = extend
    ? catalog.rows.filter((row) => (!rows || rows.has(row.label)) && row.approval !== "require_approval" && rowsGrantTool(catalog, [row], offered))
        .map((row) => ({ ...row, row_digest: rowDigest(catalog, row.label) }))
    : [];
  // A tool the approver added for this session is granted under the turn's
  // lease, on the approver's record here, while the row is unchanged. A yes
  // given before the session read untrusted content does not count after it.
  if (extend) {
    for (const rec of sink.outsideToolApprovals?.({ session, parent_lease_id: primary.row.parent_lease_id, tool }) ?? []) {
      if (taint_ref !== null && rec.taint_ref !== taint_ref) continue;
      const row = extensions.find((r) => r.label === rec.category);
      if (!row || rec.row_digest !== row.row_digest) continue;
      grants.push({ lease_id: turn_id, label: row.label, row: { ...row }, by: "approved_row", approval_id: rec.approval_id });
      break;
    }
  }
  return { turn, digest, scoped, grants, extensions };
}

/**
 * The turn lease `from_lease_id` no longer holds what it was granted under
 * (authorityStatus, with the `tools` offered now), and `to_lease_id` admits
 * the turn again. The old lease is revoked for authority if it is not
 * already. Each catalog child of it that is still in force, still fits, and
 * is within the new lease is minted under the new one with the same grant
 * and stamp, and the old child is revoked. A child that does not fit, or a
 * subagent's lease (its run is bound to its id), ends with the old lease.
 * One write.
 * @returns {{ carried: {from: string, to: string, label: string|null}[], dropped: {lease_id: string, label: string|null, reason: string}[], reason?: string }}
 */
export function carryChildren(sink, { from_lease_id, to_lease_id, tools = [], env = process.env } = {}) {
  if (sink?.brokerRemote) return sink.brokerRemote.carryChildren({ from_lease_id, to_lease_id, tools });
  const none = (reason) => ({ carried: [], dropped: [], reason });
  if (!sink?.ok?.() || typeof sink.runInWriteTx !== "function") return none("store_unavailable");
  const store = sink.leases();
  const from = store?.get(from_lease_id) ?? null;
  const to = store?.get(to_lease_id) ?? null;
  if (!from || !to) return none("unknown_lease");
  const status = authorityStatus(sink, { lease_id: from.lease_id, tools, env });
  if (status.ok) return none("still_granted");
  if (to.state !== LEASE_STATE.ACTIVE || to.campaign_id !== from.campaign_id || to.parent_lease_id !== from.parent_lease_id) {
    return none("not_a_readmission");
  }
  const catalog = sink.authorityCatalog?.current?.().catalog ?? null;
  const out = sink.runInWriteTx(() => {
    const carried = [];
    const dropped = [];
    if (status.reason !== "revoked") {
      revokeForAuthority(sink, from, parseStamp(from.authority_epoch), status.reason, {
        changed: status.changed ?? null,
        ...(status.added ? { added: status.added } : {}),
      });
    }
    for (const child of store.children(from.lease_id)) {
      const stamp = parseStamp(child.authority_epoch);
      const drop = (reason) => dropped.push({ lease_id: child.lease_id, label: stamp?.label ?? null, reason });
      if (child.state !== LEASE_STATE.ACTIVE) {
        if (store.applied?.(authorityRevokeId(child.lease_id))) drop("revoked");
        continue;
      }
      if (child.subagent_depth != null) {
        drop("subagent");
        continue;
      }
      if (stamp?.kind !== STAMP_KIND.child) {
        drop("unstamped");
        continue;
      }
      const fit = fitsNow(store, child, stamp, catalog, env);
      if (!fit.ok) {
        drop(fit.reason);
        continue;
      }
      const egress = child.egress ?? [];
      const axis = child.axis ?? [];
      if (
        !envelopeWithin(to.envelope, child.envelope) ||
        grantsWithin(to.egress, egress, normalizeEgress).length !== egress.length ||
        grantsWithin(to.axis, axis, normalizeAxis).length !== axis.length
      ) {
        drop("exceeds_parent");
        continue;
      }
      const sel = selectPolicyForLease({ envelope: child.envelope, axis }, env);
      const granted = sel.verified && sel.envelope === child.envelope;
      const lease_id = randomUUID();
      const mint = sink.applyLeaseNested({
        command_id: `carry:${child.lease_id}:${to.lease_id}`,
        op: LEASE_OP.mint,
        lease_id,
        succeeds: child.lease_id,
        parent_lease_id: to.lease_id,
        envelope: child.envelope,
        egress,
        policy_digest: granted ? sel.policyDigest : null,
        axis: granted ? (sel.axis ?? []) : [],
        authority_epoch: child.authority_epoch,
      });
      if (!mint?.ok) {
        drop(mint?.code || "mint_failed");
        continue;
      }
      sink.applyLeaseNested({ command_id: endCommandId(LEASE_END.replaced, child.lease_id), op: LEASE_OP.revoke, lease_id: child.lease_id });
      sink.insertEvent({
        event: "axis.authority.carried",
        time: Date.now() / 1000,
        lease_id,
        lease_epoch: mint.lease?.lease_epoch ?? null,
        from_lease_id: child.lease_id,
        from_lease_epoch: child.lease_epoch ?? null,
        parent_lease_id: to.lease_id,
        from_parent_lease_id: from.lease_id,
        label: stamp.label,
        granted: stamp.row,
        envelope: child.envelope,
      });
      carried.push({ from: child.lease_id, to: lease_id, label: stamp.label });
    }
    return { carried, dropped };
  });
  return Array.isArray(out?.carried) ? out : none("store_unavailable");
}

/**
 * Apply catalog mint decisions. Selector scores are not a grant.
 * require_approval never gets a lease_id. Broker allocates ids.
 */
/** Revoke a lease and every descendant. Next admit on those ids refuses.
 *  `end` (a LEASE_END) says the lease ended as work ends, not stopped; the
 *  ledger holds it to that (LeaseAuthority.endedNormally). A lease without
 *  one is retired: a stop. Its descendants end with it (coneEndId). */
export function retireLeaseCone(sink, lease_id, { end = null } = {}) {
  const ending = Object.values(LEASE_END).includes(end) ? end : null;
  if (sink?.brokerRemote) return lease_id ? sink.brokerRemote.retireLeaseCone(lease_id, ending ? { end: ending } : {}) : [];
  if (!lease_id || typeof sink?.applyLeaseCommand !== "function") return [];
  const store = typeof sink.leases === "function" ? sink.leases() : null;
  const ids = typeof store?.cone === "function" ? store.cone(lease_id) : [lease_id];
  const revoked = [];
  for (const id of ids) {
    const r = sink.applyLeaseCommand({
      command_id: id !== lease_id ? coneEndId(lease_id, id) : ending ? endCommandId(ending, id) : `retire:${id}`,
      op: LEASE_OP.revoke,
      lease_id: id,
    });
    if (r?.ok) revoked.push(id);
  }
  return revoked;
}

/**
 * Revoke a turn's lease and every descendant but the leases of `keep` that froze
 * an export, and the leases between those and the turn's: the push, in a later
 * turn, needs its writer and the writer's ancestors ACTIVE (walkForPublish).
 * Nothing is kept on a path with a subagent's lease on it, whose run would go on.
 * `over` says the turn itself is over, rather than its lease replaced or narrowed
 * while it goes on: a mail a person confirmed may still be sent (broker/checks.js).
 * With `aside`, the turn is over but its lease waits for a later turn, so only
 * what is under it ends, each as work that is over (asideEndId): the end of a
 * cone counts as one only once its top has ended (endedNormally).
 */
export function retireTurnCone(sink, lease_id, keep = [], { over = false, aside = false } = {}) {
  const none = { revoked: [], kept: [] };
  if (sink?.brokerRemote) return lease_id ? sink.brokerRemote.retireTurnCone(lease_id, keep, { over, aside }) : none;
  if (!lease_id || typeof sink?.applyLeaseCommand !== "function") return none;
  const store = typeof sink.leases === "function" ? sink.leases() : null;
  const ids = typeof store?.cone === "function" ? store.cone(lease_id) : [lease_id];
  const inCone = new Set(ids);
  const kept = new Set();
  for (const id of new Set(Array.isArray(keep) ? keep : [])) {
    if (!inCone.has(id) || typeof sink.hasFrozenExport !== "function" || !sink.hasFrozenExport(id)) continue;
    const path = [];
    let row = store?.get?.(id);
    while (row && inCone.has(row.lease_id) && !path.includes(row.lease_id)) {
      path.push(row.lease_id);
      if (row.lease_id === lease_id) break;
      row = row.parent_lease_id ? store.get(row.parent_lease_id) : null;
    }
    if (path[path.length - 1] !== lease_id) continue;
    if (path.some((p) => store.get(p)?.subagent_depth != null)) continue;
    for (const p of path) kept.add(p);
  }
  const revoked = [];
  for (const id of ids) {
    if (kept.has(id) || (aside && id === lease_id)) continue;
    const r = sink.applyLeaseCommand({
      // Only this turn (or a sibling ended as a turn) may leave staging
      // for recovery. Descendants and explicit stops never get this mark.
      command_id: id === lease_id ? `${over ? "turn-over" : "turn-end"}:${id}` : aside ? asideEndId(lease_id, id) : coneEndId(lease_id, id),
      op: LEASE_OP.revoke,
      lease_id: id,
    });
    if (r?.ok) revoked.push(id);
  }
  return { revoked, kept: [...kept] };
}

/**
 * How wide a sibling of `turn_lease_id` may be minted under `parent_lease_id`:
 * no wider than the parent, and WriteCapable only beside a turn lease that is
 * (the broker grants that only with an approver). False when the turn lease
 * is not an ACTIVE lease under that parent.
 */
export function siblingCap(store, { parent_lease_id, turn_lease_id }) {
  const turn = turn_lease_id ? store?.get?.(turn_lease_id) ?? null : null;
  if (!turn || turn.state !== LEASE_STATE.ACTIVE || turn.parent_lease_id !== parent_lease_id) return false;
  const parent = store.get(parent_lease_id)?.envelope ?? null;
  const own = turn.envelope === ENVELOPE.WriteCapable ? ENVELOPE.WriteCapable : ENVELOPE.ExecuteLocal;
  return envelopeWithin(parent, own) ? own : parent;
}

/**
 * Whether `lease`, a sibling an earlier turn minted, may stand beside
 * `turn_lease_id` as it is now: ACTIVE under `parent_lease_id`, within
 * siblingCap and `maxEnvelope`, and within the lease the session presented
 * (`presented_lease_id`) when that has an envelope, as a new sibling would be.
 */
export function siblingFits(store, lease, { parent_lease_id, turn_lease_id, maxEnvelope = null, presented_lease_id = null } = {}) {
  if (!lease || lease.state !== LEASE_STATE.ACTIVE || lease.parent_lease_id !== parent_lease_id) return false;
  const envelope = lease.envelope ?? ENVELOPE.ReadOnly;
  const cap = siblingCap(store, { parent_lease_id, turn_lease_id });
  if (cap === false || !envelopeWithin(cap, envelope)) return false;
  if (maxEnvelope && !envelopeWithin(maxEnvelope, envelope)) return false;
  if (!presented_lease_id) return true;
  const presented = store?.get?.(presented_lease_id) ?? null;
  if (!presented) return false;
  if (!presented.envelope) return true;
  const egress = lease.egress ?? [];
  const axis = lease.axis ?? [];
  return (
    envelopeWithin(presented.envelope, envelope) &&
    grantsWithin(presented.egress, egress, normalizeEgress).length === egress.length &&
    grantsWithin(presented.axis, axis, normalizeAxis).length === axis.length
  );
}

/**
 * With `presented_lease_id` (the lease the session presented), every child
 * holds no more than that lease when it has an envelope (a subagent's), and a
 * lease the ledger does not have mints nothing. With `turn_lease_id` the
 * children are that turn lease's siblings, minted beside it under
 * `parent_lease_id` and capped by siblingCap, not by the turn's envelope.
 */
export function commitCatalogChildren(sink, {
  parent_lease_id,
  decisions,
  leaseIdFor = null,
  maxEnvelope = null,
  presented_lease_id = null,
  turn_lease_id = null,
  catalog = null,
  env = process.env,
} = {}) {
  if (!parent_lease_id || !Array.isArray(decisions)) return [];
  if (sink?.brokerRemote) {
    return sink.brokerRemote.commitCatalogChildren({ parent_lease_id, decisions, leaseIdFor, maxEnvelope, presented_lease_id, turn_lease_id });
  }
  const refuseAll = (reason) =>
    decisions.map((d) => (d?.mint ? { ...d, mint: false, lease_id: null, reason } : { ...d, lease_id: null }));
  const presented = presented_lease_id ? sink?.leases?.()?.get(presented_lease_id) ?? null : null;
  if (presented_lease_id && !presented) return refuseAll("unknown_presented_lease");
  if (turn_lease_id) {
    const cap = siblingCap(sink?.leases?.(), { parent_lease_id, turn_lease_id });
    if (cap === false) return refuseAll("not_a_sibling");
    maxEnvelope = maxEnvelope && envelopeWithin(cap, maxEnvelope) ? maxEnvelope : cap;
  }
  sweepAuthority(sink, env);
  // After an edit narrowed the catalog, each child gets no more than its narrowed row.
  const now = sink?.authorityCatalog?.current?.() ?? null;
  const granted = now?.changed
    ? childGrantsFromCatalog(now.catalog, decisions, { approved: (d) => d.reason === "approved" })
    : decisions;
  // A row outside the rows the work started with is not minted.
  const rows = rowsInForce(sink?.leases?.(), parent_lease_id, now?.catalog ?? catalog, env);
  const allowed = rows
    ? granted.map((d) => (d?.mint && !rows.has(d.label) ? { ...d, mint: false, action: "skip", reason: CEILING_CODE.outside } : d))
    : granted;
  const capped = capMintToLease(capMintToEnvelope(allowed, maxEnvelope), presented);
  const apply = typeof sink?.applyLeaseCommand === "function"
    ? (cmd) => sink.applyLeaseCommand(cmd)
    : null;
  return capped.map((d) => {
    if (!d?.mint) {
      return { ...d, lease_id: null };
    }
    if (!apply) {
      return { ...d, lease_id: null, reason: d.reason || "store_unavailable" };
    }
    const lease_id = (typeof leaseIdFor === "function" && leaseIdFor(d.label))
      || randomUUID();
    // The decision is the broker's own (decideBroker over its pinned catalog).
    const sel = selectPolicyForLease({ envelope: d.envelope ?? null, axis: d.axis ?? [] }, env);
    const granted = sel.verified && sel.envelope === d.envelope;
    const mint = apply({
      command_id: `mint:${lease_id}`,
      op: LEASE_OP.mint,
      lease_id,
      parent_lease_id,
      envelope: d.envelope ?? null,
      egress: d.egress ?? [],
      policy_digest: granted ? sel.policyDigest : null,
      axis: granted ? (sel.axis ?? []) : [],
      authority_epoch: stampText({
        kind: STAMP_KIND.child,
        label: d.label,
        row: rowDigest(now?.catalog ?? null, d.label),
        approved: d.reason === "approved",
      }),
      ...(replacesForAuthority(sink, d.succeeds, parent_lease_id, { env }) ? { succeeds: d.succeeds } : {}),
    });
    if (!mint?.ok) {
      return {
        ...d,
        mint: false,
        lease_id: null,
        reason: mint?.code || "mint_failed",
      };
    }
    return { ...d, lease_id, parent: parent_lease_id };
  });
}

/** Who the start gate's probe leases belong to: no desk user resumes them. */
export const POLICY_PROBE_PRINCIPAL = "gas-policy-probe";
const MAX_PROBE_TARGETS = 16;

/**
 * Run receipts for the start gate (scripts/probe_envelope_policies.mjs) when
 * the helper redeems receipts: a probe root and, per target ({ envelope,
 * axis }), a child at that envelope with one receipt for `session`. The
 * leases have no egress and no credential, so nothing run under them can
 * publish, and WriteCapable needs no approver for the same reason: the child
 * is a throwaway directory. The gate retires the root once it has run
 * (retireLeaseCone); a root a crashed gate left is retired here first. Each
 * policy is this process's own, and a target whose policy does not verify
 * refuses the request.
 */
export function commitPolicyProbe(sink, { session, targets = [], env = process.env } = {}) {
  if (sink?.brokerRemote) return sink.brokerRemote.commitPolicyProbe({ session, targets });
  if (!sink?.ok?.() || typeof sink.runInWriteTx !== "function") return null;
  const sid = typeof session === "string" ? safeLeaseId(session.trim()) : null;
  if (!sid) return { ok: false, reason: "invalid_session" };
  if (!Array.isArray(targets) || targets.length === 0 || targets.length > MAX_PROBE_TARGETS) {
    return { ok: false, reason: "invalid_targets" };
  }
  const plan = [];
  for (const t of targets) {
    const envelope = Object.values(ENVELOPE).includes(t?.envelope) ? t.envelope : null;
    const sel = envelope ? selectPolicyForLease({ envelope, axis: Array.isArray(t.axis) ? t.axis : [] }, env) : null;
    if (!sel?.verified || sel.envelope !== envelope) {
      return { ok: false, reason: `policy_unverified: ${[t?.envelope, ...(Array.isArray(t?.axis) ? t.axis : [])].join("+")}` };
    }
    plan.push({ envelope, axis: sel.axis ?? [], policy_digest: sel.policyDigest });
  }
  return sink.runInWriteTx(() => {
    for (const left of sink.leases()?.listResumableRoots?.({ user: POLICY_PROBE_PRINCIPAL }) ?? []) {
      retireLeaseCone(sink, left.lease_id);
    }
    const root = `policy-probe-${randomUUID()}`;
    const rootMint = sink.applyLeaseNested({
      command_id: `mint:${root}`,
      op: LEASE_OP.mint,
      lease_id: root,
      parent_lease_id: null,
      principal_user: POLICY_PROBE_PRINCIPAL,
    });
    if (!rootMint?.ok) return { ok: false, reason: rootMint?.code || "mint_failed" };
    const leases = [];
    for (const [i, p] of plan.entries()) {
      const lease_id = `${root}-${i}`;
      const mint = sink.applyLeaseNested({
        command_id: `mint:${lease_id}`,
        op: LEASE_OP.mint,
        lease_id,
        parent_lease_id: root,
        envelope: p.envelope,
        egress: [],
        policy_digest: p.policy_digest,
        axis: p.axis,
      });
      if (!mint?.ok) throw new Error(`policy probe: ${lease_id}: ${mint?.code || "mint_failed"}`);
      const command_id = `probe:${sid}:${i}`;
      const handle_id = sink.insertHandleNested({
        handle_id: randomUUID(),
        lease_id,
        fingerprint: command_id,
        harness_id: "policy-probe",
        command_id,
        lease_epoch: mint.lease.lease_epoch,
        session: sid,
      });
      leases.push({ envelope: p.envelope, axis: p.axis, lease_id, command_id, handle_id });
    }
    sink.insertEvent({
      event: "axis.policy_probe.admitted",
      time: Date.now() / 1000,
      identity: { session: sid },
      lease_id: root,
      leases: leases.map(({ envelope, axis, lease_id, command_id }) => ({ envelope, axis, lease_id, command_id })),
    });
    return { ok: true, root_lease_id: root, leases };
  });
}

/** Broker writes the PublishGrant. Gateway only looks it up. */
export function commitPublishGrant(sink, grant) {
  if (sink?.brokerRemote) return sink.brokerRemote.commitPublishGrant(grant);
  if (typeof sink?.recordPublishGrant !== "function") {
    return { ok: false, reason: "no_ledger", grant: null };
  }
  return sink.recordPublishGrant(grant);
}

/** Broker spends the grant slot and stamps apply outcome. Gateway does not UPDATE the row itself. */
export function consumePublishGrant(sink, command_id, receipt) {
  if (sink?.brokerRemote) return sink.brokerRemote.consumePublishGrant(command_id, receipt);
  if (typeof sink?.consumePublishGrant !== "function") {
    return { ok: false, reason: "no_ledger", grant: null };
  }
  return sink.consumePublishGrant(command_id, receipt);
}

/** Broker records freeze intent (paths) before the gateway copies. */
export function commitPublishExport(sink, row) {
  if (sink?.brokerRemote) return sink.brokerRemote.commitPublishExport(row);
  if (typeof sink?.recordPublishExport !== "function") {
    return { ok: false, reason: "no_ledger" };
  }
  return sink.recordPublishExport(row);
}

/** Broker stamps hashes after copy-at-freeze. */
export function freezePublishExport(sink, command_id, paths) {
  if (sink?.brokerRemote) return sink.brokerRemote.freezePublishExport(command_id, paths);
  if (typeof sink?.freezePublishExport !== "function") {
    return { ok: false, reason: "no_ledger" };
  }
  return sink.freezePublishExport(command_id, paths);
}

export function campaignPublishExport(sink, campaign_id, repo = "") {
  if (sink?.brokerRemote) return sink.brokerRemote.campaignPublishExport(campaign_id, repo);
  if (typeof sink?.campaignPublishExport !== "function") {
    return { ok: false, reason: "no_ledger", writer_lease_id: null, manifest: [] };
  }
  return sink.campaignPublishExport(campaign_id, repo);
}

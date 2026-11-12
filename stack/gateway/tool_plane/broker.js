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

import { randomUUID } from "node:crypto";
import {
  isResumable,
  LEASE_CODE,
  LEASE_OP,
  LEASE_STATE,
} from "../../shared/lease_authority.js";
import {
  HARNESS_RECEIPT_PREFIX,
  attachTerminal as attachTerminalChecked,
  checkTerminal as checkTerminalChecked,
  detachTerminal as detachTerminalChecked,
  liveLease,
} from "../../broker/checks.js";
import { capMintToEnvelope, capMintToLease, envelopeWithin, grantsWithin } from "../../shared/catalog_admit.js";
import { normalizeAxis, normalizeEgress } from "../../shared/catalog.js";
import { subagentLimits } from "../../shared/subagent_limits.js";
import { ENVELOPE_CODE, safeLeaseId } from "../../shared/state_namespace.js";
import { ENVELOPE, normalizeEnvelope, selectPolicyForLease } from "../../shared/envelope_policy.js";
import { rowCapabilities } from "../../shared/axis_capabilities.js";
import { authorityEpoch, authorityFiles, epochWithin, parseStamp, stampText } from "../../shared/authority_epoch.js";
import {
  auditRequired,
  envFlag,
  planAdmission,
} from "./disposition.js";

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
    });
  }
  return out;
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

function mintRoot(sink, identity, env) {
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

function lookupPresented(sink, identity, presented, { complete = false } = {}) {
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
 */
export function commitLineageStart(sink, { identity, env = {} } = {}) {
  const started = startLineage(sink, { identity, env });
  if (started?.ok && identity && !identity.sessionLineage) identity.sessionLineage = { ...identity.lineage };
  return started;
}

function startLineage(sink, { identity, env }) {
  if (sink?.brokerRemote) return sink.brokerRemote.commitLineageStart({ identity, env });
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
      return lookupPresented(sink, identity, presented, { complete });
    }
    if (parent_lease_id) {
      return startFail(LEASE_CODE.invalid_op);
    }
    if (newWork) {
      return mintRoot(sink, identity, env);
    }
    const candidates = discoverResumable(identity, sink);
    if (candidates.length) {
      emitResumeOffer(sink, identity, candidates);
      return startFail(LEASE_CODE.resume_unresolved, { candidates });
    }
    return mintRoot(sink, identity, env);
  });
}

/**
 * One SQLite write: renew (STATE + authority_history + lease_commands),
 * optional M1 envelope, then EVENTS intent when the call may run.
 * Does not mint the root. Returns null when the sink is not a ledger.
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
    requireApproval = false,
    policyDigest = null,
    approver = null,
    evidence = [],
    tools = [],
  } = args;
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

    // The lease runs only under the authority it was granted under. Changed,
    // it is revoked here, so nothing else (a receipt, a child) runs on it either.
    const granted = parseStamp(renew.lease.authority_epoch);
    if (granted) {
      const current = authorityEpoch({ tools, env, files: authorityFiles(env) });
      const within = epochWithin(granted, current);
      if (!within.ok) {
        const revoke = sink.applyLeaseNested({
          command_id: `revoke:authority:${lease_id}:${renew.lease.lease_epoch}`,
          op: LEASE_OP.revoke,
          lease_id,
        });
        sink.insertEvent({
          event: "axis.authority.changed",
          time: Date.now() / 1000,
          lease_id,
          campaign_id: identity.lineage.campaign_id,
          lease_epoch: renew.lease.lease_epoch,
          seq,
          reason: within.reason,
          granted: granted.id,
          current: current.id,
          ...(within.added ? { added: within.added } : {}),
          revoked: revoke.ok === true,
        });
        return {
          authorityStoreOk: true,
          leaseRevoked: false,
          authorityChanged: within.reason,
          staleEpoch: false,
          crossLeaseState: false,
          receipt: null,
          admission: blockedAdmit(env, { ...flags, authorityChanged: true }),
        };
      }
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

    const admission = planAdmission({
      sinkOk: true,
      auditRequired: auditRequired(env),
      policyWouldDeny:
        policyWouldDeny || envFlag(env, "AXIS_ADMISSION_REFUSE"),
      guardUnavailable,
      workspaceNotSeeded,
      requireApproval:
        requireApproval || envFlag(env, "AXIS_ADMISSION_REQUIRE_APPROVAL"),
      leaseRevoked: false,
      crossLeaseState,
      policyDigest,
      approver,
      evidence,
    });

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
    const handle_id = sink.insertHandleNested({
      handle_id: randomUUID(),
      lease_id,
      tenant: identity.tenant,
      fingerprint: command_id,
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
      admission: admission.policyAdmission,
      trace_id: trace?.trace_id ?? null,
      ...(expiry ? { expiry } : {}),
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
  subagent = false,
  ttl_sec = null,
  tools = [],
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
      subagent,
      ttl_sec,
      tools,
      env,
    });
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
  const axis = held || capped ? [] : within(rowCapabilities(catalog, category, effective), above?.axis, normalizeAxis);
  // Fail-closed policy selection for the EFFECTIVE envelope (don't trust a caller digest).
  const sel = selectPolicyForLease({ envelope: effective, axis }, env);
  // The files the writer loaded, when it recorded them. A mint after one of
  // them changed on disk would stamp the new digest and still grant what was
  // loaded, so it is refused until the writer restarts.
  const loaded = sink.loadedAuthorityFiles ?? null;
  if (loaded && authorityFiles(env) !== loaded) {
    return { minted: false, held: true, lease: null, reason: "authority_changed" };
  }
  // The epoch this lease is granted under; every admit and redeem on it checks it.
  const epoch = authorityEpoch({ tools, env, files: loaded });
  const lease_id = randomUUID();
  const mint = sink.applyLeaseCommand({
    command_id: `mint:${lease_id}`,
    op: LEASE_OP.mint,
    lease_id,
    parent_lease_id: parent,
    envelope: sel.envelope,
    policy_digest: sel.policyDigest,
    egress: held || capped ? [] : within(egress, above?.egress, normalizeEgress),
    axis: sel.axis ?? [],
    authority_epoch: stampText(epoch),
    ...(depth ? { subagent_depth: depth } : {}),
    ...(Number.isInteger(ttl_sec) && ttl_sec > 0 ? { ttl_sec } : {}),
  });
  if (!mint?.ok) {
    return {
      minted: false,
      held: true,
      lease: mint?.lease ?? null,
      reason: mint?.code || "mint_failed",
    };
  }
  // policyReason: why the child is ReadOnly when the effective envelope's policy did not verify.
  return {
    minted: true,
    held,
    capped,
    depth,
    envelope: sel.envelope,
    policyDigest: sel.policyDigest,
    policyReason: sel.verified ? null : sel.reason,
    epoch: epoch.id,
    lease: mint.lease,
  };
}

/** The authority epoch now, as this ledger's writer reads it, for the tools
 *  the gateway offers (shared/authority_epoch.js): { id, files, tools }. */
export function currentAuthorityEpoch(sink, { tools = [], env = process.env } = {}) {
  if (sink?.brokerRemote) return sink.brokerRemote.currentAuthorityEpoch({ tools });
  return authorityEpoch({ tools, env, files: authorityFiles(env) });
}

/** Is the epoch now within `granted` (a { files, tools } the writer issued)? */
export function authorityEpochWithin(sink, { granted, tools = [], env = process.env } = {}) {
  if (!granted) return { ok: true, reason: null };
  const current = currentAuthorityEpoch(sink, { tools, env });
  return current ? epochWithin(granted, current) : { ok: false, reason: "store_unavailable" };
}

/**
 * Apply catalog mint decisions. Selector scores are not a grant.
 * require_approval and fold never get a lease_id. Broker allocates ids.
 */
/** Revoke a lease and every descendant. Next admit on those ids refuses. */
export function retireLeaseCone(sink, lease_id) {
  if (sink?.brokerRemote) return lease_id ? sink.brokerRemote.retireLeaseCone(lease_id) : [];
  if (!lease_id || typeof sink?.applyLeaseCommand !== "function") return [];
  const store = typeof sink.leases === "function" ? sink.leases() : null;
  const ids = typeof store?.cone === "function" ? store.cone(lease_id) : [lease_id];
  const revoked = [];
  for (const id of ids) {
    const r = sink.applyLeaseCommand({
      command_id: `retire:${id}`,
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
 */
export function retireTurnCone(sink, lease_id, keep = []) {
  const none = { revoked: [], kept: [] };
  if (sink?.brokerRemote) return lease_id ? sink.brokerRemote.retireTurnCone(lease_id, keep) : none;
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
    if (kept.has(id)) continue;
    const r = sink.applyLeaseCommand({
      command_id: `retire:${id}`,
      op: LEASE_OP.revoke,
      lease_id: id,
    });
    if (r?.ok) revoked.push(id);
  }
  return { revoked, kept: [...kept] };
}

/**
 * With `presented_lease_id` (the lease the session presented), every child
 * holds no more than that lease when it has an envelope (a subagent's), and a
 * lease the ledger does not have mints nothing.
 */
export function commitCatalogChildren(sink, {
  parent_lease_id,
  decisions,
  leaseIdFor = null,
  maxEnvelope = null,
  presented_lease_id = null,
  env = process.env,
} = {}) {
  if (!parent_lease_id || !Array.isArray(decisions)) return [];
  if (sink?.brokerRemote) {
    return sink.brokerRemote.commitCatalogChildren({ parent_lease_id, decisions, leaseIdFor, maxEnvelope, presented_lease_id });
  }
  const presented = presented_lease_id ? sink?.leases?.()?.get(presented_lease_id) ?? null : null;
  if (presented_lease_id && !presented) {
    return decisions.map((d) =>
      d?.mint ? { ...d, mint: false, lease_id: null, reason: "unknown_presented_lease" } : { ...d, lease_id: null },
    );
  }
  const capped = capMintToLease(capMintToEnvelope(decisions, maxEnvelope), presented);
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

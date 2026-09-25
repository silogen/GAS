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
// Broker allocates handle_id. expected_epoch is last granted, not a GET echo.
// Not in this module: L3 quote. Gateway-chosen AXIS_HANDLE_ID is ignored.

import { randomUUID } from "node:crypto";
import { LEASE_CODE, LEASE_OP } from "../../shared/lease_authority.js";
import { ENVELOPE_CODE } from "../../shared/state_namespace.js";
import {
  auditRequired,
  envFlag,
  planAdmission,
} from "./disposition.js";

export function runCommandId(session, seq) {
  return `run:${session}:${seq}`;
}

function storeDown(result) {
  return (
    result && result.ok === false && result.code === LEASE_CODE.store_unavailable
  );
}

function blockedAdmit(env, extra = {}) {
  return planAdmission({
    sinkOk: extra.sinkOk !== false,
    auditRequired: auditRequired(env),
    policyWouldDeny: extra.policyWouldDeny || envFlag(env, "AXIS_ADMISSION_REFUSE"),
    guardUnavailable: extra.guardUnavailable === true,
    requireApproval:
      extra.requireApproval || envFlag(env, "AXIS_ADMISSION_REQUIRE_APPROVAL"),
    leaseRevoked: extra.leaseRevoked === true,
    staleEpoch: extra.staleEpoch === true,
    crossLeaseState: extra.crossLeaseState === true,
    policyDigest: extra.policyDigest ?? null,
    approver: extra.approver ?? null,
  });
}

/**
 * One SQLite write: mint/renew (STATE + authority_history + lease_commands),
 * optional M1 envelope, then EVENTS intent when the call may run.
 * Returns null when the sink is not a ledger (unit-test memSink).
 */
export function commitRunAdmit(sink, args) {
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
    requireApproval = false,
    policyDigest = null,
    approver = null,
  } = args;
  const command_id = runCommandId(identity.session, seq);
  const lease_id = identity.lineage.lease_id;
  const parent_lease_id = identity.lineage.parent_lease_id ?? null;
  const flags = {
    policyWouldDeny,
    guardUnavailable,
    requireApproval,
    policyDigest,
    approver,
  };

  return sink.runInWriteTx(() => {
    const mint = sink.applyLeaseNested({
      command_id: env.AXIS_LEASE_MINT_COMMAND_ID || `mint:${lease_id}`,
      op: LEASE_OP.mint,
      lease_id,
      parent_lease_id,
    });
    if (storeDown(mint)) {
      return {
        authorityStoreOk: false,
        leaseRevoked: false,
        crossLeaseState: false,
        receipt: null,
        admission: blockedAdmit(env, { ...flags, sinkOk: false }),
      };
    }
    if (!mint.ok) {
      return {
        authorityStoreOk: true,
        leaseRevoked: true,
        crossLeaseState: false,
        receipt: null,
        admission: blockedAdmit(env, { ...flags, leaseRevoked: true }),
      };
    }
    const renew = sink.applyLeaseNested({
      command_id:
        env.AXIS_LEASE_RENEW_COMMAND_ID || `renew:${identity.session}:${seq}`,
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
      return {
        authorityStoreOk: true,
        leaseRevoked: !stale,
        staleEpoch: stale,
        crossLeaseState: false,
        receipt: null,
        admission: blockedAdmit(env, {
          ...flags,
          leaseRevoked: !stale,
          staleEpoch: stale,
        }),
      };
    }
    identity.lineage.lease_epoch = renew.lease.lease_epoch;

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
      requireApproval:
        requireApproval || envFlag(env, "AXIS_ADMISSION_REQUIRE_APPROVAL"),
      leaseRevoked: false,
      crossLeaseState,
      policyDigest,
      approver,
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

    if (!lease_id) {
      return {
        authorityStoreOk: true,
        leaseRevoked: true,
        staleEpoch: false,
        crossLeaseState,
        receipt: null,
        admission: blockedAdmit(env, { ...flags, leaseRevoked: true }),
      };
    }

    if (typeof sink.insertHandleNested !== "function") {
      throw new Error("handle store unavailable");
    }
    const handle_id = sink.insertHandleNested({
      handle_id: randomUUID(),
      lease_id,
      tenant: identity.tenant,
      fingerprint: command_id,
      harness_id:
        String(env.AXIS_HARNESS_ID || "").trim() || identity.policyId || null,
      command_id,
      lease_epoch: identity.lineage.lease_epoch,
    });

    sink.insertEvent({
      event: "axis.toolcall.intent",
      time: Date.now() / 1000,
      command_id,
      handle_id,
      seq,
      lease_id,
      lease_epoch: identity.lineage.lease_epoch,
      identity: identity.identityBlock(),
      command: { seq, argv_redacted: argvRedacted },
      admission: admission.policyAdmission,
      trace_id: trace?.trace_id ?? null,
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

/**
 * Apply catalog mint decisions. Selector scores are not a grant.
 * require_approval and fold never get a lease_id. Broker allocates ids.
 */
export function commitCatalogChildren(sink, {
  parent_lease_id,
  decisions,
  leaseIdFor = null,
} = {}) {
  if (!parent_lease_id || !Array.isArray(decisions)) return [];
  const apply = typeof sink?.applyLeaseCommand === "function"
    ? (cmd) => sink.applyLeaseCommand(cmd)
    : null;
  return decisions.map((d) => {
    if (!d?.mint) {
      return { ...d, lease_id: null };
    }
    if (!apply) {
      return { ...d, lease_id: null, reason: d.reason || "store_unavailable" };
    }
    const lease_id = (typeof leaseIdFor === "function" && leaseIdFor(d.label))
      || randomUUID();
    const mint = apply({
      command_id: `mint:${lease_id}`,
      op: LEASE_OP.mint,
      lease_id,
      parent_lease_id,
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

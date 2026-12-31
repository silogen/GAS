// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The harness's view across a session's turns (GAS_NATIVE_FILE_TOOLS=staged):
// which lease it holds, the commit at each sync point under that lease, and
// the switch to each new turn's lease (native_session.js keeps the calls).
//
//   at a sync point, the view's lease        the commit, under that lease: the
//     still ACTIVE, or ended here at a          lease its calls were granted under
//     turn boundary
//   revoked otherwise, or gone from the      its calls not kept: each result
//     sandbox before its calls were kept       rewritten to say so, and the view
//                                              reset to the next lease it holds
//   a native call on a turn lease the        that lease seeded (the work's head),
//     view does not hold yet                   brought into the sandbox and filled
//                                              into the view, before the verdict
//
// A turn's first native call waits for its fill, so every call a response
// carries sees that turn's files. After a GAS call that can write the lease
// the view holds, the session sandbox copies what changed into the view
// (session_sandbox.js); `copied` records those states as rewind targets.

import { LEASE_STATE } from "../../shared/lease_authority.js";
import { digestText } from "../../shared/policy_digest.js";
import { commitRecord } from "./native_session.js";
import { GUEST_PROJECT_PATH } from "./native_files.js";

/** What the model reads for an edit whose lease ended before it was kept. */
export const notKeptText = (path) =>
  `GAS did not keep this edit: the lease it was made under ended before GAS kept it, so ${path} holds what it held before. Read ${path} again, then make your edit on what it holds now.`;

/** Why a native call waits for nothing: the view is not on this turn's files. */
export const notReadyText = (tool) =>
  `GAS refused this ${tool}: this turn's files are not at ${GUEST_PROJECT_PATH}, so no file call can run on them now. Try again in a moment.`;

const viewMissing = (e) => {
  if (/has not been filled|no view drive/.test(String(e?.message))) return null;
  throw e;
};

/**
 * @param {{
 *   session: ReturnType<import("./native_session.js").createNativeSession>,
 *   executor: { viewLeaseId: string|null, view: Function, fillView: (leaseId: string) => Promise<object> },
 *   prepare: (leaseId: string) => Promise<void>,
 *   leaseState: (leaseId: string) => string|null,
 *   endedHere: (leaseId: string) => boolean,
 *   policyFor?: ((leaseId: string) => string|null) | null,
 *   onRecord?: (record: object) => void,
 *   log?: (...a: unknown[]) => void,
 * }} deps  prepare seeds the lease's directory from the work's head;
 *   leaseState is the lease authority's state of a lease; endedHere says
 *   this session ended it at a turn boundary (its calls stay keepable);
 *   policyFor is the lease's AXIS policy text, which the apply runs under
 *   (null, or no policyFor: none passes its pin, and the session stops; the
 *   sandbox's baked one is never used); onRecord gets each llm.native_commit record,
 *   with the lease written.
 */
export function createNativeView({ session, executor, prepare, leaseState, endedHere, withdrawn = () => false, policyFor = null, onRecord = () => {}, log = () => {} }) {
  let lease = null;
  let filling = null;

  function record(commit, startedAt, policy) {
    // The per_call-only runner invokes one AXIS apply for all the
    // reported writes. Scans, resets and drops do not invoke it; an
    // apply refusal may have occurred on either side of spawn.
    const invoked = policy && commit.apply_refused ? null : commit.applied.length > 0;
    onRecord({
      ...commit,
      lease_id: lease,
      policy_digest: policy ? digestText(policy) : null,
      axis_mode_requested: executor.axisMode,
      axis_mode_effective: executor.axisMode,
      axis_invoked: invoked,
      axis_enforced: invoked === false ? false : null,
      axis_starts: invoked === null ? null : Number(invoked),
      supervisor_starts: 0,
      sandbox_starts: 0,
      wall_ms: Date.now() - startedAt,
    });
  }

  function drop(why) {
    const startedAt = Date.now();
    const dropped = session.drop(notKeptText);
    log(`native view: ${dropped.length} call(s) on ${lease} not kept (${why})`);
    if (dropped.length) {
      const ids = new Map();
      for (const d of dropped) ids.set(d.path, [...(ids.get(d.path) ?? []), d.id]);
      record({
        scan_id: null,
        applied: [],
        conflicts: [],
        rewinds_refused: [],
        baseline: [],
        divergence: [],
        dropped: [...ids].map(([path, tool_use_ids]) => ({ path, tool_use_ids })),
        dropped_because: why,
        applied_by: "tool_user",
      }, startedAt, null);
    }
    lease = null;
  }

  return {
    /** The lease the view holds, null before the first fill or after a drop. */
    get lease() {
      return lease;
    },

    /** A request before it goes upstream: at a sync point, the commit under
     *  the view's lease, or its calls not kept. */
    async sync(body) {
      session.observe(body);
      if (session.stopText) return { refuse: session.stopText };
      if (lease && session.isSyncPoint(body)) {
        if (executor.viewLeaseId !== lease) drop("lease_gone");
        else if (withdrawn(lease)) drop("row_withdrawn");
        else if (!endedHere(lease) && leaseState(lease) !== LEASE_STATE.ACTIVE) drop("lease_revoked");
        else {
          const startedAt = Date.now();
          const policy = policyFor ? policyFor(lease) : null;
          let out;
          if (!policy) {
            session.failApply(`no AXIS policy for lease ${lease} passes its pin`);
            out = { decision: { divergence: [] }, apply: null, apply_refused: `no AXIS policy for lease ${lease} passes its pin`, calls: session.pending() };
          } else {
            out = await executor.view(lease, (sandbox, dir) => session.sync(sandbox, dir, { body, policy }).catch(viewMissing));
          }
          const commit = out ? commitRecord(out) : null;
          if (commit) record(commit, startedAt, policy);
          if (session.stopText) return { refuse: session.stopText };
        }
      }
      return { changed: session.rewrite(body) > 0 };
    },

    /** The view on `turnLease`, filled once: true when it holds it. Calls
     *  still pending on the lease it held are not kept. */
    async ensure(turnLease) {
      while (filling) await filling.catch(() => {});
      if (!turnLease) return false;
      if (turnLease === lease && executor.viewLeaseId === lease) return true;
      if (leaseState(turnLease) !== LEASE_STATE.ACTIVE || withdrawn(turnLease)) return false;
      filling = (async () => {
        if (lease && session.pending().length) drop(executor.viewLeaseId === lease ? "turn_ended" : "lease_gone");
        await prepare(turnLease);
        const fill = await executor.fillView(turnLease);
        lease = turnLease;
        log(`native view: filled from ${turnLease} (${fill?.written ?? "?"} written, ${fill?.removed ?? "?"} removed)`);
      })();
      try {
        await filling;
      } finally {
        filling = null;
      }
      return lease === turnLease;
    },

    /** The session sandbox copied a GAS call's changes to `leaseId` into the
     *  view: each state is a rewind target. */
    copied({ leaseId, copy }) {
      for (const c of copy?.changes ?? []) {
        if (c.refused) continue;
        session.record(c.path, c.before ?? null, leaseId);
        session.record(c.path, c.after ?? null, leaseId);
      }
    },
  };
}

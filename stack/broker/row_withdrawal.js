// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// An operator's withdrawal of a catalog row, for every session at once,
// without a new catalog. The approver service asks on the broker's approver
// socket (gas-approve withdraw-row), naming the approver the kernel named;
// the broker writes one admission record to the authority log
// (shared/authority_log.js, kind row.withdraw) and the axis.row.withdrawn
// event in the same write. From then on:
//
//   - a lease minted under the row before the withdrawal, and every lease
//     under one, is refused by every check that walks a lease's chain
//     (broker/checks.js liveLease: A1's row-live conjunct), and by run
//     admit, the publish grant (publisher and writer) and staging authority,
//     each in its own write transaction, with reason row_withdrawn;
//   - no lease is minted under the row (lease_authority.js #mint), and no
//     approval of it is recorded.
//
// No session is enumerated and no lease row changes: the refusal is read
// from the log at each check. A restore (gas-approve restore-row, or a new
// catalog, below) lets leases be minted under the row again; it does not
// bring back the leases the withdrawal ended.
//
// A new signed catalog lifts the withdrawal at the broker's start only if
// its manifest version is higher than the one the withdrawal was recorded
// under and it changes or removes the row, compared with both the row in
// force and the signed one at the withdrawal. A catalog that carries either
// unchanged leaves it withdrawn (axis.row.withdrawal_kept), so publishing an
// unrelated catalog does not bring the row back.
//
// A withdrawal is a stop, not a normal end: a lease that received work from a
// lease the withdrawal ended is refused too (dependency_not_active,
// LeaseAuthority.dependencyStanding), also when that source ended with its
// turn before the withdrawal, and after a restore.

import { randomUUID } from "node:crypto";

import { rowDigest } from "../shared/authority_epoch.js";

const ID = /^[A-Za-z0-9._:-]{1,128}$/;
/** As long as a hold's reason must be (approver/server.js MIN_CLEAR_REASON). */
export const MIN_WITHDRAW_REASON = 8;

function text(v, max = 256) {
  return typeof v === "string" && v.trim() ? v.trim().slice(0, max) : null;
}

const labels = (catalog) => new Set((Array.isArray(catalog?.rows) ? catalog.rows : []).map((r) => r.label));

// Who asked, as the approver service names them. In production only an
// approver the kernel named.
function approverFrom(msg, { production }) {
  const approver = text(msg?.approver, 64);
  if (!approver) return { error: "invalid_approver" };
  const approver_source = text(msg.approver_source, 32);
  if (production && approver_source !== "kernel") return { error: "approver_not_kernel_named" };
  const approver_uid = Number.isInteger(msg.approver_uid) && msg.approver_uid >= 0 ? msg.approver_uid : null;
  if (msg.approver_role !== undefined && msg.approver_role !== null && msg.approver_role !== "approver") return { error: "approver_role" };
  return { approver, approver_uid, approver_source };
}

function inForce(sink) {
  const now = sink.authorityCatalog?.current?.() ?? null;
  return { catalog: now?.catalog ?? null, digest: now?.digest ?? null };
}

/**
 * Withdraw row `msg.label`. `loaded` is the catalog this broker verified at
 * start; `authority` the manifest it accepted (null without one).
 * @returns {{ ok: boolean, error?: string, withdrawal?: object, replay?: boolean }}
 */
export function withdrawRow(sink, msg, { loaded, authority = null, production = false, now = Date.now() / 1000 } = {}) {
  const label = text(msg?.label, 128);
  if (!label) return { ok: false, error: "invalid_label" };
  if (!labels(loaded).has(label)) return { ok: false, error: "unknown_row" };
  const reason = text(msg.reason, 500);
  if (!reason || reason.length < MIN_WITHDRAW_REASON) return { ok: false, error: "reason_required" };
  const who = approverFrom(msg, { production });
  if (who.error) return { ok: false, error: who.error };
  const withdrawal_id = msg.withdrawal_id === undefined || msg.withdrawal_id === null ? `wd-${randomUUID()}` : text(msg.withdrawal_id, 128);
  if (!withdrawal_id || !ID.test(withdrawal_id)) return { ok: false, error: "invalid_withdrawal_id" };
  const force = inForce(sink);
  const fields = {
    row_digest: rowDigest(force.catalog, label) ?? rowDigest(loaded, label),
    signed_row_digest: rowDigest(loaded, label),
    authority_version: Number.isSafeInteger(authority?.version) ? authority.version : null,
    manifest_digest: authority?.digest ?? null,
    catalog_digest: force.digest,
    ...who,
    reason,
    requested_at: Number.isFinite(msg.at) ? msg.at : now,
  };
  const out = sink.runInWriteTx(() => {
    const store = sink.leases();
    const r = store.withdrawRow({ label, withdrawal_id, ...fields });
    if (r.ok && r.reason !== "replay") {
      sink.insertEvent({ event: "axis.row.withdrawn", time: now, label, withdrawal_id, ...fields });
    }
    return r;
  });
  if (!out || typeof out.ok !== "boolean") return { ok: false, error: "store_unavailable" };
  if (!out.ok) return { ok: false, error: out.reason, ...(out.withdrawal ? { withdrawal: brief(out.withdrawal) } : {}) };
  return { ok: true, replay: out.reason === "replay", withdrawal: brief(out.withdrawal) };
}

/**
 * Lift the withdrawal of `msg.label` in force, named by `msg.withdrawal_id`
 * when given. New leases may be minted under the row again.
 */
export function restoreRow(sink, msg, { production = false, now = Date.now() / 1000 } = {}) {
  const label = text(msg?.label, 128);
  if (!label) return { ok: false, error: "invalid_label" };
  const reason = text(msg.reason, 500);
  if (!reason || reason.length < MIN_WITHDRAW_REASON) return { ok: false, error: "reason_required" };
  const who = approverFrom(msg, { production });
  if (who.error) return { ok: false, error: who.error };
  const withdrawal_id = msg.withdrawal_id === undefined || msg.withdrawal_id === null ? null : text(msg.withdrawal_id, 128);
  if (withdrawal_id !== null && !ID.test(withdrawal_id)) return { ok: false, error: "invalid_withdrawal_id" };
  return restore(sink, { label, withdrawal_id, by: "approver", ...who, reason, now });
}

function restore(sink, { label, withdrawal_id, now, ...fields }) {
  const out = sink.runInWriteTx(() => {
    const r = sink.leases().restoreRow({ label, withdrawal_id, ...fields, restored_at: now });
    if (r.ok) {
      sink.insertEvent({ event: "axis.row.restored", time: now, label, withdrawal_id: r.withdrawal.withdrawal_id, ...fields });
    }
    return r;
  });
  if (!out || typeof out.ok !== "boolean") return { ok: false, error: "store_unavailable" };
  return out.ok ? { ok: true, withdrawal: brief(out.withdrawal) } : { ok: false, error: out.reason };
}

/** Every withdrawal in force, as gas-approve rows lists them; refused when the authority log cannot be read. */
export function listWithdrawals(sink) {
  const all = sink.leases()?.rowWithdrawals?.() ?? null;
  return all ? { ok: true, withdrawals: all.map(brief) } : { ok: false, error: "authority_log_unreadable" };
}

/**
 * At the broker's start, after it has accepted `authority` and loaded
 * `catalog`: lift each withdrawal that a newer catalog supersedes (a higher
 * manifest version that changes or removes the row), and record each one a
 * newer catalog left in force. Returns what it did.
 */
export function supersedeWithdrawals(sink, { catalog, authority = null, log = () => {}, now = Date.now() / 1000 } = {}) {
  const version = Number.isSafeInteger(authority?.version) ? authority.version : null;
  const lifted = [];
  const kept = [];
  if (version === null) return { lifted, kept };
  for (const w of sink.leases()?.rowWithdrawals?.() ?? []) {
    if (!(Number.isSafeInteger(w.authority_version) && version > w.authority_version)) continue;
    const row_digest = rowDigest(catalog, w.label);
    // Unchanged from the row in force, or from the signed one an edit of the
    // catalog file had narrowed before the withdrawal.
    if (row_digest !== null && (row_digest === w.row_digest || row_digest === w.signed_row_digest)) {
      sink.emit({
        event: "axis.row.withdrawal_kept",
        time: now,
        label: w.label,
        withdrawal_id: w.withdrawal_id,
        authority_version: version,
        withdrawn_under: w.authority_version,
        row_digest,
      });
      log(`row ${w.label} stays withdrawn (${w.withdrawal_id}): catalog v${version} carries it unchanged`);
      kept.push(w.withdrawal_id);
      continue;
    }
    const out = restore(sink, {
      label: w.label,
      withdrawal_id: w.withdrawal_id,
      by: "catalog",
      authority_version: version,
      manifest_digest: authority.digest ?? null,
      row_digest,
      reason: row_digest === null ? `catalog v${version} removes the row` : `catalog v${version} changes the row`,
      now,
    });
    if (out.ok) {
      log(`row ${w.label} restored (${w.withdrawal_id}): catalog v${version} ${row_digest === null ? "removes" : "changes"} it`);
      lifted.push(w.withdrawal_id);
    } else log(`row ${w.label}: lifting ${w.withdrawal_id} failed: ${out.error}`);
  }
  return { lifted, kept };
}

function brief(w) {
  if (!w) return null;
  return {
    label: w.label,
    withdrawal_id: w.withdrawal_id,
    reason: w.reason ?? null,
    approver: w.approver ?? null,
    approver_uid: w.approver_uid ?? null,
    approver_source: w.approver_source ?? null,
    authority_version: w.authority_version ?? null,
    row_digest: w.row_digest ?? null,
    signed_row_digest: w.signed_row_digest ?? null,
    withdrawn_at: w.time ?? w.requested_at ?? null,
    seq: w.seq ?? null,
    ...(w.restored ? { restored: { by: w.restored.by ?? null, approver: w.restored.approver ?? null, reason: w.restored.reason ?? null } } : {}),
  };
}

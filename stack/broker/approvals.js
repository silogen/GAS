// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Turn approvals as the broker holds them. The approver service records each
// turn it approves over its own broker socket, before it tells the gateway.
// The gateway then names that approval when it asks for the turn lease and
// for the turn's catalog children whose rows need approval; the broker mints
// against its own record, never against an approver name or an "approved"
// reason in the gateway's request. A record is good for one turn lease, under
// the same parent as the lease it was held at, no wider than what was
// approved, and for each approved label's catalog child once, under that turn
// lease.

import { STAMP_KIND, authorityId, parseStamp, rowDigest, rowsGrantTool } from "../shared/authority_epoch.js";
import { approverRuleFor, normalizeEgress, publishRow, pushesOnlyToNamedRepo, rowApprover } from "../shared/catalog.js";
import { ENVELOPE_RANK, envelopeWithin } from "../shared/catalog_admit.js";
import { isHeadSha, isPullRequestDigest } from "../shared/pull_request.js";

/** How long after it is recorded an approval can still mint its turn lease. */
export const APPROVAL_USE_TTL_S = 300;
/** How long an outside tool added to a session's turns stays added, at most:
 *  it also ends with the session, its work root (a stop) and its row, and
 *  does not count under a taint the approver was not shown. */
export const OUTSIDE_TOOL_TTL_S = 24 * 3600;

const ID = /^[A-Za-z0-9._:-]{1,128}$/;

function text(v, max = 256) {
  return typeof v === "string" && v.trim() ? v.trim().slice(0, max) : null;
}

const APPROVER_ROLES = new Set(["approver", "requester"]);

/**
 * Why the broker's own catalog does not let the session's developer have
 * approved this, or null. Whatever the approver decided: a row that says
 * approvers is never the requester's, nor is one that holds work leaving the
 * host unless it says self and all of that work is a push to a repository it
 * names; a held turn is theirs only on rows that all say self; a plan on a row
 * without a rule only when the row did not hold it. No catalog, no requester
 * approval.
 */
export function requesterRefusal(catalog, { kind, category, labels = [] }) {
  if (!catalog) return "requester_no_catalog";
  if (kind !== "turn" && kind !== "plan" && kind !== "pull_request") return "requester_not_allowed";
  const named = [category, ...labels].filter(Boolean);
  const rows = new Map((catalog.rows ?? []).map((r) => [r.label, r]));
  const selfPush = (row) => rowApprover(row) === "self" && pushesOnlyToNamedRepo(normalizeEgress(row.egress));
  if (kind === "pull_request") return named.length && named.every((l) => selfPush(rows.get(l))) ? null : "requester_publish";
  if (named.some((l) => publishRow(rows.get(l)) && !selfPush(rows.get(l)))) return "requester_publish";
  const rule = approverRuleFor(catalog, named);
  if (rule === "approvers") return "requester_not_allowed";
  if (rule === "self") return null;
  if (kind === "turn") return "requester_not_allowed";
  return named.some((l) => rows.get(l)?.approval === "require_approval") ? "requester_not_allowed" : null;
}

/**
 * The record to store from an approver's `approval.record` request, or the
 * reason it is refused. The held lease must be in the ledger. A record the
 * session's own developer made is checked against `catalog`, the one in force.
 */
export function approvalRecordFromWire(sink, msg, { now = Date.now() / 1000, ttlS = APPROVAL_USE_TTL_S, catalog = null } = {}) {
  if (msg?.kind === "outside_tool") return outsideToolRecordFromWire(sink, msg, { now, catalog });
  const approval_id = text(msg?.approval_id, 128);
  if (!approval_id || !ID.test(approval_id)) return { ok: false, reason: "invalid_approval_id" };
  const session = text(msg.session, 128);
  if (!session) return { ok: false, reason: "invalid_session" };
  const held_lease_id = text(msg.held_lease_id, 128);
  if (!held_lease_id || !sink.leases()?.get(held_lease_id)) return { ok: false, reason: "unknown_held_lease" };
  const envelope = text(msg.envelope, 32);
  if (!envelope || !Object.hasOwn(ENVELOPE_RANK, envelope)) return { ok: false, reason: "invalid_envelope" };
  const approver = text(msg.approver);
  if (!approver) return { ok: false, reason: "invalid_approver" };
  const labels = Array.isArray(msg.labels) ? [...new Set(msg.labels.map((l) => text(l, 128)).filter(Boolean))] : [];
  // An approver from before roles were recorded sends none: an approver's.
  const approver_role = msg.approver_role === undefined || msg.approver_role === null ? "approver" : text(msg.approver_role, 16);
  if (!APPROVER_ROLES.has(approver_role)) return { ok: false, reason: "invalid_approver_role" };
  let pull_request = null;
  if (msg.kind === "pull_request") {
    pull_request = pullRequestFromWire(msg.pull_request);
    if (!pull_request || !text(msg.category, 128)) return { ok: false, reason: "invalid_pull_request" };
  }
  if (approver_role === "requester") {
    const why = requesterRefusal(catalog, { kind: msg.kind, category: text(msg.category, 128), labels });
    if (why) return { ok: false, reason: why };
  }
  const category = text(msg.category, 128);
  // An approval of a withdrawn row would mint nothing; it is not recorded.
  if ([category, ...labels].some((l) => l && sink.leases()?.rowWithdrawal?.(l))) return { ok: false, reason: "row_withdrawn" };
  const grant_id = !pull_request && catalog ? authorityId(catalog, { label: category, labels }) : null;
  // Pre-multi-row approvers only knew single rows. Never accept a sibling by
  // label alone, or let a later catalog edit change what the person saw.
  if (!pull_request && catalog && (!grant_id || ((msg.grant_id != null || labels.some((l) => l !== category)) && msg.grant_id !== grant_id))) {
    return { ok: false, reason: "approval_grant_changed" };
  }
  return {
    ok: true,
    row: {
      approval_id,
      session,
      turn: Number.isInteger(msg.turn) ? msg.turn : null,
      held_lease_id,
      envelope,
      category,
      labels,
      grant_id,
      approver,
      approver_uid: Number.isInteger(msg.approver_uid) && msg.approver_uid >= 0 ? msg.approver_uid : null,
      approver_source: text(msg.approver_source, 64),
      approver_role,
      decided_at: Number.isFinite(msg.decided_at) ? msg.decided_at : null,
      recorded_at: now,
      expires_at: now + ttlS,
      ...(pull_request ? { pull_request } : {}),
    },
  };
}

/**
 * An approver's `approval.record` of an outside tool no row of the turn
 * grants: that tool, under the catalog row `category` that grants it, for the
 * rest of the session. Checked against `catalog`, the one in force: the row
 * must grant the tool and not need approval itself (that is a turn's
 * approval) and be the row the approver was shown (`row_digest`), and the
 * turn lease it was asked under must have been offered the tool. Bound to the
 * session, that lease's parent (the session's work root) and the taint the
 * approver was shown (`taint_ref`, null for none). It grants nothing until
 * the gateway that asked takes it (takeOutsideTool).
 */
function outsideToolRecordFromWire(sink, msg, { now, catalog }) {
  const approval_id = text(msg.approval_id, 128);
  if (!approval_id || !ID.test(approval_id)) return { ok: false, reason: "invalid_approval_id" };
  const session = text(msg.session, 128);
  if (!session) return { ok: false, reason: "invalid_session" };
  const approver = text(msg.approver);
  if (!approver) return { ok: false, reason: "invalid_approver" };
  if (msg.approver_role !== undefined && msg.approver_role !== null && msg.approver_role !== "approver") {
    return { ok: false, reason: "requester_not_allowed" };
  }
  const held_lease_id = text(msg.held_lease_id, 128);
  const held = held_lease_id ? sink.leases()?.get(held_lease_id) : null;
  if (!held) return { ok: false, reason: "unknown_held_lease" };
  const stamp = parseStamp(held.authority_epoch);
  const tool = text(msg.tool, 512);
  const at = tool ? tool.lastIndexOf("@") : -1;
  if (!tool || at <= 0) return { ok: false, reason: "invalid_tool" };
  if (stamp?.kind !== STAMP_KIND.turn || !stamp.tools.includes(tool)) return { ok: false, reason: "tool_not_offered" };
  if (!held.parent_lease_id) return { ok: false, reason: "no_work_root" };
  const label = text(msg.category, 128);
  const row = label && catalog ? (catalog.rows ?? []).find((r) => r.label === label) : null;
  if (!row) return { ok: false, reason: "unknown_catalog_row" };
  if (sink.leases()?.rowWithdrawal?.(label)) return { ok: false, reason: "row_withdrawn" };
  if (row.approval === "require_approval") return { ok: false, reason: "row_needs_turn_approval" };
  if (!rowsGrantTool(catalog, [row], tool.slice(0, at))) return { ok: false, reason: "row_does_not_grant_tool" };
  const row_digest = rowDigest(catalog, label);
  if (!row_digest || msg.row_digest !== row_digest) return { ok: false, reason: "approval_grant_changed" };
  const taint_ref = msg.taint_ref === undefined || msg.taint_ref === null ? null : text(msg.taint_ref, 128);
  if (taint_ref === null && msg.taint_ref != null) return { ok: false, reason: "invalid_taint_ref" };
  return {
    ok: true,
    row: {
      approval_id,
      session,
      turn: Number.isInteger(msg.turn) ? msg.turn : null,
      held_lease_id,
      envelope: held.envelope ?? "ReadOnly",
      category: label,
      labels: [label],
      grant_id: null,
      approver,
      approver_uid: Number.isInteger(msg.approver_uid) && msg.approver_uid >= 0 ? msg.approver_uid : null,
      approver_source: text(msg.approver_source, 64),
      approver_role: "approver",
      decided_at: Number.isFinite(msg.decided_at) ? msg.decided_at : null,
      recorded_at: now,
      expires_at: now + OUTSIDE_TOOL_TTL_S,
      tool,
      row_digest,
      taint_ref,
      parent_lease_id: held.parent_lease_id,
    },
  };
}

/**
 * The gateway that asked takes the approver's yes, still waiting for it under
 * the turn lease it asked for: from then on the tool is granted. A yes nobody
 * takes (it came after the gateway gave up, or another approver's no came
 * first) grants nothing. Once, and soon after it is recorded.
 */
export function takeOutsideTool(sink, { approval_id, session, lease_id }, { now = Date.now() / 1000 } = {}) {
  const rec = text(approval_id, 128) ? sink.approval(approval_id) : null;
  if (!rec) return { ok: false, reason: "approval_unknown" };
  if (!rec.tool) return { ok: false, reason: "approval_other_kind" };
  if (rec.used_at) return { ok: false, reason: "approval_used" };
  if (now > rec.recorded_at + APPROVAL_USE_TTL_S) return { ok: false, reason: "approval_expired" };
  if (rec.session !== session) return { ok: false, reason: "approval_other_session" };
  if (!lease_id || rec.held_lease_id !== lease_id) return { ok: false, reason: "approval_other_lease" };
  return sink.spendApprovalOnOutsideTool(approval_id, now) ? { ok: true, reason: null } : { ok: false, reason: "approval_used" };
}

const BRANCH = /^[A-Za-z0-9._/-]{1,200}$/;

/** The pull request an approval approved: repo, base, head, head commit and
 *  the digest of what it says. The title and body stay with the approver and the proxy. */
function pullRequestFromWire(pr) {
  const repo = text(pr?.repo, 200);
  const base = text(pr?.base, 200);
  const head = text(pr?.head, 200);
  if (!repo || !base || !head || !BRANCH.test(base) || !BRANCH.test(head) || !isHeadSha(pr?.head_sha) || !isPullRequestDigest(pr?.digest)) return null;
  return { repo, base, head, head_sha: pr.head_sha, digest: pr.digest };
}

/**
 * Whether approval `approval_id` lets the turn lease asked for mint: the same
 * session and category, no wider than approved, under the parent the held
 * lease had, not expired and not spent. Returns the record or the reason.
 */
export function checkTurnApproval(sink, approval_id, { session, parent, envelope, category, catalog = null, now = Date.now() / 1000 }) {
  const rec = sink.approval(approval_id);
  if (!rec) return { ok: false, reason: "approval_unknown" };
  if (rec.pull_request || rec.tool) return { ok: false, reason: "approval_other_kind" };
  if (rec.turn_lease_id) return { ok: false, reason: "approval_used" };
  if (now > rec.expires_at) return { ok: false, reason: "approval_expired" };
  if (rec.session !== session) return { ok: false, reason: "approval_other_session" };
  if ((rec.category ?? null) !== (category ?? null)) return { ok: false, reason: "approval_other_category" };
  if (catalog && !grantMatches(rec, catalog)) return { ok: false, reason: "approval_grant_changed" };
  if (!envelopeWithin(rec.envelope, envelope)) return { ok: false, reason: "approval_narrower" };
  const held = sink.leases()?.get(rec.held_lease_id);
  if (!held || held.parent_lease_id !== parent) return { ok: false, reason: "approval_other_parent" };
  return { ok: true, approval: rec };
}

/**
 * Whether decision `d` (a catalog row that needs approval) names an approval
 * that minted `turnLease` as its turn lease, approved d's label, and has not
 * minted that label yet.
 */
export function childApproved(sink, d, turnLease, catalog) {
  const id = text(d?.approval_id, 128);
  if (!id || !turnLease) return false;
  const rec = sink.approval(id);
  if (!rec || rec.tool || rec.turn_lease_id !== turnLease || !rec.labels.includes(d.label)) return false;
  return grantMatches(rec, catalog) && !rec.children.some((c) => c.label === d.label);
}

function grantMatches(rec, catalog) {
  return Boolean(rec.grant_id && rec.grant_id === authorityId(catalog, { label: rec.category, labels: rec.labels }));
}

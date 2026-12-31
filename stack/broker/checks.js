// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What the broker answers the principals that act after admission. The
// sandbox helper redeems a run receipt right before it execs; the credential
// proxy asks whether a ticket is backed by a live export or grant; the file
// hop asks the same before it writes. Each answer is read from the ledger at
// the time of asking, so a lease revoked after admission stops the exec, the
// push or the write, and so does a stop of a lease whose work it received.

import { leaseFits, parseStamp } from "../shared/authority_epoch.js";
import { destOnLease, egressHasAudience, pushRefsAllow } from "../shared/catalog.js";
import { pullRequestDest } from "../shared/pull_request.js";
import { EFFECT_TYPE, grantExpired } from "../shared/effect_grant.js";
import {
  ENVELOPE,
  selectPolicyForEnvelope,
  selectPolicyForLease,
  verifyEnvelopePolicyDigest,
} from "../shared/envelope_policy.js";
import { LEASE_STATE, MAX_LINEAGE_DEPTH } from "../shared/lease_authority.js";
import { safeLeaseId } from "../shared/state_namespace.js";

// Covers a first call that boots the sandbox and imports a large lease
// directory between admission and exec.
export const DEFAULT_RECEIPT_TTL_S = 900;

/** Command ids of harness receipts (commitHarnessStart). A run receipt never has this prefix. */
export const HARNESS_RECEIPT_PREFIX = "harness:";
/** Command ids of service receipts (commitServiceStart). Neither a run nor a harness receipt has it. */
export const SERVICE_RECEIPT_PREFIX = "service:";
/** The catalog egress a lease needs to run a service in its sandbox. */
export const SERVICES_AUDIENCE = "services";

const DIGEST = /^sha256:[0-9a-f]{64}$/;

/** With `live` (a liveLease refusal), the lease whose stop refused it, or the withdrawal that did. */
function refuse(reason, live = null) {
  return {
    ok: false,
    reason,
    ...(live?.dependency ? { dependency: live.dependency } : {}),
    ...(live?.withdrawal ? { withdrawal: live.withdrawal } : {}),
  };
}

/** What a refusal says of the withdrawal behind it: which row, which withdrawal, which lease it ended. */
export function withdrawalNamed(w, lease_id) {
  return { label: w.label, withdrawal_id: w.withdrawal_id, withdrawn_lease_id: lease_id, withdrawn_at: w.time ?? null };
}

// A liveLease refusal, carrying its stopped dependency or withdrawal when it has one.
function notLive(live, prefix = "") {
  return refuse(`${prefix}${live.reason}`, live);
}

/**
 * Whether the work `lease_id` received from other leases still stands
 * (LeaseAuthority.dependencyStanding: the authority log's `lease.depends`,
 * recorded before a lease receives another's work, walked to every lease it
 * reaches). A lease that was stopped, not ended as work ends, refuses:
 * dependency_not_active, naming it in `dependency`. A store that cannot
 * record dependencies has none.
 */
export function dependencyStanding(sink, lease_id, { now = null, sources = [] } = {}) {
  const store = sink.leases?.();
  if (!store) return { ok: false, reason: "store_unavailable", dependency: null };
  if (typeof store.dependencyStanding !== "function") return { ok: true, reason: null, dependency: null };
  return store.dependencyStanding(lease_id, { now, sources });
}

/**
 * The lease row, refused unless it and every ancestor are ACTIVE, none is
 * stamped with a catalog row an operator withdrew after it was minted
 * (row_withdrawn, with the withdrawal and the lease it ended), and the work it
 * received from other leases still stands (dependencyStanding). Rows are
 * read checked against the authority log: one that disagrees is not there.
 * With `now`, each one's deadline is also checked against it, so a lease
 * past its expiry that the sweep has not yet marked EXPIRED is refused too.
 */
export function liveLease(sink, lease_id, { now = null } = {}) {
  const store = sink.leases?.();
  if (!store) return { ok: false, reason: "store_unavailable", row: null };
  const read = (id) => (typeof store.getVerified === "function" ? store.getVerified(id) : store.get(id)) ?? null;
  const row = lease_id ? read(String(lease_id)) : null;
  if (!row) return { ok: false, reason: "unknown_lease", row: null };
  let at = row;
  for (let depth = 0; ; depth += 1) {
    // Before its state: a lease that ended with its turn is still one the
    // withdrawal stopped, and what outlives a turn (a confirmed mail) must see it.
    const withdrawn = store.withdrawnLease?.(at.lease_id) ?? null;
    if (withdrawn) return { ok: false, reason: "row_withdrawn", row, withdrawal: withdrawalNamed(withdrawn, at.lease_id) };
    if (at.state !== LEASE_STATE.ACTIVE) {
      return { ok: false, reason: at === row ? "lease_not_active" : "parent_not_active", row };
    }
    if (now != null && at.expiry != null && Number(at.expiry) <= now) {
      return { ok: false, reason: at === row ? "lease_expired" : "parent_expired", row };
    }
    if (!at.parent_lease_id) {
      const standing = dependencyStanding(sink, row.lease_id, { now });
      if (!standing.ok) return { ok: false, reason: standing.reason, row, dependency: standing.dependency };
      return { ok: true, reason: null, row };
    }
    if (depth >= MAX_LINEAGE_DEPTH) return { ok: false, reason: "lineage_too_deep", row };
    at = read(at.parent_lease_id);
    if (!at) return { ok: false, reason: "parent_not_active", row };
  }
}

/**
 * `{authority: {seq, head}}`, the authority log position a check is taken at,
 * for the event that records it. Read in the check's own write transaction.
 * shared/revocation_proof.js orders the check against a revoke by it.
 */
export function authorityAt(sink) {
  const authority = sink.leases?.()?.authorityTip?.() ?? null;
  return authority ? { authority } : {};
}

/**
 * liveLease for an action about to happen: deadlines count, whatever the rows
 * still say. Nothing marks a lease EXPIRED at its deadline when the broker is
 * its own process, so one found past it here is marked, with the leases under
 * it, and the ledger agrees with the refusal. One already marked is refused by
 * the same name. The answer never depends on the marking.
 */
function liveNow(sink, lease_id, now) {
  const live = liveLease(sink, lease_id, { now });
  if (live.reason === "lease_not_active" && live.row?.state === LEASE_STATE.EXPIRED) return { ...live, reason: "lease_expired" };
  if (live.reason !== "lease_expired" && live.reason !== "parent_expired") return live;
  const store = sink.leases?.();
  try {
    const seen = new Set();
    for (let at = live.row; at && !seen.has(at.lease_id); at = at.parent_lease_id ? store.get(at.parent_lease_id) : null) {
      seen.add(at.lease_id);
      store.evaluateExpiry?.(at.lease_id);
    }
  } catch {
    /* refused either way; the next check marks it */
  }
  return live;
}

/**
 * The policy digests a lease may run under: the policy its envelope selects
 * now, with and without its AXIS capabilities, and the ReadOnly floor every
 * call may fall back to. Not the digest minted on the lease: a policy that
 * was edited since, or no longer verifies, is not run. A lease without an
 * envelope (the work-root) is entitled to ReadOnly only, never a
 * process-wide AXIS_POLICY. Paths and pins are this process's own.
 */
export function entitledPolicyDigests(lease, env = process.env) {
  const out = new Set();
  const add = (digest) => {
    if (typeof digest === "string" && DIGEST.test(digest)) out.add(digest);
  };
  const floor = verifyEnvelopePolicyDigest(ENVELOPE.ReadOnly, env);
  if (floor.ok) add(floor.actual);
  if (lease?.envelope) {
    add(selectPolicyForEnvelope(lease.envelope, env).policyDigest);
    add(selectPolicyForLease({ envelope: lease.envelope, axis: lease.axis ?? [] }, env, { write: false }).policyDigest);
  }
  return out;
}

/**
 * The helper's redeem, right before exec. The receipt must exist, be unspent
 * and fresh, belong to the sandbox's session, name the lease whose directory
 * the call runs in, be at the epoch it was admitted at with the lease chain
 * still ACTIVE, and the policy the helper is about to send must be one the
 * lease is entitled to. A receipt bound to one command (its handle's
 * fingerprint is that argv's digest: a native Bash call) redeems only for
 * the argv the helper is about to run (`argv_sha256`, broker.rs
 * exec_digest). Spending it, recording the policy, and the
 * axis.receipt.redeemed event are one write.
 */
export function redeemReceipt(
  sink,
  { command_id, session, lease_id, policy_sha256, argv_sha256 } = {},
  { env = process.env, ttlS = DEFAULT_RECEIPT_TTL_S, now = Date.now() / 1000 } = {},
) {
  const cid = typeof command_id === "string" ? command_id : "";
  const sid = typeof session === "string" ? session : "";
  const lid = safeLeaseId(lease_id);
  const digest = String(policy_sha256 || "").toLowerCase();
  const argv = String(argv_sha256 || "").toLowerCase();
  if (!cid || !sid || !lid || cid.startsWith(HARNESS_RECEIPT_PREFIX) || cid.startsWith(SERVICE_RECEIPT_PREFIX)) {
    return refuse("invalid_receipt");
  }
  if (!DIGEST.test(digest)) return refuse("policy_unpinned");
  const out = sink.runInWriteTx(() => {
    const handle = sink.receiptHandle(cid);
    if (!handle) return refuse("unknown_receipt");
    if (handle.session !== sid) return refuse("wrong_session");
    if (handle.redeemed_at != null) return refuse("receipt_spent");
    if (!(now - Number(handle.created_at) <= ttlS)) return refuse("receipt_expired");
    if (handle.lease_id !== lid) return refuse("wrong_lease");
    const bound = DIGEST.test(String(handle.fingerprint ?? "")) ? handle.fingerprint : null;
    if (bound && argv !== bound) return refuse("command_mismatch");
    const live = liveLease(sink, lid);
    if (!live.ok) return notLive(live);
    if (Number(live.row.lease_epoch) !== Number(handle.lease_epoch)) return refuse("stale_epoch");
    if (!entitledPolicyDigests(live.row, env).has(digest)) return refuse("policy_not_entitled");
    if (!sink.redeemReceiptNested({ command_id: cid, policy_digest: digest, at: now })) {
      return refuse("receipt_spent");
    }
    sink.insertEvent({
      event: "axis.receipt.redeemed",
      time: now,
      identity: { session: sid },
      command_id: cid,
      handle_id: handle.handle_id,
      lease_id: lid,
      lease_epoch: handle.lease_epoch,
      policy_digest: digest,
      ...(bound ? { argv_sha256: bound } : {}),
      ...authorityAt(sink),
    });
    return { ok: true, reason: null, lease_id: lid, envelope: live.row.envelope ?? null, policy_digest: digest };
  });
  return typeof out?.ok === "boolean" ? out : refuse("store_unavailable");
}

/**
 * The helper's redeem, right before start_harness. A harness receipt
 * (commitHarnessStart) must exist, be unspent and fresh, belong to the
 * sandbox's session, carry the digest of what the helper is about to start,
 * and its lease chain must still be ACTIVE at the epoch it was issued at.
 * Spending it and the axis.harness.redeemed event are one write.
 */
export function redeemHarness(
  sink,
  { command_id, session, harness_sha256 } = {},
  { ttlS = DEFAULT_RECEIPT_TTL_S, now = Date.now() / 1000 } = {},
) {
  const cid = typeof command_id === "string" ? command_id : "";
  const sid = typeof session === "string" ? session : "";
  const digest = String(harness_sha256 || "").toLowerCase();
  if (!cid.startsWith(HARNESS_RECEIPT_PREFIX) || !sid || !DIGEST.test(digest)) return refuse("invalid_receipt");
  const out = sink.runInWriteTx(() => {
    const handle = sink.receiptHandle(cid);
    if (!handle) return refuse("unknown_receipt");
    if (handle.session !== sid) return refuse("wrong_session");
    if (handle.redeemed_at != null) return refuse("receipt_spent");
    if (!(now - Number(handle.created_at) <= ttlS)) return refuse("receipt_expired");
    if (handle.fingerprint !== digest) return refuse("harness_mismatch");
    const live = liveLease(sink, handle.lease_id);
    if (!live.ok) return notLive(live);
    if (Number(live.row.lease_epoch) !== Number(handle.lease_epoch)) return refuse("stale_epoch");
    if (!sink.redeemReceiptNested({ command_id: cid, policy_digest: digest, at: now })) {
      return refuse("receipt_spent");
    }
    sink.insertEvent({
      event: "axis.harness.redeemed",
      time: now,
      identity: { session: sid },
      command_id: cid,
      handle_id: handle.handle_id,
      lease_id: handle.lease_id,
      lease_epoch: handle.lease_epoch,
      harness_sha256: digest,
      ...authorityAt(sink),
    });
    return { ok: true, reason: null, lease_id: handle.lease_id };
  });
  return typeof out?.ok === "boolean" ? out : refuse("store_unavailable");
}

/**
 * The helper's redeem, right before start_service. A service receipt
 * (commitServiceStart) must exist, be unspent and fresh, belong to the
 * sandbox's session, name the lease the service serves, and carry the digest
 * of what the helper is about to start (broker.rs `service_digest`). That
 * lease's chain must still be ACTIVE at the epoch the receipt was issued at,
 * it must still hold the catalog's `services` egress, and the policy the
 * service runs under must be one it is entitled to. Spending it and the
 * axis.service.redeemed event are one write.
 */
export function redeemService(
  sink,
  { command_id, session, lease_id, policy_sha256, service_sha256 } = {},
  { env = process.env, ttlS = DEFAULT_RECEIPT_TTL_S, now = Date.now() / 1000 } = {},
) {
  const cid = typeof command_id === "string" ? command_id : "";
  const sid = typeof session === "string" ? session : "";
  const lid = safeLeaseId(lease_id);
  const policy = String(policy_sha256 || "").toLowerCase();
  const digest = String(service_sha256 || "").toLowerCase();
  if (!cid.startsWith(SERVICE_RECEIPT_PREFIX) || !sid || !lid || !DIGEST.test(digest)) return refuse("invalid_receipt");
  if (!DIGEST.test(policy)) return refuse("policy_unpinned");
  const out = sink.runInWriteTx(() => {
    const handle = sink.receiptHandle(cid);
    if (!handle) return refuse("unknown_receipt");
    if (handle.session !== sid) return refuse("wrong_session");
    if (handle.redeemed_at != null) return refuse("receipt_spent");
    if (!(now - Number(handle.created_at) <= ttlS)) return refuse("receipt_expired");
    if (handle.lease_id !== lid) return refuse("wrong_lease");
    if (handle.fingerprint !== digest) return refuse("service_mismatch");
    const live = liveLease(sink, lid);
    if (!live.ok) return notLive(live);
    if (Number(live.row.lease_epoch) !== Number(handle.lease_epoch)) return refuse("stale_epoch");
    if (!egressHasAudience(live.row.egress, SERVICES_AUDIENCE)) return refuse("no_services_egress");
    if (!entitledPolicyDigests(live.row, env).has(policy)) return refuse("policy_not_entitled");
    if (!sink.redeemReceiptNested({ command_id: cid, policy_digest: policy, at: now })) {
      return refuse("receipt_spent");
    }
    sink.insertEvent({
      event: "axis.service.redeemed",
      time: now,
      identity: { session: sid },
      command_id: cid,
      handle_id: handle.handle_id,
      lease_id: lid,
      lease_epoch: handle.lease_epoch,
      policy_digest: policy,
      service_sha256: digest,
      ...authorityAt(sink),
    });
    return { ok: true, reason: null, lease_id: lid, policy_digest: policy };
  });
  return typeof out?.ok === "boolean" ? out : refuse("store_unavailable");
}

const TERMINAL_SIDE = (n) => Number.isInteger(n) && n >= 1 && n <= 1000;
const TERMINAL_ENDS = new Set(["client_left", "harness_ended", "lease_not_active", "helper_closed", "gateway_closing"]);

/**
 * The gateway's ask before a person's terminal reaches the session's harness
 * (the session door's terminal). The lease and every ancestor must be ACTIVE,
 * and the person must be the one the kernel named when the session started:
 * the lease's principal_uid, read by the session door. The check and the
 * axis.terminal.attach event are one write.
 */
export function attachTerminal(sink, { session, lease_id, uid, sandbox_id, rows, cols } = {}, { now = Date.now() / 1000 } = {}) {
  const sid = typeof session === "string" ? session : "";
  const lid = typeof lease_id === "string" ? safeLeaseId(lease_id) : null;
  const sandbox = typeof sandbox_id === "string" && /^sbx-[0-9a-f]{1,32}$/.test(sandbox_id) ? sandbox_id : null;
  if (!sid || !lid || !Number.isInteger(uid) || uid < 0 || !sandbox || !TERMINAL_SIDE(rows) || !TERMINAL_SIDE(cols)) {
    return refuse("invalid_attach");
  }
  const out = sink.runInWriteTx(() => {
    const live = liveLease(sink, lid);
    if (!live.ok) return notLive(live);
    if (live.row.principal_uid == null || live.row.principal_source !== "kernel") return refuse("owner_not_kernel_named");
    if (Number(live.row.principal_uid) !== uid) return refuse("not_the_owner");
    sink.insertEvent({
      event: "axis.terminal.attach",
      time: now,
      identity: { session: sid },
      lease_id: lid,
      lease_epoch: live.row.lease_epoch,
      uid,
      sandbox_id: sandbox,
      size: { rows, cols },
      ...authorityAt(sink),
    });
    return { ok: true, reason: null, lease_id: lid, lease_epoch: live.row.lease_epoch };
  });
  return typeof out?.ok === "boolean" ? out : refuse("store_unavailable");
}

/** Whether an attached terminal may stay: its lease still lives, at the epoch it was attached at. */
export function checkTerminal(sink, { lease_id, lease_epoch } = {}) {
  const lid = typeof lease_id === "string" ? safeLeaseId(lease_id) : null;
  if (!lid) return refuse("invalid_attach");
  const live = liveLease(sink, lid);
  if (!live.ok) return notLive(live);
  if (Number(live.row.lease_epoch) !== Number(lease_epoch)) return refuse("stale_epoch");
  return { ok: true, reason: null };
}

/**
 * The end of an attach: the bytes each way, what the sandbox helper's filter
 * dropped, by kind, and why it ended. One axis.terminal.detach event; never
 * the terminal's content.
 */
export function detachTerminal(sink, { session, lease_id, uid, sandbox_id, bytes_out, bytes_in, dropped, reason } = {}, { now = Date.now() / 1000 } = {}) {
  const sid = typeof session === "string" ? session : "";
  const lid = typeof lease_id === "string" ? safeLeaseId(lease_id) : null;
  if (!sid || !lid || !Number.isInteger(uid) || uid < 0 || typeof sandbox_id !== "string") return refuse("invalid_detach");
  const count = (n) => (Number.isSafeInteger(n) && n >= 0 ? n : null);
  const kinds = Object.entries(dropped && typeof dropped === "object" && !Array.isArray(dropped) ? dropped : {})
    .filter(([kind, n]) => /^[a-z0-9_]{1,32}$/.test(kind) && count(n) !== null)
    .slice(0, 16);
  const out = sink.runInWriteTx(() => {
    sink.insertEvent({
      event: "axis.terminal.detach",
      time: now,
      identity: { session: sid },
      lease_id: lid,
      uid,
      sandbox_id: sandbox_id.slice(0, 64),
      bytes_out: count(bytes_out),
      bytes_in: count(bytes_in),
      dropped: Object.fromEntries(kinds),
      reason: TERMINAL_ENDS.has(reason) ? reason : "client_left",
    });
    return { ok: true, reason: null };
  });
  return typeof out?.ok === "boolean" ? out : refuse("store_unavailable");
}

/**
 * The credential proxy's question before it issues a ticket.
 *   fetch: the asking run (command_id) was admitted under a lease that is
 *     still ACTIVE and has github egress, and its campaign has one frozen
 *     publish export from a different lease that is still ACTIVE. The fetch
 *     reads the dest tip the grant will bind, so there is no grant yet; the
 *     ticket it gets can only fetch.
 *   push: the grant for command_id exists, is unspent and unexpired, and its
 *     publish and writer leases are ACTIVE. The scope returned is what the
 *     push must be: repo, ref, old tip and new commit.
 *   pull_request: checkPullRequest.
 */
export function checkTicket(sink, msg = {}, { now = Date.now() / 1000 } = {}) {
  const { purpose, command_id, campaign_id } = msg;
  if (purpose === "pull_request") return checkPullRequest(sink, msg, { now });
  const cid = typeof command_id === "string" ? command_id : "";
  if (!cid) return refuse("invalid_scope");
  if (purpose === "fetch") {
    const handle = sink.receiptHandle(cid);
    if (!handle) return refuse("unknown_receipt");
    const run = liveNow(sink, handle.lease_id, now);
    if (!run.ok) return { ...notLive(run), lease_id: handle.lease_id };
    if (!egressHasAudience(run.row.egress, "github")) return refuse("no_github_egress");
    const campaign = run.row.campaign_id || run.row.lease_id;
    if (campaign_id != null && campaign_id !== campaign) return refuse("wrong_campaign");
    const repo = String(run.row.egress.find((item) => item?.audience === "github")?.repo || "").trim();
    const frozen = sink.campaignPublishExport(campaign, repo);
    if (!frozen?.ok) return refuse(frozen?.reason || "no_export");
    if (frozen.writer_lease_id === handle.lease_id) return refuse("writer_is_publisher");
    const named = { lease_id: handle.lease_id, writer_lease_id: frozen.writer_lease_id };
    const writer = liveNow(sink, frozen.writer_lease_id, now);
    if (!writer.ok) return { ...notLive(writer, "writer_"), ...named };
    return {
      ok: true,
      reason: null,
      ...named,
      leases: [handle.lease_id, frozen.writer_lease_id],
      scope: { purpose: "fetch", command_id: cid, campaign_id: campaign },
    };
  }
  if (purpose === "push") {
    const grant = sink.publishGrant(cid);
    if (!grant) return refuse("unknown_grant");
    if ((grant.effect_type || EFFECT_TYPE.gitPush) !== EFFECT_TYPE.gitPush) return refuse("not_a_push_grant");
    if (grant.consumed_at) return refuse("grant_spent");
    if (grantExpired(grant, now)) return refuse("grant_expired");
    const live = grantLeasesLive(sink, grant, now);
    if (!live.ok) return live;
    return {
      ...live,
      scope: {
        purpose: "push",
        command_id: cid,
        repo: grant.repo,
        ref: grant.ref,
        precondition: grant.precondition,
        commit_sha: grant.commit_sha,
      },
    };
  }
  return refuse("invalid_scope");
}

/**
 * The credential proxy's question before it opens a pull request: approval
 * `approval_id` approved exactly this one (repo, base, head, head commit and the digest
 * of what it says), is unexpired and unspent, and the lease it was asked
 * under is ACTIVE and holds a github item that grants pull requests into
 * that base from that head. A yes spends the approval.
 */
export function checkPullRequest(sink, { approval_id, repo, base, head, head_sha, digest } = {}, { now = Date.now() / 1000 } = {}) {
  const id = typeof approval_id === "string" ? approval_id : "";
  if (!id) return refuse("invalid_scope");
  const rec = sink.approval(id);
  if (!rec?.pull_request) return refuse("unknown_pull_request_approval");
  if (rec.used_at) return refuse("approval_used");
  if (now > rec.expires_at) return refuse("approval_expired");
  const pr = rec.pull_request;
  if (pr.repo !== repo || pr.base !== base || pr.head !== head || pr.head_sha !== head_sha || pr.digest !== digest) {
    return refuse("not_what_was_approved");
  }
  const held = liveNow(sink, rec.held_lease_id, now);
  if (!held.ok) return notLive(held);
  const dest = pullRequestDest((held.row.egress ?? []).find((item) => item?.audience === "github"));
  if (!dest.ok) return refuse(dest.reason);
  if (!namesMatch(dest.repo, repo) || dest.base !== base || !pushRefsAllow(dest.refs, head) || head === base) {
    return refuse("outside_the_grant");
  }
  if (typeof sink.spendApprovalOnPullRequest !== "function" || !sink.spendApprovalOnPullRequest(id, now)) return refuse("approval_used");
  return {
    ok: true,
    reason: null,
    leases: [rec.held_lease_id],
    scope: { purpose: "pull_request", approval_id: id, repo: dest.repo, repository_id: dest.repository_id, base, head, head_sha, digest },
  };
}

function namesMatch(a, b) {
  return String(a).toLowerCase() === String(b).toLowerCase();
}

/**
 * The credential proxy's question before it hands a session a person's token
 * for an outside MCP server (shared/person_signin.js): the lease is a
 * work-root, it is ACTIVE, and the kernel named its owner at a session door
 * (principal_source kernel). The answer is that owner's uid; the proxy gives
 * out only that uid's token. A root carries no session, so which session
 * presents it is the gateway's word, as the uid it records is.
 */
export function checkPersonLease(sink, { lease_id } = {}) {
  const lid = safeLeaseId(lease_id);
  if (!lid) return refuse("invalid_lease");
  const live = liveLease(sink, lid);
  if (!live.ok) return notLive(live);
  if (live.row.parent_lease_id) return refuse("not_a_root");
  if (live.row.principal_source !== "kernel" || !Number.isInteger(live.row.principal_uid)) {
    return refuse("owner_not_kernel_named");
  }
  return { ok: true, reason: null, uid: live.row.principal_uid };
}

/**
 * The file hop's question before it writes: a file grant for exactly this
 * slot, path and from -> to, with its publish and writer leases ACTIVE.
 * An apply also needs it unspent and unexpired; a resolve finishes an apply
 * of the same grant that already started.
 */
export function checkFileGrant(
  sink,
  { grant_id, slot, path, from, to, resolve: finishing = false } = {},
  { now = Date.now() / 1000 } = {},
) {
  const grant = typeof grant_id === "string" && grant_id ? sink.publishGrantById(grant_id) : null;
  if (!grant) return refuse("unknown_grant");
  if (grant.effect_type !== EFFECT_TYPE.fileWrite) return refuse("not_a_file_grant");
  if (grant.dest?.slot !== slot || grant.dest?.path !== path) return refuse("grant_mismatch");
  if (grant.precondition !== from || grant.effect_id !== to) return refuse("grant_mismatch");
  if (!finishing) {
    if (grant.consumed_at) return refuse("grant_spent");
    if (grantExpired(grant, now)) return refuse("grant_expired");
  }
  // A resolve finishes a write that already started: a deadline since then
  // does not strand it half done.
  return grantLeasesLive(sink, grant, finishing ? null : now);
}

/**
 * A grant's publish and writer leases, each with every ancestor, ACTIVE and
 * inside its deadline. With `turnOver`, one that ended only because its turn
 * was over also counts (endedOnlyWithTurn), and is named in `turn_over`, so
 * long as the work it received from other leases still stands.
 */
function grantLeasesLive(sink, grant, now, { turnOver = false } = {}) {
  const named = { lease_id: grant.publish_lease_id ?? null, writer_lease_id: grant.writer_lease_id ?? null };
  const ended = [];
  const holds = (id) => {
    const live = liveNow(sink, id, now);
    if (live.ok || !turnOver || live.reason !== "lease_not_active" || !endedOnlyWithTurn(sink, live.row, now)) return live;
    // liveLease asks this only of a lease still ACTIVE.
    const standing = dependencyStanding(sink, live.row.lease_id, { now });
    if (!standing.ok) return { ok: false, reason: standing.reason, row: live.row, dependency: standing.dependency };
    ended.push(live.row.lease_id);
    return { ok: true };
  };
  const publisher = holds(grant.publish_lease_id);
  if (!publisher.ok) return { ...notLive(publisher), ...named };
  const writer = holds(grant.writer_lease_id);
  if (!writer.ok) return { ...notLive(writer, "writer_"), ...named };
  return { ok: true, reason: null, ...named, leases: [grant.publish_lease_id, grant.writer_lease_id], ...(ended.length ? { turn_over: ended } : {}) };
}

/**
 * Whether a lease would be in force had its turn not ended: the turn was over
 * and nothing else stopped the lease, before or since; it is inside its own
 * deadline; what it was minted under is live; and the catalog now still grants
 * what it held, which no sweep asks of a lease already stopped.
 */
function endedOnlyWithTurn(sink, row, now) {
  if (!row.parent_lease_id || (row.expiry != null && Number(row.expiry) <= now)) return false;
  return (
    sink.leases().endedWithTurn?.(row.lease_id, { over: true }) === true &&
    liveNow(sink, row.parent_lease_id, now).ok &&
    leaseFits(row, parseStamp(row.authority_epoch), sink.authorityCatalog?.current?.()?.catalog ?? null).ok
  );
}

/**
 * `live`, unless what the applier is about to act on is not what the publish
 * lease holds for the slot, or it did not say. Asked last: a lease that
 * stopped is the reason given first.
 */
function onLeaseDest(sink, live, audience, slot, digest) {
  if (!live.ok) return live;
  const named = { lease_id: live.lease_id, writer_lease_id: live.writer_lease_id };
  if (typeof digest !== "string" || !digest) return { ...refuse("dest_missing"), ...named };
  const egress = liveLease(sink, live.lease_id).row?.egress;
  return destOnLease(egress, audience, slot, digest) ? live : { ...refuse("dest_mismatch"), ...named };
}

function grantEffectId(grant) {
  return String(grant.effect_id || grant.manifest?.[0]?.hash || "");
}

/**
 * The SQL hop's question immediately before it runs a grant's statement: an
 * sql.update grant for exactly this slot, resource, from and effect,
 * unspent and unexpired, with its publish and writer leases ACTIVE, and
 * `dest_digest` the database and statement the publish lease holds.
 */
export function checkSqlGrant(sink, { grant_id, slot, resource, from, effect_id, dest_digest } = {}, { now = Date.now() / 1000 } = {}) {
  const grant = typeof grant_id === "string" && grant_id ? sink.publishGrantById(grant_id) : null;
  if (!grant) return refuse("unknown_grant");
  if (grant.effect_type !== EFFECT_TYPE.sqlUpdate) return refuse("not_a_sql_grant");
  if (grant.dest?.slot !== slot || grant.dest?.resource !== resource) return refuse("grant_mismatch");
  if (grant.precondition !== from || !effect_id || grantEffectId(grant) !== effect_id) return refuse("grant_mismatch");
  if (grant.consumed_at) return refuse("grant_spent");
  if (grantExpired(grant, now)) return refuse("grant_expired");
  return onLeaseDest(sink, grantLeasesLive(sink, grant, now), "sql", slot, dest_digest);
}

/**
 * The mail hop's question, asked twice. Both times: a mail.send grant for
 * exactly this slot, message and `valid_until` (the whole seconds of the
 * grant's own, which the hold keeps and confirm is judged by), with its
 * publish and writer leases ACTIVE, and `dest_digest` the sender and
 * recipient the publish lease holds.
 *
 * At stage `hold`, before the hop reserves a hold, the grant is also
 * unspent and unexpired: the hold is what spends it.
 *
 * At stage `send` (the default), immediately before it hands a confirmed
 * hold to SMTP, the grant was spent when the hold was reserved, and a person
 * confirmed the hold before its `valid_until`; neither stands for a lease
 * that was stopped. A turn that is simply over stops nothing here: the hold
 * outlives it by design, and the person's next message is not a no.
 */
export function checkMailGrant(
  sink,
  { grant_id, slot, effect_id, valid_until, dest_digest, stage = "send" } = {},
  { now = Date.now() / 1000 } = {},
) {
  if (stage !== "hold" && stage !== "send") return refuse("unknown_stage");
  const grant = typeof grant_id === "string" && grant_id ? sink.publishGrantById(grant_id) : null;
  if (!grant) return refuse("unknown_grant");
  if (grant.effect_type !== EFFECT_TYPE.mailSend) return refuse("not_a_mail_grant");
  if (grant.dest?.slot !== slot || !effect_id || grantEffectId(grant) !== effect_id) return refuse("grant_mismatch");
  if (valid_until === undefined || valid_until === null || valid_until === "") return refuse("valid_until_missing");
  if (!Number.isInteger(valid_until) || valid_until !== Math.floor(Number(grant.valid_until))) return refuse("grant_mismatch");
  if (stage === "hold") {
    if (grant.consumed_at) return refuse("grant_spent");
    if (grantExpired(grant, now)) return refuse("grant_expired");
    return onLeaseDest(sink, grantLeasesLive(sink, grant, now), "mail", slot, dest_digest);
  }
  return onLeaseDest(sink, grantLeasesLive(sink, grant, now, { turnOver: true }), "mail", slot, dest_digest);
}

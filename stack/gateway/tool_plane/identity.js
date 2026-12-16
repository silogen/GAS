// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Agent session identity for the client-side connector.
//
// Each connector process is one agent session. Identity carries who/where the
// agent is (session/user/tenant/device) and a monotonically increasing `seq`
// per tool call, so the audit trail can reconstruct the exact order of actions
// within a session. The lifecycle is session_start (once) -> toolcall (N) ->
// session_end (once).

import { randomUUID } from "node:crypto";
import { makeSessionId as _makeSessionId, resolveUser as _resolveUser, hostnameSafe } from "../../shared/identity_utils.js";
import { leaseRecordFromLineage, lineageEventFields, resolveLineage } from "../../shared/lineage.js";
import { axisMode } from "../../shared/profile_env.js";
import { newTraceId } from "./trace.js";
import {
  listCandidates as walletListCandidates,
  remember as walletRemember,
  walletKey,
  walletPathFromAuditDb,
} from "../../shared/wallet.js";

/** A stable per-process session id. Honors an injected id (e.g. set by a
 *  supervising harness via AXIS_SESSION) so a single logical agent run can be
 *  correlated across restarts; otherwise mints a fresh `cc-<uuid>`. */
export function makeSessionId(envSession) {
  return _makeSessionId(envSession, "cc");
}

function ownUid() {
  return typeof process.getuid === "function" ? process.getuid() : null;
}

/** Resolve the acting user and its provenance for the tool plane.
 *  Env key: AXIS_USER (asserted by launcher); falls back to OS login user. */
export function resolveUser(env = process.env) {
  return _resolveUser(["AXIS_USER"], env);
}

/** Holds the identity of one agent session and hands out tool-call sequence
 *  numbers. Pure/in-memory: emitting the actual lifecycle events is the
 *  sqlite_events layer's job, driven by start()/nextSeq()/end() here. */
export class SessionIdentity {
  /** `processUid` replaces this process's own uid, for tests; nothing in env sets it. */
  constructor(env = process.env, { processUid = ownUid() } = {}) {
    this.session = makeSessionId(env.AXIS_SESSION);
    this.requestedAxisMode = axisMode(env);
    // A subagent's session: the session whose turn started it, as whoever
    // spawned it names it (scripts/spawn_subagent_session.sh).
    this.parentSession = String(env.AXIS_PARENT_SESSION || "").trim() || null;
    // Per-process nonce: keeps apply-once command_ids (run/renew) unique across
    // connector processes that SHARE a session (e.g. multiple governed prompts
    // resuming one work-root per turn). Without it, a fresh process restarts seq
    // at 0 and collides with another process's `renew:<session>:0`, which the
    // apply-once ledger rejects as a payload conflict (mis-seen as lease_revoked).
    this.runNonce = randomUUID().slice(0, 8);
    const { user, source } = resolveUser(env);
    this.user = user;
    this.userSource = source;
    // The user's uid, only once the kernel has named it (bindKernelUser).
    this.uid = null;
    // The uid this process runs as, from the kernel: who a session without a
    // session door acts as (broker.js actingUid). Not on the identity block.
    this.processUid = Number.isInteger(processUid) && processUid >= 0 ? processUid : null;
    this.tenant = (env.AXIS_TENANT || "").trim() || "client-deskside";
    this.deviceId = (env.AXIS_DEVICE_ID || "").trim() || hostnameSafe();
    this.policySource = (env.AXIS_POLICY_SOURCE || "").trim() || "local-control";
    this.policyId = (env.AXIS_POLICY_ID || "").trim() || "coding-agent";
    const walletExplicit = String(env.AXIS_WALLET || "").trim();
    const auditDb = env.AUDIT_DB;
    // Wallet lives beside AUDIT_DB. No db and no AXIS_WALLET → no pointer
    // (do not fall back to ./audit.wallet.json in cwd; that poisons unit tests).
    this.walletPath =
      walletExplicit || (auditDb ? walletPathFromAuditDb(auditDb) : "");
    this.workspace = String(env.AXIS_WORKSPACE || "").trim() || process.cwd();
    this.walletKey = walletKey({
      user: this.user,
      tenant: this.tenant,
      workspace: this.workspace,
    });
    this.lineage = resolveLineage(env, { user: this.user });
    // The lease AXIS_LEASE_ID presents, which the start binds: a subagent's own
    // lease, or the work-root a session resumes. Its turns are minted under it.
    this.presentedLeaseId = this.lineage.lease_id;
    this.walletHit = this.walletCandidates().length > 0;
    this.lineageBound = false;
    this.leaseCreatedAt = Date.now() / 1000;
    this.started = false;
    this.ended = false;
    this.seq = 0;
    // Rows that are not about one turn's call are root spans of this trace
    // (otel.js); the unified gateway replaces it with its inference plane's.
    this.sessionTrace = { trace_id: newTraceId() };
    this.catalogAdmit = null;
    this.harness = null;
    this.campaignMismatchKeys = new Set();
    // Untrusted content the model has seen this session (the unified gateway's
    // ingress screen). null until a tool result taints the session.
    this.taint = null;
    // The first lease this session bound that names egress. One object, so a
    // call's view (forCall) records into the session's.
    this.egressSeen = { lease_id: null, at: null };
    // The current turn when it asked for more than it acts with (the unified
    // gateway's approval hold): { turn, envelope, category, state, since,
    // approval_id }. null when the turn is not held.
    this.held = null;
  }

  /** This session as one tool call sees it. The lineage is the call's own, so
   *  a catalog bind for the call stays in the call, and a turn that rebinds
   *  the session while the call waits on admission, the broker or AXIS does
   *  not change which lease, policy or workspace the call uses. Everything
   *  else, sequence numbers and session start/end included, is the session's. */
  forCall() {
    const session = this;
    const call = Object.create(session);
    call.lineage = {
      ...session.lineage,
      egress: Array.isArray(session.lineage.egress) ? [...session.lineage.egress] : [],
    };
    call.lineageBound = session.lineageBound;
    call.nextSeq = () => session.nextSeq();
    call.start = () => session.start();
    call.end = () => session.end();
    return call;
  }

  /** Bind a broker start/lookup return. Does not mint. */
  bindLease(lease) {
    if (!lease?.lease_id) {
      throw new Error("bindLease requires lease_id");
    }
    // The broker rebinds the acting lease on every call's renew.
    const sameLease = this.lineage.lease_id === lease.lease_id;
    this.lineage.lease_id = lease.lease_id;
    this.lineage.parent_lease_id = lease.parent_lease_id ?? null;
    this.lineage.lease_epoch = lease.lease_epoch;
    // Stored campaign_id is derived (lease row / root). A client claim is
    // kept on claimed_campaign_id for the broker to compare; it is not the join.
    if (lease.campaign_id) {
      this.lineage.campaign_id = lease.campaign_id;
    } else if (!this.lineage.campaign_id) {
      this.lineage.campaign_id = lease.parent_lease_id ?? lease.lease_id;
    }
    // Acting policy follows the bound lease's envelope. A row without one (root /
    // legacy) leaves envelope null → the call runs under ReadOnly; a classified
    // child carries its capability class here.
    if (lease.envelope !== undefined && lease.envelope !== null) {
      this.lineage.envelope = lease.envelope;
    }
    if (lease.policy_digest !== undefined && lease.policy_digest !== null) {
      this.lineage.policy_digest = lease.policy_digest;
    }
    if (lease.egress !== undefined) {
      this.lineage.egress = Array.isArray(lease.egress) ? lease.egress : [];
    }
    if (this.lineage.egress?.length && this.egressSeen && !this.egressSeen.lease_id) {
      this.egressSeen.lease_id = lease.lease_id;
      this.egressSeen.at = Date.now() / 1000;
    }
    // Never carried over from the previously bound lease: a lease without the
    // field has no capabilities, and why another lease was narrowed is not this one's.
    this.lineage.axis = Array.isArray(lease.axis) ? [...lease.axis] : [];
    // The approved plan an execution lease was minted for; none on any other lease.
    this.lineage.plan_digest = typeof lease.plan_digest === "string" && lease.plan_digest ? lease.plan_digest : null;
    if (!sameLease) this.lineage.policy_digest_reason = null;
    this.lineageBound = true;
  }

  /** Process holder snapshot. Catalog bind is for the call, then restore. */
  snapshotLineage() {
    return {
      lineageBound: this.lineageBound,
      lineage: {
        ...this.lineage,
        egress: Array.isArray(this.lineage.egress) ? [...this.lineage.egress] : [],
        axis: Array.isArray(this.lineage.axis) ? [...this.lineage.axis] : [],
      },
    };
  }

  restoreLineage(snap) {
    if (!snap) return;
    this.lineageBound = snap.lineageBound;
    this.lineage = {
      ...snap.lineage,
      egress: Array.isArray(snap.lineage.egress) ? [...snap.lineage.egress] : [],
    };
  }

  /** D1 references stamped on every axis.toolcall. */
  lineageFields() {
    return lineageEventFields(this.lineage);
  }

  /** The session that started this one, once the broker has bound a lease
   *  minted under another lease (a sub-agent's) and the spawner named that
   *  session; else null. A session never names itself. */
  parentSessionId() {
    const parent = this.parentSession;
    return parent && parent !== this.session && this.sessionLineage?.parent_lease_id ? parent : null;
  }

  /** D1 lease-store row (reserved columns null). */
  leaseRecord() {
    return leaseRecordFromLineage(this.lineage, this.leaseCreatedAt);
  }

  /** The identity block embedded in every event. `uid` only when the kernel named the user. */
  identityBlock() {
    return {
      session: this.session,
      user: this.user,
      user_source: this.userSource,
      ...(this.uid !== null ? { uid: this.uid } : {}),
      tenant: this.tenant,
      device_id: this.deviceId,
    };
  }

  /**
   * The session's user as the kernel named it: the uid of whoever started the
   * session through the session door, and that uid's account. Bound once,
   * before the session starts; returns false when that uid is already bound and
   * throws for another. The lineage's actor and principal, and the wallet key,
   * follow the user unless they were set apart from it.
   */
  bindKernelUser({ uid, user }) {
    if (!Number.isInteger(uid) || uid < 0 || !user) throw new Error("bindKernelUser needs a uid and its account name");
    if (this.userSource === "kernel") {
      if (this.uid !== uid) throw new Error(`session ${this.session} belongs to uid ${this.uid}`);
      return false;
    }
    const before = this.user;
    this.user = user;
    this.uid = uid;
    this.userSource = "kernel";
    if (this.lineage.actor === before) this.lineage.actor = user;
    if (this.lineage.principal === before) this.lineage.principal = user;
    this.walletKey = walletKey({ user, tenant: this.tenant, workspace: this.workspace });
    this.walletHit = this.walletCandidates().length > 0;
    return true;
  }

  /** Wallet last-N roots for this user×tenant×workspace. Not a grant.
   *  Ledger `listResumableRoots` is the fail-closed set. */
  walletCandidates() {
    if (!this.walletPath) return [];
    return walletListCandidates(this.walletPath, this.walletKey);
  }

  /** Persist last-used durable work-ROOT. Not a grant.
   *  Always the campaign_id (the root), never an ephemeral turn/subagent child —
   *  on resume the broker looks up the root and mints fresh children under it.
   *  Falls back to the acting/receipt lease only before a root is established. */
  rememberWallet(receipt) {
    const root =
      this.lineage?.campaign_id || receipt?.lease_id || this.lineage?.lease_id;
    if (!root) return false;
    return walletRemember(this.walletPath, this.walletKey, {
      lease_id: root,
      campaign_id: root,
    });
  }

  /** Mark the session started exactly once. Returns true the first time so the
   *  caller knows to emit a single session_start event. */
  start() {
    if (this.started) return false;
    this.started = true;
    return true;
  }

  /** Allocate the next tool-call sequence number (0-based). */
  nextSeq() {
    return this.seq++;
  }

  /** Mark the session ended exactly once. Returns true the first time so the
   *  caller knows to emit a single session_end event. */
  end() {
    if (!this.started || this.ended) return false;
    this.ended = true;
    return true;
  }
}
